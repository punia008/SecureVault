package com.securevault.app.net

import java.io.IOException
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.security.SecureRandom
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** Keeps a socket out of our own tunnel (VpnService.protect), so relayed traffic doesn't loop. */
interface Protector {
    fun protect(s: Socket): Boolean
    fun protect(s: DatagramSocket): Boolean
}

/**
 * The relay behind the vault VPN. Every IPv4 packet from vault apps arrives here:
 *  - DNS (UDP or TCP port 53, to any address) is answered by the filtering [resolver];
 *  - other TCP is relayed through a protected socket by a [TcpSession];
 *  - other UDP (QUIC, games, calls) is relayed through a protected datagram socket;
 *  - IPv6 and ICMP are dropped (the tunnel is IPv4 only and DNS hides IPv6 answers).
 * Before any new connection or DNS question goes out, the per-app firewall ([policy]) may refuse it.
 *
 * All connection state lives on one engine thread. The tunnel reader thread only queues packets.
 */
class TunEngine(
    private val writeTun: (ByteArray) -> Unit,
    private val protector: Protector,
    private val resolver: DnsResolver,
    private val dnsIp: Int,
    /** Strict mode: also block DNS-over-TLS/QUIC (port 853) so apps can't skip the filter. */
    private val strict: () -> Boolean,
    private val log: (String) -> Unit = {},
    /** The per-app firewall. */
    private val policy: FlowPolicy = FlowPolicy.ALLOW_ALL,
) {
    private val selector: Selector = Selector.open()
    private val inbox = ConcurrentLinkedQueue<Runnable>()
    private val wakePending = AtomicBoolean(false)
    private val pending = AtomicInteger(0)
    private val tcp = HashMap<FlowKey, TcpSession>()
    private val udp = HashMap<FlowKey, UdpFlow>()
    /** Which app (UID) owns each open connection, looked up only while the firewall has rules. */
    private val owners = HashMap<FlowKey, Int>()
    private val readBuf = ByteBuffer.allocate(32 * 1024)
    private val random = SecureRandom()
    private val dnsPool = ThreadPoolExecutor(
        2, 8, 30, TimeUnit.SECONDS, LinkedBlockingQueue(512),
        { r -> Thread(r, "vault-dns").apply { isDaemon = true } },
        ThreadPoolExecutor.DiscardPolicy(), // under a flood, drop queries rather than run out of memory
    )

    @Volatile private var running = false
    private var thread: Thread? = null

    @Volatile var tcpCount = 0
        private set

    @Volatile var udpCount = 0
        private set

    fun start() {
        running = true
        thread = Thread(::loop, "vault-vpn-engine").also { it.start() }
    }

    fun stop() {
        running = false
        selector.wakeup()
        thread?.join(3_000)
        dnsPool.shutdownNow()
    }

    /** From the tunnel reader thread. [p] is copied, so the caller can reuse its buffer. */
    fun onTunPacket(p: ByteArray, len: Int) {
        // If we fall behind (slow phone, huge upload), drop instead of queueing without limit:
        // TCP sends it again, UDP apps expect loss.
        if (pending.get() >= MAX_PENDING) return
        val copy = p.copyOf(len)
        post { handlePacket(copy) }
    }

    fun post(r: Runnable) {
        inbox.add(r)
        pending.incrementAndGet()
        if (wakePending.compareAndSet(false, true)) selector.wakeup()
    }

    private fun loop() {
        var lastTimer = 0L
        while (running) {
            try {
                if (pending.get() > 0) selector.selectNow() else selector.select(TIMER_MS)
            } catch (e: IOException) {
                log("selector failed: $e")
                break
            }
            wakePending.set(false)
            // A bounded share of work per turn for queued packets and for each socket, so one busy
            // flow (a big download) can't starve new connections and DNS.
            for (i in 0 until MAX_INBOX_PER_TURN) {
                val r = inbox.poll() ?: break
                pending.decrementAndGet()
                safely { r.run() }
            }
            val it = selector.selectedKeys().iterator()
            while (it.hasNext()) {
                val k = it.next()
                it.remove()
                safely { handleKey(k) }
            }
            val now = now()
            if (now - lastTimer >= TIMER_MS) {
                lastTimer = now
                safely { timers(now) }
            }
            tcpCount = tcp.size
            udpCount = udp.size
        }
        tcp.values.toList().forEach { runCatching { it.reset() } }
        tcp.clear()
        udp.values.toList().forEach { closeUdp(it) }
        owners.clear()
        runCatching { selector.close() }
    }

    private fun handlePacket(p: ByteArray) {
        val ip = Packets.parseIp4(p, p.size) ?: return
        when (ip.protocol) {
            Packets.PROTO_TCP -> Packets.parseTcp(p, ip)?.let { handleTcp(ip, it) }
            Packets.PROTO_UDP -> Packets.parseUdp(p, ip)?.let { handleUdp(ip, it) }
        }
    }

    // ---------------- TCP ----------------

    private fun handleTcp(ip: Packets.Ip4, seg: Packets.Tcp) {
        val key = FlowKey(ip.src, seg.srcPort, ip.dst, seg.dstPort)
        val now = now()
        tcp[key]?.let { s ->
            s.onAppSegment(seg, now)
            afterEvent(s)
            return
        }
        val isNewConnection = seg.has(Packets.SYN) && !seg.has(Packets.ACK)
        if (!isNewConnection || isBlockedTcp(ip.dst, seg.dstPort) || !firewallAllows(Packets.PROTO_TCP, key)) {
            TcpSession.resetFor(ip.src, ip.dst, seg)?.let(writeTun)
            return
        }
        if (tcp.size >= MAX_TCP) tcp.values.minByOrNull { it.lastActivity }?.let { it.reset(); afterEvent(it) }

        val s = TcpSession(key, writeTun, random.nextInt(), now)
        s.onSyn(seg)
        tcp[key] = s
        if (seg.dstPort == 53) {
            // DNS over TCP (used for big answers): answered by our resolver, whatever address the app chose.
            s.upstream = LocalDnsUpstream(s)
            s.onUpstreamConnected(now)
            return
        }
        var ch: SocketChannel? = null
        try {
            ch = SocketChannel.open()
            ch.configureBlocking(false)
            if (!protector.protect(ch.socket())) throw IOException("protect failed")
            val up = SocketUpstream(ch)
            s.upstream = up
            val connected = ch.connect(InetSocketAddress(InetAddress.getByAddress(Packets.ipBytes(ip.dst)), seg.dstPort))
            up.key = ch.register(selector, if (connected) SelectionKey.OP_READ else SelectionKey.OP_CONNECT, s)
            if (connected) s.onUpstreamConnected(now)
        } catch (e: IOException) {
            runCatching { ch?.close() }
            s.onUpstreamFailed()
        }
        afterEvent(s)
    }

    private fun isBlockedTcp(dst: Int, port: Int): Boolean {
        // Our own tunnel network: only DNS on the DNS address is real. Everything else fails at once
        // (for example Android's private-DNS check on port 853), instead of hanging.
        if ((dst and SUBNET_MASK) == (dnsIp and SUBNET_MASK)) return !(dst == dnsIp && port == 53)
        return strict() && port == 853
    }

    private fun handleTcpKey(k: SelectionKey, s: TcpSession) {
        val ch = k.channel() as SocketChannel
        val now = now()
        if (k.isValid && k.isConnectable) {
            try {
                if (!ch.finishConnect()) return
                s.onUpstreamConnected(now)
            } catch (_: IOException) {
                s.onUpstreamFailed()
            }
        }
        if (k.isValid && k.isReadable && s.canTakeUpstreamData()) {
            readBuf.clear()
            try {
                val n = ch.read(readBuf)
                if (n > 0) s.onUpstreamData(readBuf.array(), 0, n, now) else if (n < 0) s.onUpstreamEof(now)
            } catch (_: IOException) {
                s.onUpstreamFailed()
            }
        }
        if (k.isValid && k.isWritable) s.onUpstreamWritable()
        afterEvent(s)
    }

    /** Matches the socket's interest to what the session wants, and forgets closed sessions. */
    private fun afterEvent(s: TcpSession) {
        if (s.state == TcpSession.State.CLOSED) {
            tcp.remove(s.key)
            owners.remove(s.key)
            s.upstream?.close()
            return
        }
        val up = s.upstream as? SocketUpstream ?: return
        val k = up.key ?: return
        if (!k.isValid || s.state == TcpSession.State.CONNECTING) return
        var ops = 0
        if (s.canTakeUpstreamData()) ops = ops or SelectionKey.OP_READ
        if (s.wantsUpstreamWrite()) ops = ops or SelectionKey.OP_WRITE
        if (k.interestOps() != ops) k.interestOps(ops)
    }

    private inner class SocketUpstream(private val ch: SocketChannel) : TcpUpstream {
        var key: SelectionKey? = null
        override fun write(data: ByteArray, off: Int, len: Int): Int = ch.write(ByteBuffer.wrap(data, off, len))
        override fun shutdownOutput() {
            ch.shutdownOutput()
        }
        override fun close() {
            key?.cancel()
            runCatching { ch.close() }
        }
    }

    /** DNS over TCP: 2-byte length + message, answered by the resolver on the DNS threads. */
    private inner class LocalDnsUpstream(private val s: TcpSession) : TcpUpstream {
        private val buf = ByteQueue()
        private var pending = 0
        private var inputDone = false
        private var closed = false

        override fun write(data: ByteArray, off: Int, len: Int): Int {
            buf.append(data, off, len)
            while (buf.size >= 2) {
                val head = ByteArray(2)
                buf.peek(0, head, 0, 2)
                val n = Packets.u16(head, 0)
                if (buf.size < 2 + n) break
                val q = ByteArray(n)
                buf.peek(2, q, 0, n)
                buf.drop(2 + n)
                pending++
                dnsPool.execute {
                    val answer = runCatching { resolver.resolve(q) }.getOrNull()
                    post {
                        pending--
                        if (!closed && answer != null) {
                            val framed = ByteArray(2 + answer.size)
                            Packets.put16(framed, 0, answer.size)
                            System.arraycopy(answer, 0, framed, 2, answer.size)
                            s.onUpstreamData(framed, 0, framed.size, now())
                        }
                        if (!closed && inputDone && pending == 0) s.onUpstreamEof(now())
                        afterEvent(s)
                    }
                }
            }
            return len
        }

        override fun shutdownOutput() {
            inputDone = true
            if (pending == 0) post { if (!closed) s.onUpstreamEof(now()); afterEvent(s) }
        }

        override fun close() {
            closed = true
        }
    }

    // ---------------- UDP ----------------

    private class UdpFlow(val key: FlowKey, val ch: DatagramChannel, var lastActivity: Long)

    private fun handleUdp(ip: Packets.Ip4, u: Packets.Udp) {
        if (u.dstPort == 53) {
            watchDns(ip, u)
            // An app the firewall cuts off can't use DNS either (DNS can carry data out). Questions sent
            // through Android's own resolver usually have no known owner and are answered.
            if (firewallAllows(Packets.PROTO_UDP, FlowKey(ip.src, u.srcPort, ip.dst, u.dstPort), remember = false)) {
                answerDns(ip.src, u.srcPort, ip.dst, u.payload)
            }
            return
        }
        if ((ip.dst and SUBNET_MASK) == (dnsIp and SUBNET_MASK)) return
        if (strict() && u.dstPort == 853) return // DNS over QUIC
        val key = FlowKey(ip.src, u.srcPort, ip.dst, u.dstPort)
        val now = now()
        var f = udp[key]
        if (f == null) {
            if (!firewallAllows(Packets.PROTO_UDP, key)) return
            if (udp.size >= MAX_UDP) udp.values.minByOrNull { it.lastActivity }?.let { closeUdp(it) }
            var ch: DatagramChannel? = null
            try {
                ch = DatagramChannel.open()
                ch.configureBlocking(false)
                if (!protector.protect(ch.socket())) throw IOException("protect failed")
                ch.connect(InetSocketAddress(InetAddress.getByAddress(Packets.ipBytes(ip.dst)), u.dstPort))
                f = UdpFlow(key, ch, now)
                ch.register(selector, SelectionKey.OP_READ, f)
                udp[key] = f
            } catch (_: IOException) {
                runCatching { ch?.close() }
                return
            }
        }
        f.lastActivity = now
        try {
            f.ch.write(ByteBuffer.wrap(u.payload))
        } catch (_: IOException) {
            closeUdp(f)
        }
    }

    private fun handleUdpKey(k: SelectionKey, f: UdpFlow) {
        if (!k.isValid || !k.isReadable) return
        try {
            // At most a few datagrams per turn: UDP has no flow control, so "read until empty" never
            // ends while a fast download (QUIC video) outruns us. The selector reports the rest next turn.
            for (i in 0 until MAX_DATAGRAMS_PER_TURN) {
                readBuf.clear()
                val n = f.ch.read(readBuf)
                if (n <= 0) break
                f.lastActivity = now()
                writeTun(Packets.buildUdp(f.key.dstIp, f.key.dstPort, f.key.srcIp, f.key.srcPort, readBuf.array(), 0, n))
            }
        } catch (_: IOException) {
            closeUdp(f)
        }
    }

    private fun closeUdp(f: UdpFlow) {
        udp.remove(f.key)
        owners.remove(f.key)
        runCatching { f.ch.close() }
    }

    /** Trap data: tells the policy which app asked for a watched name. */
    private fun watchDns(ip: Packets.Ip4, u: Packets.Udp) {
        val name = Dns.parseQuestion(u.payload)?.name ?: return
        if (!policy.watches(name)) return
        val uid = ownerOf(Packets.PROTO_UDP, FlowKey(ip.src, u.srcPort, ip.dst, u.dstPort))
        runCatching { policy.onWatched(uid, name) }
    }

    private fun answerDns(src: Int, srcPort: Int, dst: Int, query: ByteArray) {
        dnsPool.execute {
            val answer = runCatching { resolver.resolve(query) }.getOrNull() ?: return@execute
            val fit = if (answer.size > MAX_UDP_DNS) Dns.truncated(answer) ?: return@execute else answer
            writeTun(Packets.buildUdp(dst, 53, src, srcPort, fit))
        }
    }

    // ---------------- per-app firewall ----------------

    /**
     * May this new connection go out? Only asks Android for the owner while some app has a rule.
     * [remember]: keep the owner, so [recheck] can cut the connection if the rules change later.
     */
    private fun firewallAllows(protocol: Int, key: FlowKey, remember: Boolean = true): Boolean {
        if (!policy.active()) return true
        val uid = ownerOf(protocol, key)
        if (remember && uid >= 0) owners[key] = uid
        if (permits(uid, key)) return true
        policy.onBlocked(uid, key.dstIp, key.dstPort)
        return false
    }

    /** DNS (port 53, any address) is answered by our resolver, so it follows the DNS rule, not the address rule. */
    private fun permits(uid: Int, key: FlowKey): Boolean =
        if (key.dstPort == 53) policy.allowsDns(uid) else policy.allows(uid, key.dstIp)

    private fun ownerOf(protocol: Int, key: FlowKey): Int =
        runCatching { policy.ownerUid(protocol, key.srcIp, key.srcPort, key.dstIp, key.dstPort) }.getOrDefault(-1)

    /** After the user changes a rule: ends open connections the new rules don't allow. */
    fun recheck() = post {
        if (!policy.active()) return@post
        for (key in tcp.keys.toList()) {
            val uid = owners[key] ?: ownerOf(Packets.PROTO_TCP, key).also { if (it >= 0) owners[key] = it }
            if (!permits(uid, key)) tcp[key]?.let { it.reset(); afterEvent(it) }
        }
        for (key in udp.keys.toList()) {
            val uid = owners[key] ?: ownerOf(Packets.PROTO_UDP, key).also { if (it >= 0) owners[key] = it }
            if (!permits(uid, key)) udp[key]?.let { closeUdp(it) }
        }
    }

    // ---------------- shared ----------------

    private fun handleKey(k: SelectionKey) {
        when (val a = k.attachment()) {
            is TcpSession -> handleTcpKey(k, a)
            is UdpFlow -> handleUdpKey(k, a)
        }
    }

    private fun timers(now: Long) {
        tcp.values.toList().forEach { s ->
            s.onTimer(now) // may close the session; afterEvent then forgets it
            afterEvent(s)
        }
        udp.values.filter { now - it.lastActivity > UDP_IDLE }.forEach { closeUdp(it) }
    }

    private inline fun safely(f: () -> Unit) {
        try {
            f()
        } catch (e: Exception) {
            log("engine error: $e")
        }
    }

    private fun now() = System.currentTimeMillis()

    companion object {
        const val TIMER_MS = 250L
        const val MAX_TCP = 1024
        const val MAX_UDP = 512
        const val UDP_IDLE = 120_000L
        const val MAX_UDP_DNS = 1472 // 1500 MTU - 20 (IP) - 8 (UDP)
        const val MAX_PENDING = 8192
        const val MAX_INBOX_PER_TURN = 512
        const val MAX_DATAGRAMS_PER_TURN = 32
        private const val SUBNET_MASK = 0xFFFFFF00.toInt()
    }
}
