package com.securevault.app.net

import com.securevault.app.net.Packets.ACK
import com.securevault.app.net.Packets.RST
import com.securevault.app.net.Packets.SYN
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** The per-app firewall inside the relay, with a fake "which app owns this" that uses the source port. */
class TunEngineFirewallTest {
    private val appIp = Packets.ip("10.111.222.1")
    private val dnsIp = Packets.ip("10.111.222.3")
    private val localhost = Packets.ip("127.0.0.1")
    private val fromEngine = LinkedBlockingQueue<ByteArray>()
    private val protectedSockets = AtomicInteger()
    private lateinit var engine: TunEngine

    /** Source ports below 41000 belong to app 1001, the rest to app 1002. */
    private val blocked = ConcurrentHashMap.newKeySet<Int>()
    private val noLan = ConcurrentHashMap.newKeySet<Int>()
    private val lookups = AtomicInteger()
    @Volatile private var active = true
    private val blockedEvents = AtomicInteger()

    private val policy = object : FlowPolicy {
        override fun active() = active
        override fun ownerUid(protocol: Int, srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int): Int {
            lookups.incrementAndGet()
            return if (srcPort < 41000) 1001 else 1002
        }
        override fun allows(uid: Int, dstIp: Int) = uid !in blocked && !(uid in noLan && Firewall.isLocalNetwork(dstIp))
        override fun allowsDns(uid: Int) = uid !in blocked
        override fun onBlocked(uid: Int, dstIp: Int, dstPort: Int) {
            blockedEvents.incrementAndGet()
        }
        override fun watches(name: String) = com.securevault.app.trap.Traps.isTrapHost(name)
        override fun onWatched(uid: Int, name: String) {
            watched.add(uid to name)
        }
    }
    private val watched = java.util.concurrent.LinkedBlockingQueue<Pair<Int, String>>()

    @Before fun setUp() {
        engine = TunEngine(
            writeTun = { fromEngine.add(it) },
            protector = object : Protector {
                override fun protect(s: Socket) = true.also { protectedSockets.incrementAndGet() }
                override fun protect(s: DatagramSocket) = true.also { protectedSockets.incrementAndGet() }
            },
            resolver = DnsResolver(
                blocklist = { DomainBlocklist(emptySet()) },
                upstream = { q -> Dns.blockedResponse(q, Dns.parseQuestion(q)!!) },
            ),
            dnsIp = dnsIp,
            strict = { false },
            policy = policy,
        )
        engine.start()
    }

    @After fun tearDown() = engine.stop()

    private fun send(p: ByteArray) = engine.onTunPacket(p, p.size)

    private fun next(timeoutMs: Long = 3_000): Pair<Packets.Ip4, ByteArray>? {
        val p = fromEngine.poll(timeoutMs, TimeUnit.MILLISECONDS) ?: return null
        return Packets.parseIp4(p, p.size)!! to p
    }

    private fun nextTcp(): Packets.Tcp {
        val (ip, p) = next() ?: throw AssertionError("no packet from the engine")
        assertEquals(Packets.PROTO_TCP, ip.protocol)
        return Packets.parseTcp(p, ip)!!
    }

    private fun syn(srcPort: Int, dstPort: Int) =
        Packets.buildTcp(appIp, srcPort, localhost, dstPort, 100, 0, SYN, 65535, ByteArray(0), 0, 0, 1460)

    @Test fun aBlockedAppGetsRefusedAndNothingLeaves() {
        blocked += 1001
        val before = protectedSockets.get()
        send(syn(40100, 9))
        val r = nextTcp()
        assertTrue("connection refused at once", r.has(RST))
        assertEquals("no socket was opened for it", before, protectedSockets.get())
        assertEquals(1, blockedEvents.get())
    }

    @Test fun otherAppsStillConnect() {
        blocked += 1001
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            send(syn(41100, server.localPort))
            val r = nextTcp()
            assertTrue("SYN-ACK for the allowed app", r.has(SYN) && r.has(ACK))
        }
    }

    @Test fun aBlockedAppCantUseDnsEither() {
        blocked += 1001
        send(Packets.buildUdp(appIp, 40200, dnsIp, 53, Dns.buildQuery(1, "example.com", Dns.TYPE_A)))
        assertNull("no DNS answer for the blocked app", next(800))
        send(Packets.buildUdp(appIp, 41200, dnsIp, 53, Dns.buildQuery(2, "example.com", Dns.TYPE_A)))
        val (ip, _) = next() ?: throw AssertionError("the allowed app's DNS question was not answered")
        assertEquals(Packets.PROTO_UDP, ip.protocol)
    }

    @Test fun trapLookupsNameTheAppAndAreNeverForwarded() {
        active = false // the trap watch works even when no app has a firewall rule
        send(Packets.buildUdp(appIp, 41300, dnsIp, 53, Dns.buildQuery(4, "wallet-abcdefghij.vault-backup.internal", Dns.TYPE_A)))
        assertEquals(1002 to "wallet-abcdefghij.vault-backup.internal", watched.poll(3, TimeUnit.SECONDS))
        val reply = next()!!
        val udp = Packets.parseUdp(reply.second, reply.first)!!
        assertEquals(Dns.RCODE_NXDOMAIN, Dns.rcode(udp.payload))
        send(Packets.buildUdp(appIp, 41301, dnsIp, 53, Dns.buildQuery(5, "example.com", Dns.TYPE_A)))
        next()
        assertEquals("ordinary names are not reported", null, watched.poll(300, TimeUnit.MILLISECONDS))
    }

    @Test fun aBlockedAppCantSendUdp() {
        blocked += 1001
        val before = protectedSockets.get()
        send(Packets.buildUdp(appIp, 40300, localhost, 9999, byteArrayOf(1, 2, 3)))
        Thread.sleep(300)
        assertEquals("no UDP socket opened", before, protectedSockets.get())
    }

    @Test fun changingARuleCutsOpenConnections() {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            send(syn(40400, server.localPort))
            val synAck = nextTcp()
            assertTrue(synAck.has(SYN) && synAck.has(ACK))
            send(Packets.buildTcp(appIp, 40400, localhost, server.localPort, 101, synAck.seq + 1, ACK, 65535))
            blocked += 1001
            engine.recheck()
            val r = nextTcp()
            assertTrue("the open connection is reset", r.has(RST))
        }
    }

    @Test fun noHomeNetworkKeepsDnsButBlocksLocalAddresses() {
        noLan += 1001
        // The Shield's DNS address is itself a private address; DNS must still be answered.
        send(Packets.buildUdp(appIp, 40600, dnsIp, 53, Dns.buildQuery(3, "example.com", Dns.TYPE_A)))
        val (ip, _) = next() ?: throw AssertionError("DNS was not answered for a no-home-network app")
        assertEquals(Packets.PROTO_UDP, ip.protocol)
        send(Packets.buildTcp(appIp, 40601, Packets.ip("192.168.1.1"), 80, 100, 0, SYN, 65535, ByteArray(0), 0, 0, 1460))
        assertTrue("the router is refused", nextTcp().has(RST))
    }

    @Test fun noRulesMeansNoLookups() {
        active = false
        blocked += 1001
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            send(syn(40500, server.localPort))
            assertTrue(nextTcp().has(SYN))
        }
        assertEquals("no owner lookups while no app has a rule", 0, lookups.get())
    }
}
