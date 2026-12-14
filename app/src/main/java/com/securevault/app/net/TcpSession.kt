package com.securevault.app.net

import com.securevault.app.net.Packets.ACK
import com.securevault.app.net.Packets.FIN
import com.securevault.app.net.Packets.PSH
import com.securevault.app.net.Packets.RST
import com.securevault.app.net.Packets.SYN
import java.io.IOException

/** One connection as the app sees it: app address and port -> destination address and port. */
data class FlowKey(val srcIp: Int, val srcPort: Int, val dstIp: Int, val dstPort: Int) {
    override fun toString() =
        "${Packets.ipText(srcIp)}:$srcPort -> ${Packets.ipText(dstIp)}:$dstPort"
}

/** Where the bytes of a TCP connection really go: a protected socket, or the built-in DNS server. */
interface TcpUpstream {
    /** Writes as much as it can without blocking. Returns the number of bytes taken (may be 0). */
    @Throws(IOException::class)
    fun write(data: ByteArray, off: Int, len: Int): Int

    @Throws(IOException::class)
    fun shutdownOutput()

    fun close()
}

/**
 * The app's side of one TCP connection, played by us. The app's kernel talks real TCP to this
 * object through the tunnel, and this object moves the bytes to and from the [upstream].
 *
 * Kept small on purpose: no window scaling (both sides then use plain 64 KB windows),
 * in-order data only (the tunnel never reorders), and go-back-N resend on timeout.
 * Not thread-safe: the engine calls it from one thread.
 */
class TcpSession(
    val key: FlowKey,
    private val sink: (ByteArray) -> Unit,
    private val isn: Int,
    now: Long,
) {
    enum class State { CONNECTING, ESTABLISHED, CLOSED }

    var state = State.CONNECTING
        private set
    var upstream: TcpUpstream? = null
    var lastActivity = now
        private set
    private val createdAt = now

    // ---- app -> upstream ----
    private var rcvNxt = 0
    private var appFin = false
    private var upShutdown = false
    private val toUpstream = ByteQueue()
    private var lastAdvertised = 0

    // ---- upstream -> app ----
    /** Sequence number of toApp[0], the oldest byte the app has not acknowledged. */
    private var sndUna = isn + 1
    /** Bytes of toApp already sent at least once. */
    private var sentOffset = 0
    private val toApp = ByteQueue()
    private var appWindow = 0
    private var mss = DEFAULT_MSS
    private var upstreamEof = false
    private var finSent = false
    private var finAcked = false
    private var synAckSent = false

    // ---- resend timer ----
    private var lastProgress = now
    private var rto = INITIAL_RTO
    private var retries = 0

    /** First packet of the connection. */
    fun onSyn(seg: Packets.Tcp) {
        rcvNxt = seg.seq + 1
        appWindow = seg.window
        mss = (seg.mss ?: DEFAULT_MSS).coerceIn(MIN_MSS, MAX_MSS)
    }

    fun onUpstreamConnected(now: Long) {
        if (state != State.CONNECTING) return
        state = State.ESTABLISHED
        lastProgress = now
        sendSynAck()
    }

    /** Connecting or writing upstream failed: the app gets a reset (connection refused). */
    fun onUpstreamFailed() {
        if (state == State.CLOSED) return
        if (synAckSent) {
            emit(RST or ACK, sndUna + sentOffset, rcvNxt)
        } else {
            emit(RST or ACK, 0, rcvNxt)
        }
        close()
    }

    fun onAppSegment(seg: Packets.Tcp, now: Long) {
        lastActivity = now
        if (seg.has(RST)) {
            close()
            return
        }
        if (seg.has(SYN)) {
            // The app didn't get our SYN-ACK and asked again.
            if (state == State.ESTABLISHED && seg.seq + 1 == rcvNxt && !seg.has(ACK)) sendSynAck()
            return
        }
        if (state != State.ESTABLISHED) return

        var needAck = false
        if (seg.has(ACK)) handleAck(seg.ack, now)
        appWindow = seg.window

        val data = seg.payload
        if (data.isNotEmpty()) {
            val off = rcvNxt - seg.seq
            when {
                off < 0 || off >= data.size || appFin -> needAck = true // gap or old data: repeat our ACK
                else -> {
                    val n = data.size - off
                    if (toUpstream.size + n <= MAX_UP_BUFFER) {
                        toUpstream.append(data, off, n)
                        rcvNxt += n
                        flushUpstream()
                    }
                    needAck = true // if it didn't fit, the ACK (unchanged) makes the app send it again later
                }
            }
        }
        if (seg.has(FIN)) {
            if (!appFin && seg.seq + data.size == rcvNxt) {
                rcvNxt += 1
                appFin = true
                flushUpstream() // shuts the upstream's output once everything is written
            }
            needAck = true
        }
        if (state != State.ESTABLISHED) return
        val sent = flushToApp(now)
        if (needAck && !sent) sendAck()
        maybeFinish()
    }

    fun onUpstreamData(data: ByteArray, off: Int, len: Int, now: Long) {
        if (state != State.ESTABLISHED || len <= 0) return
        lastActivity = now
        toApp.append(data, off, len)
        flushToApp(now)
    }

    fun onUpstreamEof(now: Long) {
        if (state != State.ESTABLISHED) return
        upstreamEof = true
        flushToApp(now)
        maybeFinish()
    }

    /** The upstream can take more bytes. */
    fun onUpstreamWritable() {
        if (state != State.ESTABLISHED) return
        flushUpstream()
        if (state == State.ESTABLISHED && lastAdvertised < mss && advertisedWindow() >= mss) sendAck() // window update
        maybeFinish()
    }

    fun wantsUpstreamWrite() = state == State.ESTABLISHED && toUpstream.size > 0

    fun canTakeUpstreamData() = state == State.ESTABLISHED && !upstreamEof && toApp.size < MAX_DOWN_BUFFER

    /** Called a few times a second. Returns true when the engine should forget this session. */
    fun onTimer(now: Long): Boolean {
        when (state) {
            State.CLOSED -> return true
            State.CONNECTING -> if (now - createdAt > CONNECT_TIMEOUT) {
                onUpstreamFailed()
                return true
            }
            State.ESTABLISHED -> {
                val outstanding = sentOffset > 0 || (finSent && !finAcked)
                if (outstanding && now - lastProgress > rto) {
                    if (++retries > MAX_RETRIES) {
                        reset()
                        return true
                    }
                    // Go back and send everything the app hasn't acknowledged again.
                    sentOffset = 0
                    if (!finAcked) finSent = false
                    rto = (rto * 2).coerceAtMost(MAX_RTO)
                    lastProgress = now
                    flushToApp(now)
                } else if (!outstanding && appWindow == 0 && toApp.size > 0 && now - lastProgress > rto) {
                    // The app's window is closed. Probe it with one byte so we hear when it opens.
                    val b = ByteArray(1)
                    toApp.peek(0, b, 0, 1)
                    emit(ACK, sndUna, rcvNxt, b, 1)
                    rto = (rto * 2).coerceAtMost(MAX_RTO)
                    lastProgress = now
                }
                if (now - lastActivity > IDLE_TIMEOUT) {
                    reset()
                    return true
                }
            }
        }
        return state == State.CLOSED
    }

    /** Ends the connection on both sides (used when the tunnel stops). */
    fun reset() {
        if (state == State.CLOSED) return
        emit(RST or ACK, sndUna + sentOffset, rcvNxt)
        close()
    }

    private fun handleAck(ack: Int, now: Long) {
        val acked = ack - sndUna
        val maxAck = sentOffset + if (finSent) 1 else 0
        if (acked <= 0 || acked > maxAck) return
        val dataAcked = minOf(acked, sentOffset)
        toApp.drop(dataAcked)
        sentOffset -= dataAcked
        sndUna += dataAcked
        if (acked > dataAcked) {
            finAcked = true
            sndUna += 1
        }
        lastProgress = now
        rto = INITIAL_RTO
        retries = 0
    }

    private fun flushUpstream() {
        val up = upstream ?: return
        try {
            while (toUpstream.size > 0) {
                if (toUpstream.writeTo { b, o, l -> up.write(b, o, l) } <= 0) break
            }
            if (toUpstream.size == 0 && appFin && !upShutdown) {
                upShutdown = true
                up.shutdownOutput()
            }
        } catch (_: IOException) {
            onUpstreamFailed()
        }
    }

    /** Sends whatever the app's window allows, then our FIN if the upstream is done. */
    private fun flushToApp(now: Long): Boolean {
        if (state != State.ESTABLISHED) return false
        var sent = false
        while (true) {
            val unsent = toApp.size - sentOffset
            val room = appWindow - sentOffset
            if (unsent <= 0 || room <= 0) break
            val n = minOf(unsent, room, mss)
            val chunk = ByteArray(n)
            toApp.peek(sentOffset, chunk, 0, n)
            if (sentOffset == 0 && !finSent) lastProgress = now
            emit(ACK or PSH, sndUna + sentOffset, rcvNxt, chunk, n)
            sentOffset += n
            sent = true
        }
        if (upstreamEof && !finSent && !finAcked && sentOffset == toApp.size) {
            if (sentOffset == 0) lastProgress = now
            emit(FIN or ACK, sndUna + sentOffset, rcvNxt)
            finSent = true
            sent = true
        }
        return sent
    }

    private fun maybeFinish() {
        if (state == State.ESTABLISHED && appFin && finAcked && toUpstream.size == 0) close()
    }

    private fun close() {
        state = State.CLOSED
        runCatching { upstream?.close() }
    }

    private fun sendSynAck() {
        synAckSent = true
        lastAdvertised = advertisedWindow()
        sink(
            Packets.buildTcp(
                key.dstIp, key.dstPort, key.srcIp, key.srcPort,
                seq = isn, ack = rcvNxt, flags = SYN or ACK, window = lastAdvertised, mss = MAX_MSS,
            ),
        )
    }

    private fun sendAck() = emit(ACK, sndUna + sentOffset + if (finSent) 1 else 0, rcvNxt)

    private fun emit(flags: Int, seq: Int, ack: Int, data: ByteArray = Packets.EMPTY, len: Int = 0) {
        lastAdvertised = advertisedWindow()
        sink(Packets.buildTcp(key.dstIp, key.dstPort, key.srcIp, key.srcPort, seq, ack, flags, lastAdvertised, data, 0, len))
    }

    private fun advertisedWindow() = (MAX_UP_BUFFER - toUpstream.size).coerceIn(0, 0xFFFF)

    companion object {
        const val MAX_MSS = 1460 // tunnel MTU 1500 - 20 (IP) - 20 (TCP)
        const val MIN_MSS = 536
        const val DEFAULT_MSS = 536
        const val MAX_UP_BUFFER = 128 * 1024
        const val MAX_DOWN_BUFFER = 256 * 1024
        const val INITIAL_RTO = 1_000L
        const val MAX_RTO = 16_000L
        const val MAX_RETRIES = 8
        const val CONNECT_TIMEOUT = 20_000L
        const val IDLE_TIMEOUT = 20 * 60_000L

        /** The reply to a packet that belongs to no connection we know (for example after a restart). */
        fun resetFor(src: Int, dst: Int, seg: Packets.Tcp): ByteArray? {
            if (seg.has(RST)) return null
            return if (seg.has(ACK)) {
                Packets.buildTcp(dst, seg.dstPort, src, seg.srcPort, seg.ack, 0, RST, 0)
            } else {
                val len = seg.payload.size + (if (seg.has(SYN)) 1 else 0) + (if (seg.has(FIN)) 1 else 0)
                Packets.buildTcp(dst, seg.dstPort, src, seg.srcPort, 0, seg.seq + len, RST or ACK, 0)
            }
        }
    }
}

/** A growable FIFO of bytes. */
class ByteQueue {
    private var buf = ByteArray(4096)
    private var head = 0
    private var tail = 0

    val size: Int get() = tail - head

    fun append(src: ByteArray, off: Int, len: Int) {
        if (len <= 0) return
        if (tail + len > buf.size) {
            val n = size
            if (n + len > buf.size) {
                val bigger = ByteArray(maxOf(buf.size * 2, n + len))
                System.arraycopy(buf, head, bigger, 0, n)
                buf = bigger
            } else {
                System.arraycopy(buf, head, buf, 0, n)
            }
            head = 0
            tail = n
        }
        System.arraycopy(src, off, buf, tail, len)
        tail += len
    }

    fun drop(n: Int) {
        head += n.coerceIn(0, size)
        if (head == tail) {
            head = 0
            tail = 0
            if (buf.size > 64 * 1024) buf = ByteArray(4096) // give memory back after a burst
        }
    }

    fun peek(at: Int, dst: ByteArray, dstOff: Int, len: Int) {
        require(at >= 0 && at + len <= size)
        System.arraycopy(buf, head + at, dst, dstOff, len)
    }

    /** Offers the front bytes to [write] and drops what it took. */
    inline fun writeTo(write: (ByteArray, Int, Int) -> Int): Int {
        val n = write(rawBuf(), rawHead(), size)
        if (n > 0) drop(n)
        return n
    }

    @PublishedApi internal fun rawBuf() = buf

    @PublishedApi internal fun rawHead() = head
}
