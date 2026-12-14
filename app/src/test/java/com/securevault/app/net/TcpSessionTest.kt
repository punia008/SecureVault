package com.securevault.app.net

import com.securevault.app.net.Packets.ACK
import com.securevault.app.net.Packets.FIN
import com.securevault.app.net.Packets.RST
import com.securevault.app.net.Packets.SYN
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

/** The TCP state machine against a fake upstream: no sockets, no threads, a fake clock. */
class TcpSessionTest {
    private val appIp = Packets.ip("10.111.222.1")
    private val webIp = Packets.ip("93.184.216.34")
    private val key = FlowKey(appIp, 40000, webIp, 80)
    private val out = mutableListOf<Packets.Tcp>()
    private var now = 0L
    private val appIsn = 1000
    private val ourIsn = 5000

    private inner class FakeUpstream : TcpUpstream {
        val written = ByteArrayOutputStream()
        var accept = Int.MAX_VALUE
        var shutdown = false
        var closed = false
        override fun write(data: ByteArray, off: Int, len: Int): Int {
            val n = minOf(len, accept)
            written.write(data, off, n)
            accept -= n
            return n
        }
        override fun shutdownOutput() { shutdown = true }
        override fun close() { closed = true }
    }

    private val up = FakeUpstream()
    private val s = TcpSession(key, { p ->
        val ip = Packets.parseIp4(p, p.size)!!
        assertTrue("checksum", Packets.transportChecksumOk(p))
        assertEquals(webIp, ip.src) // replies come "from" the website
        assertEquals(appIp, ip.dst)
        out += Packets.parseTcp(p, ip)!!
    }, ourIsn, now).also { it.upstream = up }

    private fun seg(flags: Int, seq: Int, ack: Int = 0, data: ByteArray = ByteArray(0), window: Int = 65535, mss: Int? = null): Packets.Tcp {
        val p = Packets.buildTcp(appIp, 40000, webIp, 80, seq, ack, flags, window, data, 0, data.size, mss)
        return Packets.parseTcp(p, Packets.parseIp4(p, p.size)!!)!!
    }

    private fun handshake(window: Int = 65535) {
        s.onSyn(seg(SYN, appIsn, window = window, mss = 1400))
        s.onUpstreamConnected(now)
        val synAck = out.removeAt(0)
        assertTrue(synAck.has(SYN) && synAck.has(ACK))
        assertEquals(ourIsn, synAck.seq)
        assertEquals(appIsn + 1, synAck.ack)
        assertEquals(TcpSession.MAX_MSS, synAck.mss)
        s.onAppSegment(seg(ACK, appIsn + 1, ourIsn + 1, window = window), now)
        assertTrue(out.isEmpty())
    }

    @Test fun handshakeThenAppDataGoesUpstreamAndIsAcked() {
        handshake()
        s.onAppSegment(seg(ACK, appIsn + 1, ourIsn + 1, "GET /".toByteArray()), now)
        assertEquals("GET /", up.written.toString())
        val ack = out.single()
        assertEquals(appIsn + 1 + 5, ack.ack)
        assertEquals(ourIsn + 1, ack.seq)
    }

    @Test fun retransmittedAppDataIsNotWrittenTwice() {
        handshake()
        val d = seg(ACK, appIsn + 1, ourIsn + 1, "abc".toByteArray())
        s.onAppSegment(d, now)
        s.onAppSegment(d, now) // same segment again
        assertEquals("abc", up.written.toString())
        assertEquals(2, out.size)
        assertEquals(appIsn + 4, out[1].ack) // repeated ACK
    }

    @Test fun upstreamDataIsCutToMssAndWindow() {
        handshake(window = 3000)
        s.onUpstreamData(ByteArray(5000) { 7 }, 0, 5000, now)
        // MSS 1400, window 3000 -> 1400 + 1400 + 200, then wait.
        assertEquals(listOf(1400, 1400, 200), out.map { it.payload.size })
        assertEquals(ourIsn + 1, out[0].seq)
        assertEquals(ourIsn + 1 + 2800, out[2].seq)
        out.clear()
        // The app acknowledges everything and opens its window again.
        s.onAppSegment(seg(ACK, appIsn + 1, ourIsn + 1 + 3000, window = 65535), now)
        assertEquals(listOf(1400, 600), out.map { it.payload.size })
    }

    @Test fun lostSegmentsAreResentAfterTimeout() {
        handshake()
        s.onUpstreamData(ByteArray(100) { 1 }, 0, 100, now)
        assertEquals(1, out.size)
        out.clear()
        now += 500
        s.onTimer(now)
        assertTrue(out.isEmpty()) // not yet
        now += 600
        s.onTimer(now)
        assertEquals(1, out.size)
        assertEquals(ourIsn + 1, out[0].seq)
        assertEquals(100, out[0].payload.size)
    }

    @Test fun zeroWindowIsProbed() {
        handshake(window = 0)
        s.onUpstreamData(ByteArray(10), 0, 10, now)
        assertTrue(out.isEmpty())
        now += 1100
        s.onTimer(now)
        assertEquals(1, out.single().payload.size)
    }

    @Test fun cleanCloseFromTheApp() {
        handshake()
        s.onAppSegment(seg(ACK or FIN, appIsn + 1, ourIsn + 1), now)
        assertTrue(up.shutdown)
        assertEquals(appIsn + 2, out.single().ack)
        out.clear()
        // The website finishes too.
        s.onUpstreamEof(now)
        val fin = out.single()
        assertTrue(fin.has(FIN))
        assertEquals(ourIsn + 1, fin.seq)
        s.onAppSegment(seg(ACK, appIsn + 2, ourIsn + 2), now)
        assertEquals(TcpSession.State.CLOSED, s.state)
        assertTrue(up.closed)
    }

    @Test fun upstreamCloseSendsFinAfterData() {
        handshake()
        s.onUpstreamData("bye".toByteArray(), 0, 3, now)
        s.onUpstreamEof(now)
        assertEquals(2, out.size)
        assertEquals("bye", String(out[0].payload))
        assertTrue(out[1].has(FIN))
        assertEquals(ourIsn + 4, out[1].seq)
    }

    @Test fun appResetClosesUpstream() {
        handshake()
        s.onAppSegment(seg(RST, appIsn + 1), now)
        assertEquals(TcpSession.State.CLOSED, s.state)
        assertTrue(up.closed)
    }

    @Test fun refusedConnectionResetsTheApp() {
        s.onSyn(seg(SYN, appIsn))
        s.onUpstreamFailed()
        val rst = out.single()
        assertTrue(rst.has(RST) && rst.has(ACK))
        assertEquals(appIsn + 1, rst.ack)
        assertEquals(TcpSession.State.CLOSED, s.state)
    }

    @Test fun slowUpstreamCausesBackpressure() {
        handshake()
        up.accept = 0
        repeat(50) { i -> s.onAppSegment(seg(ACK, appIsn + 1 + i * 1400, ourIsn + 1, ByteArray(1400)), now) }
        assertTrue(s.wantsUpstreamWrite())
        assertEquals(TcpSession.MAX_UP_BUFFER - 70_000, out.last().window) // the window shrinks as the buffer fills
        up.accept = Int.MAX_VALUE
        s.onUpstreamWritable()
        assertFalse(s.wantsUpstreamWrite())
        assertEquals(70_000, up.written.size())
    }

    @Test fun duplicateSynGetsSynAckAgain() {
        s.onSyn(seg(SYN, appIsn))
        s.onUpstreamConnected(now)
        out.clear()
        s.onAppSegment(seg(SYN, appIsn), now)
        assertTrue(out.single().has(SYN))
    }

    @Test fun connectTimeout() {
        s.onSyn(seg(SYN, appIsn))
        now += TcpSession.CONNECT_TIMEOUT + 1
        assertTrue(s.onTimer(now))
        assertTrue(out.single().has(RST))
    }

    @Test fun sequenceNumbersWrapAround() {
        val wrapSession = TcpSession(key, { p -> out += Packets.parseTcp(p, Packets.parseIp4(p, p.size)!!)!! }, -2, now)
        val u = FakeUpstream()
        wrapSession.upstream = u
        wrapSession.onSyn(seg(SYN, -10))
        wrapSession.onUpstreamConnected(now)
        out.clear()
        wrapSession.onAppSegment(seg(ACK, -9, -1, ByteArray(20)), now) // app seq crosses 0 inside this data
        assertEquals(20, u.written.size())
        assertEquals(11, out.single().ack) // -9 + 20 = 11
        out.clear()
        wrapSession.onUpstreamData(ByteArray(5), 0, 5, now)
        assertEquals(-1, out.single().seq) // our ISN -2, +1 for SYN
        wrapSession.onAppSegment(seg(ACK, 11, 4), now) // -1 + 5 = 4: wraps past 0
        out.clear()
        now += 5_000
        wrapSession.onTimer(now)
        assertTrue("nothing to resend once acked", out.isEmpty())
    }

    @Test fun resetForUnknownPackets() {
        val withAck = seg(ACK, 5, 99)
        val r1 = TcpSession.resetFor(appIp, webIp, withAck)!!
        val p1 = Packets.parseTcp(r1, Packets.parseIp4(r1, r1.size)!!)!!
        assertTrue(p1.has(RST))
        assertEquals(99, p1.seq)
        assertEquals(null, TcpSession.resetFor(appIp, webIp, seg(RST, 1)))
    }
}
