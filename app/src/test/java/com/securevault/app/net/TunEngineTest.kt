package com.securevault.app.net

import com.securevault.app.net.Packets.ACK
import com.securevault.app.net.Packets.FIN
import com.securevault.app.net.Packets.PSH
import com.securevault.app.net.Packets.RST
import com.securevault.app.net.Packets.SYN
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * The whole relay on the computer: real sockets to a local echo server, with this test
 * playing the vault app's TCP stack by hand on the tunnel side.
 */
class TunEngineTest {
    private val appIp = Packets.ip("10.111.222.1")
    private val dnsIp = Packets.ip("10.111.222.3")
    private val localhost = Packets.ip("127.0.0.1")
    private val fromEngine = LinkedBlockingQueue<ByteArray>()
    private val protected = mutableListOf<Any>()
    private lateinit var engine: TunEngine

    @Before fun setUp() {
        val resolver = DnsResolver(
            blocklist = { DomainBlocklist(setOf("ads.example.com")) },
            upstream = { q -> Dns.blockedResponse(q, Dns.parseQuestion(q)!!).also { it[it.size - 1] = 7 } },
        )
        engine = TunEngine(
            writeTun = { fromEngine.add(it) },
            protector = object : Protector {
                override fun protect(s: Socket) = synchronized(protected) { protected.add(s); true }
                override fun protect(s: DatagramSocket) = synchronized(protected) { protected.add(s); true }
            },
            resolver = resolver,
            dnsIp = dnsIp,
            strict = { true },
        )
        engine.start()
    }

    @After fun tearDown() = engine.stop()

    private fun send(p: ByteArray) = engine.onTunPacket(p, p.size)

    private fun nextTcp(): Packets.Tcp {
        val p = fromEngine.poll(3, TimeUnit.SECONDS) ?: throw AssertionError("no packet from the engine")
        val ip = Packets.parseIp4(p, p.size)!!
        assertEquals(Packets.PROTO_TCP, ip.protocol)
        assertTrue(Packets.transportChecksumOk(p))
        return Packets.parseTcp(p, ip)!!
    }

    private fun nextUdp(): Pair<Packets.Ip4, Packets.Udp> {
        val p = fromEngine.poll(3, TimeUnit.SECONDS) ?: throw AssertionError("no packet from the engine")
        val ip = Packets.parseIp4(p, p.size)!!
        assertEquals(Packets.PROTO_UDP, ip.protocol)
        return ip to Packets.parseUdp(p, ip)!!
    }

    @Test fun tcpRelayToARealServer() {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val serverDone = thread {
            server.accept().use { c ->
                val buf = ByteArray(5)
                var got = 0
                while (got < 5) got += c.getInputStream().read(buf, got, 5 - got)
                c.getOutputStream().write(String(buf).uppercase().toByteArray())
                c.shutdownOutput()
                c.getInputStream().read() // wait for the app's FIN
            }
        }
        val port = server.localPort
        fun tcp(flags: Int, seq: Int, ack: Int, data: ByteArray = ByteArray(0)) =
            Packets.buildTcp(appIp, 40001, localhost, port, seq, ack, flags, 65535, data, 0, data.size, if (flags == SYN) 1460 else null)

        send(tcp(SYN, 100, 0))
        val synAck = nextTcp()
        assertTrue(synAck.has(SYN) && synAck.has(ACK))
        assertEquals(101, synAck.ack)
        var ourAck = synAck.seq + 1
        send(tcp(ACK, 101, ourAck))
        send(tcp(ACK or PSH, 101, ourAck, "hello".toByteArray()))

        val received = ByteArrayOutputStream()
        var sawFin = false
        val deadline = System.currentTimeMillis() + 5_000
        while (!sawFin && System.currentTimeMillis() < deadline) {
            val t = nextTcp()
            if (t.payload.isNotEmpty()) {
                received.write(t.payload)
                ourAck = t.seq + t.payload.size
                send(tcp(ACK, 106, ourAck))
            }
            if (t.has(FIN)) {
                sawFin = true
                ourAck = t.seq + t.payload.size + 1
                send(tcp(ACK or FIN, 106, ourAck))
            }
        }
        assertEquals("HELLO", received.toString())
        assertTrue("server closed", sawFin)
        serverDone.join(3_000)
        server.close()
        assertTrue("the relay socket was protected", protected.any { it is Socket })
    }

    @Test fun dnsOverUdpIsFiltered() {
        send(Packets.buildUdp(appIp, 5000, dnsIp, 53, Dns.buildQuery(77, "x.ads.example.com", Dns.TYPE_A)))
        val (ip, u) = nextUdp()
        assertEquals(dnsIp, ip.src) // the answer comes from the address the app asked
        assertEquals(53, u.srcPort)
        assertEquals(5000, u.dstPort)
        assertEquals(77, Packets.u16(u.payload, 0))
        assertArrayEquals(ByteArray(4), u.payload.copyOfRange(u.payload.size - 4, u.payload.size))
    }

    @Test fun dnsToAnyAddressIsCaught() {
        // An app with a hardcoded resolver (8.8.8.8) still goes through the filter.
        val google = Packets.ip("8.8.8.8")
        send(Packets.buildUdp(appIp, 5001, google, 53, Dns.buildQuery(1, "good.com", Dns.TYPE_A)))
        val (ip, u) = nextUdp()
        assertEquals(google, ip.src)
        assertEquals(7, u.payload.last().toInt()) // from our fake upstream, not from 8.8.8.8
    }

    @Test fun dnsOverTcpIsAnswered() {
        fun tcp(flags: Int, seq: Int, ack: Int, data: ByteArray = ByteArray(0)) =
            Packets.buildTcp(appIp, 40002, dnsIp, 53, seq, ack, flags, 65535, data, 0, data.size)
        send(tcp(SYN, 1, 0))
        val synAck = nextTcp()
        val q = Dns.buildQuery(9, "ads.example.com", Dns.TYPE_A)
        val framed = byteArrayOf(0, q.size.toByte()) + q
        send(tcp(ACK or PSH, 2, synAck.seq + 1, framed))
        var answer: Packets.Tcp? = null
        repeat(3) { if (answer == null) nextTcp().let { if (it.payload.isNotEmpty()) answer = it } }
        assertNotNull(answer)
        val body = answer!!.payload
        assertEquals(body.size - 2, Packets.u16(body, 0))
        assertEquals(9, Packets.u16(body, 2))
    }

    @Test fun strictModeResetsDnsOverTlsAndTunnelAddresses() {
        send(Packets.buildTcp(appIp, 40003, Packets.ip("1.1.1.1"), 853, 1, 0, SYN, 65535))
        assertTrue(nextTcp().has(RST))
        send(Packets.buildTcp(appIp, 40004, dnsIp, 853, 1, 0, SYN, 65535)) // Android's private-DNS probe
        assertTrue(nextTcp().has(RST))
    }

    @Test fun udpRelay() {
        val echo = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        thread {
            val p = DatagramPacket(ByteArray(100), 100)
            echo.receive(p)
            echo.send(DatagramPacket(p.data.copyOf(p.length).reversedArray(), p.length, p.socketAddress))
        }
        send(Packets.buildUdp(appIp, 6000, localhost, echo.localPort, byteArrayOf(1, 2, 3)))
        val (ip, u) = nextUdp()
        assertEquals(localhost, ip.src)
        assertEquals(echo.localPort, u.srcPort)
        assertEquals(6000, u.dstPort)
        assertArrayEquals(byteArrayOf(3, 2, 1), u.payload)
        echo.close()
    }

    /** Regression: a UDP flood (QUIC download) used to keep the engine busy forever, so DNS never answered. */
    @Test fun aUdpFloodDoesNotStarveDns() {
        engine.stop()
        engine = TunEngine(
            // Slower than the flood, like a busy phone.
            writeTun = { p -> val end = System.nanoTime() + 50_000; while (System.nanoTime() < end) Unit; fromEngine.add(p) },
            protector = object : Protector {
                override fun protect(s: Socket) = true
                override fun protect(s: DatagramSocket) = true
            },
            resolver = DnsResolver(blocklist = { DomainBlocklist(setOf("ads.example.com")) }, upstream = { throw java.io.IOException() }),
            dnsIp = dnsIp,
            strict = { false },
        )
        engine.start()
        val server = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val flooding = java.util.concurrent.atomic.AtomicBoolean(true)
        val flooder = thread {
            val first = DatagramPacket(ByteArray(100), 100)
            server.receive(first)
            val data = ByteArray(200)
            while (flooding.get()) runCatching { server.send(DatagramPacket(data, data.size, first.socketAddress)) }
        }
        try {
            send(Packets.buildUdp(appIp, 6001, localhost, server.localPort, byteArrayOf(1)))
            Thread.sleep(300) // let the flood build up
            send(Packets.buildUdp(appIp, 5001, dnsIp, 53, Dns.buildQuery(9, "x.ads.example.com", Dns.TYPE_A)))
            val deadline = System.currentTimeMillis() + 3_000
            var answered = false
            while (!answered && System.currentTimeMillis() < deadline) {
                val p = fromEngine.poll(100, TimeUnit.MILLISECONDS) ?: continue
                val ip = Packets.parseIp4(p, p.size) ?: continue
                if (ip.protocol == Packets.PROTO_UDP && Packets.parseUdp(p, ip)?.srcPort == 53) answered = true
            }
            assertTrue("DNS must still be answered during a UDP flood", answered)
        } finally {
            flooding.set(false)
            server.close()
            flooder.join(2_000)
            fromEngine.clear()
        }
    }

    @Test fun strayPacketsGetReset() {
        send(Packets.buildTcp(appIp, 40005, localhost, 9, 50, 60, ACK, 65535))
        val r = nextTcp()
        assertTrue(r.has(RST))
        assertEquals(60, r.seq)
    }
}
