package com.securevault.app.net

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.IOException

class PacketsTest {
    private val app = Packets.ip("10.111.222.1")
    private val web = Packets.ip("93.184.216.34")

    @Test fun tcpRoundTripKeepsEveryField() {
        val data = "hello".toByteArray()
        val p = Packets.buildTcp(app, 40000, web, 443, seq = -5, ack = 77, flags = Packets.SYN or Packets.ACK, window = 1234, payload = data, len = data.size, mss = 1460)
        assertTrue(Packets.ipChecksumOk(p))
        assertTrue(Packets.transportChecksumOk(p))
        val ip = Packets.parseIp4(p, p.size)!!
        assertEquals(Packets.PROTO_TCP, ip.protocol)
        assertEquals(app, ip.src)
        assertEquals(web, ip.dst)
        val t = Packets.parseTcp(p, ip)!!
        assertEquals(40000, t.srcPort)
        assertEquals(443, t.dstPort)
        assertEquals(-5, t.seq) // 0xFFFFFFFB: wraps correctly
        assertEquals(77, t.ack)
        assertTrue(t.has(Packets.SYN) && t.has(Packets.ACK))
        assertEquals(1234, t.window)
        assertEquals(1460, t.mss)
        assertArrayEquals(data, t.payload)
    }

    @Test fun udpRoundTrip() {
        val data = byteArrayOf(1, 2, 3)
        val p = Packets.buildUdp(app, 5353, web, 53, data)
        assertTrue(Packets.transportChecksumOk(p))
        val ip = Packets.parseIp4(p, p.size)!!
        val u = Packets.parseUdp(p, ip)!!
        assertEquals(5353, u.srcPort)
        assertEquals(53, u.dstPort)
        assertArrayEquals(data, u.payload)
    }

    @Test fun rejectsIpv6FragmentsAndJunk() {
        val v6 = ByteArray(60).also { it[0] = 0x60 }
        assertNull(Packets.parseIp4(v6, v6.size))
        val frag = Packets.buildUdp(app, 1, web, 2, byteArrayOf(9)).also { it[6] = 0x20 } // more-fragments flag
        assertNull(Packets.parseIp4(frag, frag.size))
        assertNull(Packets.parseIp4(ByteArray(10), 10))
        val short = Packets.buildTcp(app, 1, web, 2, 0, 0, Packets.ACK, 0)
        assertNull(Packets.parseIp4(short, short.size - 1)) // length field says more than we got
    }

    @Test fun ipTextConversions() {
        assertEquals("10.111.222.3", Packets.ipText(Packets.ip("10.111.222.3")))
        assertEquals("255.0.0.1", Packets.ipText(Packets.ip("255.0.0.1")))
    }
}

class DnsTest {
    @Test fun parsesAQuestion() {
        val q = Dns.buildQuery(0x1234, "Ads.Example.COM", Dns.TYPE_A)
        val p = Dns.parseQuestion(q)!!
        assertEquals(0x1234, p.id)
        assertEquals("ads.example.com", p.name)
        assertEquals(Dns.TYPE_A, p.type)
    }

    @Test fun blockedAAnswerIsZeroAddress() {
        val q = Dns.buildQuery(7, "ads.example.com", Dns.TYPE_A)
        val r = Dns.blockedResponse(q, Dns.parseQuestion(q)!!)
        assertEquals(7, Packets.u16(r, 0))
        assertTrue((Packets.u16(r, 2) and 0x8000) != 0) // it is a response
        assertEquals(Dns.RCODE_OK, Dns.rcode(r))
        assertEquals(1, Packets.u16(r, 6)) // one answer
        assertArrayEquals(ByteArray(4), r.copyOfRange(r.size - 4, r.size))
        assertEquals(300L, Dns.minAnswerTtl(r))
        assertEquals("ads.example.com", Dns.responseQuestionName(r))
    }

    @Test fun noDataAndServFail() {
        val q = Dns.buildQuery(9, "example.com", Dns.TYPE_AAAA)
        val p = Dns.parseQuestion(q)!!
        val nd = Dns.noDataResponse(q, p)
        assertEquals(0, Packets.u16(nd, 6))
        assertEquals(Dns.RCODE_OK, Dns.rcode(nd))
        assertEquals(Dns.RCODE_SERVFAIL, Dns.rcode(Dns.servFail(q, p)))
        assertEquals(Dns.RCODE_NXDOMAIN, Dns.rcode(Dns.nxDomain(q, p)))
    }

    @Test fun readsCompressedCnameAndTtl() {
        val r = cnameAnswer(id = 1, name = "metrics.shop.com", target = "tracker.example.net", ttl = 120)
        assertEquals(listOf("tracker.example.net"), Dns.cnameTargets(r))
        assertEquals(60L, Dns.minAnswerTtl(r)) // the A record has TTL 60
    }

    @Test fun rejectsResponsesAndMalformedQueries() {
        val q = Dns.buildQuery(1, "example.com", Dns.TYPE_A)
        val asResponse = q.copyOf().also { Packets.put16(it, 2, 0x8100) }
        assertNull(Dns.parseQuestion(asResponse))
        assertNull(Dns.parseQuestion(q.copyOf(14))) // cut in the middle of the name
        val pointerInQuestion = q.copyOf().also { it[12] = 0xC0.toByte() }
        assertNull(Dns.parseQuestion(pointerInQuestion))
    }

    @Test fun pointerLoopDoesNotHang() {
        val q = Dns.buildQuery(1, "a.com", Dns.TYPE_A)
        Packets.put16(q, 2, 0x8180)
        Packets.put16(q, 6, 1)
        val m = ByteArrayOutputStream()
        m.write(q)
        m.write(byteArrayOf(0xC0.toByte(), 0x0C, 0, 5, 0, 1, 0, 0, 0, 10, 0, 2)) // CNAME, rdata 2 bytes
        val self = m.size()
        m.write(byteArrayOf((0xC0 or (self ushr 8)).toByte(), self.toByte())) // rdata points at itself
        assertEquals(emptyList<String>(), Dns.cnameTargets(m.toByteArray()))
    }

    @Test fun truncationKeepsQuestionAndSetsFlag() {
        val r = cnameAnswer(5, "big.example.com", "x.example.net", 30)
        val t = Dns.truncated(r)!!
        assertTrue((Packets.u16(t, 2) and 0x0200) != 0)
        assertEquals(0, Packets.u16(t, 6))
        assertEquals("big.example.com", Dns.responseQuestionName(t))
    }

    companion object {
        /** A response: question [name], answer 1 = CNAME -> [target] (TTL [ttl]), answer 2 = A 1.2.3.4 (TTL 60). */
        fun cnameAnswer(id: Int, name: String, target: String, ttl: Int): ByteArray {
            val q = Dns.buildQuery(id, name, Dns.TYPE_A)
            val out = ByteArrayOutputStream()
            out.write(q)
            val b = out.toByteArray()
            Packets.put16(b, 2, 0x8180)
            Packets.put16(b, 6, 2)
            val o = ByteArrayOutputStream()
            o.write(b)
            // CNAME record, name = pointer to question
            o.write(byteArrayOf(0xC0.toByte(), 0x0C, 0, Dns.TYPE_CNAME.toByte(), 0, 1))
            o.write(byteArrayOf((ttl ushr 24).toByte(), (ttl ushr 16).toByte(), (ttl ushr 8).toByte(), ttl.toByte()))
            val tgt = ByteArrayOutputStream()
            target.split('.').forEach { tgt.write(it.length); tgt.write(it.toByteArray()) }
            tgt.write(0)
            val t = tgt.toByteArray()
            o.write(byteArrayOf(0, t.size.toByte()))
            val targetOffset = o.size()
            o.write(t)
            // A record, name = pointer to the CNAME target
            o.write(byteArrayOf((0xC0 or (targetOffset ushr 8)).toByte(), targetOffset.toByte(), 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4))
            return o.toByteArray()
        }
    }
}

class DomainBlocklistTest {
    @Test fun parsesEveryListFormat() {
        assertEquals("ads.example.com", DomainBlocklist.parseLine("ads.example.com"))
        assertEquals("ads.example.com", DomainBlocklist.parseLine("0.0.0.0 ads.example.com"))
        assertEquals("ads.example.com", DomainBlocklist.parseLine("127.0.0.1\tAds.Example.com  # comment"))
        assertEquals("ads.example.com", DomainBlocklist.parseLine("||ads.example.com^"))
        assertNull(DomainBlocklist.parseLine("# comment"))
        assertNull(DomainBlocklist.parseLine("! adblock comment"))
        assertNull(DomainBlocklist.parseLine("0.0.0.0 localhost"))
        assertNull(DomainBlocklist.parseLine("0.0.0.0 0.0.0.0"))
        assertNull(DomainBlocklist.parseLine("||ads.example.com^\$third-party"))
        assertNull(DomainBlocklist.parseLine("*.example.com"))
        assertNull(DomainBlocklist.parseLine("1.2.3.4"))
        assertNull(DomainBlocklist.parseLine("nodot"))
        assertNull(DomainBlocklist.parseLine("bad domain.com"))
    }

    @Test fun blocksSubdomainsAndAllowWins() {
        val l = DomainBlocklist(setOf("doubleclick.net", "tracker.shop.com"), allowed = setOf("ok.doubleclick.net"))
        assertTrue(l.isBlocked("doubleclick.net"))
        assertTrue(l.isBlocked("ad.g.doubleclick.net"))
        assertTrue(l.isBlocked("AD.DoubleClick.NET."))
        assertFalse(l.isBlocked("ok.doubleclick.net"))
        assertFalse(l.isBlocked("x.ok.doubleclick.net"))
        assertFalse(l.isBlocked("notdoubleclick.net"))
        assertFalse(l.isBlocked("shop.com")) // the parent of a blocked name is not blocked
        assertTrue(l.isBlocked("a.tracker.shop.com"))
    }

    @Test fun cleansWhatUsersType() {
        assertEquals("ads.example.com", DomainBlocklist.normalizeUserDomain("https://Ads.Example.com/path?x=1"))
        assertEquals("example.com", DomainBlocklist.normalizeUserDomain("*.example.com"))
        assertEquals("example.com", DomainBlocklist.normalizeUserDomain("example.com:8080"))
        assertNull(DomainBlocklist.normalizeUserDomain("not a domain"))
    }

    @Test fun parsesAHagezisStyleFile() {
        val text = "# Title: test\n#\ntelemetry.001-studio.com\nad.001zb.com\n\n"
        val set = HashSet<String>()
        assertEquals(2, DomainBlocklist.parseInto(text.lineSequence()) { set += it })
        assertTrue("ad.001zb.com" in set)
    }

    @Test fun compactSetMatchesLikeAPlainSet() {
        val b = CompactDomainSet.Builder()
        val names = (1..20_000).map { "host$it.example$it.com" }
        names.forEach { b.add(it) }
        names.take(100).forEach { b.add(it) } // duplicates are merged
        val set = b.build()
        assertEquals(20_000, set.size)
        assertTrue(names.all { it in set })
        assertFalse("host1.example2.com" in set)
        assertFalse("example1.com" in set)
        val list = DomainBlocklist(listOf(set), SmallDomainSet(setOf("ok.host5.example5.com")))
        assertTrue(list.isBlocked("deep.sub.host7.example7.com"))
        assertFalse(list.isBlocked("ok.host5.example5.com"))

        val f = java.io.File.createTempFile("list", ".bin")
        set.writeTo(f)
        val back = CompactDomainSet.readFrom(f)!!
        assertEquals(20_000, back.size)
        assertTrue(names.all { it in back })
        f.writeBytes(f.readBytes().copyOf(100)) // damaged file
        assertEquals(null, CompactDomainSet.readFrom(f))
        f.delete()
    }
}

class DnsResolverTest {
    private var upstreamCalls = 0
    private var upstreamAnswer: (ByteArray) -> ByteArray = { q ->
        upstreamCalls++
        // Echo the question back as a response with one A record (TTL 120).
        val p = Dns.parseQuestion(q)!!
        val r = Dns.blockedResponse(q, p) // same layout as a real one-answer reply
        val ttlOff = p.end + 6
        Packets.put32(r, ttlOff, 120)
        r[r.size - 1] = 9 // 0.0.0.9, so it differs from a blocked answer
        r
    }
    private var now = 1_000_000L
    private val list = DomainBlocklist(setOf("ads.example.com", "tracker.example.net"))
    private val resolver = DnsResolver({ list }, { upstreamAnswer(it) }, clock = { now })

    @Test fun blocksListedNamesWithoutAskingUpstream() {
        val r = resolver.resolve(Dns.buildQuery(5, "x.ads.example.com", Dns.TYPE_A))!!
        assertEquals(5, Packets.u16(r, 0))
        assertArrayEquals(ByteArray(4), r.copyOfRange(r.size - 4, r.size))
        assertEquals(0, upstreamCalls)
        assertEquals(1L, resolver.stats.blockedCount.get())
        assertEquals(listOf("x.ads.example.com"), resolver.stats.recentBlocked())
    }

    @Test fun countsBlocksDoneByTheDnsServer() {
        upstreamAnswer = { q -> Dns.blockedResponse(q, Dns.parseQuestion(q)!!) } // server says 0.0.0.0
        val r = resolver.resolve(Dns.buildQuery(7, "server-blocked.com", Dns.TYPE_A))!!
        assertArrayEquals(ByteArray(4), r.copyOfRange(r.size - 4, r.size))
        assertEquals(1L, resolver.stats.blockedCount.get())
        resolver.resolve(Dns.buildQuery(8, "good.com", Dns.TYPE_A).also { upstreamAnswer = { q ->
            val r2 = Dns.blockedResponse(q, Dns.parseQuestion(q)!!); r2[r2.size - 1] = 9; r2 } })
        assertEquals(1L, resolver.stats.blockedCount.get())
    }

    @Test fun forwardsAndCachesWithTheRightId() {
        val a = resolver.resolve(Dns.buildQuery(11, "good.com", Dns.TYPE_A))!!
        val b = resolver.resolve(Dns.buildQuery(22, "good.com", Dns.TYPE_A))!!
        assertEquals(11, Packets.u16(a, 0))
        assertEquals(22, Packets.u16(b, 0))
        assertEquals(1, upstreamCalls) // second one came from the cache
        now += 121_000 // past the TTL
        resolver.resolve(Dns.buildQuery(33, "good.com", Dns.TYPE_A))
        assertEquals(2, upstreamCalls)
    }

    @Test fun sendsIdZeroUpstream() {
        var seenId = -1
        upstreamAnswer = { q -> seenId = Packets.u16(q, 0); Dns.blockedResponse(q, Dns.parseQuestion(q)!!) }
        resolver.resolve(Dns.buildQuery(4242, "good.com", Dns.TYPE_A))
        assertEquals(0, seenId)
    }

    @Test fun hidesIpv6Answers() {
        val r = resolver.resolve(Dns.buildQuery(1, "good.com", Dns.TYPE_AAAA))!!
        assertEquals(0, Packets.u16(r, 6))
        assertEquals(0, upstreamCalls)
    }

    @Test fun upstreamFailureIsServfailNotPlainDns() {
        upstreamAnswer = { throw IOException("offline") }
        val r = resolver.resolve(Dns.buildQuery(1, "good.com", Dns.TYPE_A))!!
        assertEquals(Dns.RCODE_SERVFAIL, Dns.rcode(r))
    }

    @Test fun mismatchedAnswerIsRejected() {
        upstreamAnswer = { Dns.blockedResponse(Dns.buildQuery(0, "evil.com", Dns.TYPE_A), Dns.parseQuestion(Dns.buildQuery(0, "evil.com", Dns.TYPE_A))!!) }
        val r = resolver.resolve(Dns.buildQuery(1, "good.com", Dns.TYPE_A))!!
        assertEquals(Dns.RCODE_SERVFAIL, Dns.rcode(r))
    }

    @Test fun blocksCnameCloakedTrackers() {
        upstreamAnswer = { q -> DnsTest.cnameAnswer(0, Dns.parseQuestion(q)!!.name, "tracker.example.net", 300) }
        val r = resolver.resolve(Dns.buildQuery(3, "metrics.shop.com", Dns.TYPE_A))!!
        assertArrayEquals(ByteArray(4), r.copyOfRange(r.size - 4, r.size))
        assertEquals(1L, resolver.stats.blockedCount.get())
    }

    @Test fun firefoxCanaryIsNxdomain() {
        val r = resolver.resolve(Dns.buildQuery(1, DnsResolver.FIREFOX_CANARY, Dns.TYPE_A))!!
        assertEquals(Dns.RCODE_NXDOMAIN, Dns.rcode(r))
    }

    @Test fun dropsGarbage() {
        assertNull(resolver.resolve(byteArrayOf(1, 2, 3)))
    }
}
