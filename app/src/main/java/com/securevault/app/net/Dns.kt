package com.securevault.app.net

/**
 * Just enough of the DNS wire format (RFC 1035) for a filtering resolver:
 * read the question, read answer names and TTLs, and build blocked / empty / failure replies.
 * Plain Kotlin, unit-tested.
 */
object Dns {
    const val TYPE_A = 1
    const val TYPE_CNAME = 5
    const val TYPE_AAAA = 28
    const val TYPE_HTTPS = 65

    const val RCODE_OK = 0
    const val RCODE_SERVFAIL = 2
    const val RCODE_NXDOMAIN = 3

    private const val HEADER = 12

    class Question(
        val id: Int,
        /** Lower case, no trailing dot. */
        val name: String,
        val type: Int,
        val qclass: Int,
        /** Offset just after the question; the header plus question bytes are copied into replies. */
        val end: Int,
    )

    /** Reads a standard query with exactly one question. Returns null for anything else. */
    fun parseQuestion(m: ByteArray): Question? {
        if (m.size < HEADER + 5) return null
        val flags = Packets.u16(m, 2)
        if ((flags and 0x8000) != 0) return null // a response, not a query
        if (((flags ushr 11) and 0xF) != 0) return null // only standard queries (opcode 0)
        if (Packets.u16(m, 4) != 1) return null
        val (name, after) = readName(m, HEADER, allowPointers = false) ?: return null
        if (after + 4 > m.size) return null
        return Question(Packets.u16(m, 0), name, Packets.u16(m, after), Packets.u16(m, after + 2), after + 4)
    }

    /** Blocked: A gets 0.0.0.0, AAAA gets ::, other types get an empty answer. */
    fun blockedResponse(query: ByteArray, q: Question): ByteArray = when (q.type) {
        TYPE_A -> reply(query, q, RCODE_OK, answer = ByteArray(4))
        TYPE_AAAA -> reply(query, q, RCODE_OK, answer = ByteArray(16))
        else -> reply(query, q, RCODE_OK)
    }

    /** "No records of this type": used to switch IPv6 answers off, because the tunnel is IPv4 only. */
    fun noDataResponse(query: ByteArray, q: Question) = reply(query, q, RCODE_OK)

    fun servFail(query: ByteArray, q: Question) = reply(query, q, RCODE_SERVFAIL)

    fun nxDomain(query: ByteArray, q: Question) = reply(query, q, RCODE_NXDOMAIN)

    /**
     * The same answer cut down to header + question with the "truncated" flag set.
     * The app then asks again over TCP, which the engine also answers.
     */
    fun truncated(m: ByteArray): ByteArray? {
        if (m.size < HEADER || Packets.u16(m, 4) != 1) return null
        val end = (skipName(m, HEADER) ?: return null) + 4
        if (end > m.size) return null
        val r = m.copyOf(end)
        Packets.put16(r, 2, Packets.u16(m, 2) or 0x0200)
        Packets.put16(r, 6, 0)
        Packets.put16(r, 8, 0)
        Packets.put16(r, 10, 0)
        return r
    }

    fun withId(m: ByteArray, id: Int): ByteArray = m.copyOf().also { Packets.put16(it, 0, id) }

    fun rcode(m: ByteArray): Int = if (m.size < HEADER) -1 else m[3].toInt() and 0x0F

    /** The question name of a response, used to check that an upstream answer matches the query. */
    fun responseQuestionName(m: ByteArray): String? {
        if (m.size < HEADER || Packets.u16(m, 4) < 1) return null
        return readName(m, HEADER, allowPointers = true)?.first
    }

    /** Smallest TTL among the answer records, or null when there are no answers or the message is bad. */
    fun minAnswerTtl(m: ByteArray): Long? {
        var min: Long? = null
        forEachAnswer(m) { _, _, ttl, _, _ -> min = if (min == null) ttl else minOf(min!!, ttl) } ?: return null
        return min
    }

    /** CNAME targets in the answer section ("tracker cloaking" hides trackers behind a CNAME). */
    fun cnameTargets(m: ByteArray): List<String> {
        val out = mutableListOf<String>()
        forEachAnswer(m) { _, type, _, rdOff, _ ->
            if (type == TYPE_CNAME) readName(m, rdOff, allowPointers = true)?.let { out += it.first }
        }
        return out
    }

    /**
     * True if the answer has an address of 0.0.0.0 or ::. That is how filtering DNS servers
     * (AdGuard, our own blocked answers) say "blocked".
     */
    fun hasNullAddress(m: ByteArray): Boolean {
        var found = false
        forEachAnswer(m) { _, type, _, rdOff, rdLen ->
            if ((type == TYPE_A && rdLen == 4) || (type == TYPE_AAAA && rdLen == 16)) {
                if ((0 until rdLen).all { m[rdOff + it].toInt() == 0 }) found = true
            }
        }
        return found
    }

    private fun reply(query: ByteArray, q: Question, rcode: Int, answer: ByteArray? = null): ByteArray {
        val ansLen = if (answer != null) 12 + answer.size else 0
        val r = ByteArray(q.end + ansLen)
        System.arraycopy(query, 0, r, 0, q.end)
        val rd = Packets.u16(query, 2) and 0x0100 // keep "recursion desired"
        Packets.put16(r, 2, 0x8000 or rd or 0x0080 or rcode) // response + recursion available
        Packets.put16(r, 4, 1)
        Packets.put16(r, 6, if (answer != null) 1 else 0)
        Packets.put16(r, 8, 0)
        Packets.put16(r, 10, 0)
        if (answer != null) {
            var o = q.end
            Packets.put16(r, o, 0xC00C); o += 2 // name: pointer to the question name
            Packets.put16(r, o, q.type); o += 2
            Packets.put16(r, o, 1); o += 2 // class IN
            Packets.put32(r, o, BLOCKED_TTL); o += 4
            Packets.put16(r, o, answer.size); o += 2
            System.arraycopy(answer, 0, r, o, answer.size)
        }
        return r
    }

    /** Calls [f] (name offset, type, ttl, rdata offset, rdata length) for each answer. Null if malformed. */
    private inline fun forEachAnswer(m: ByteArray, f: (Int, Int, Long, Int, Int) -> Unit): Unit? {
        if (m.size < HEADER) return null
        val qd = Packets.u16(m, 4)
        val an = Packets.u16(m, 6)
        var o = HEADER
        repeat(qd) { o = skipName(m, o) ?: return null; o += 4 }
        repeat(an) {
            val nameOff = o
            o = skipName(m, o) ?: return null
            if (o + 10 > m.size) return null
            val type = Packets.u16(m, o)
            val ttl = Packets.s32(m, o + 4).toLong() and 0xFFFFFFFFL
            val rdLen = Packets.u16(m, o + 8)
            val rdOff = o + 10
            if (rdOff + rdLen > m.size) return null
            f(nameOff, type, ttl, rdOff, rdLen)
            o = rdOff + rdLen
        }
        return Unit
    }

    private fun skipName(m: ByteArray, start: Int): Int? {
        var o = start
        while (true) {
            if (o >= m.size) return null
            val l = m[o].toInt() and 0xFF
            when {
                l == 0 -> return o + 1
                (l and 0xC0) == 0xC0 -> return if (o + 2 <= m.size) o + 2 else null
                (l and 0xC0) != 0 -> return null
                else -> o += 1 + l
            }
        }
    }

    /** Reads a (possibly compressed) name. Returns the name and the offset after it in the original place. */
    private fun readName(m: ByteArray, start: Int, allowPointers: Boolean): Pair<String, Int>? {
        val sb = StringBuilder()
        var o = start
        var end = -1
        var jumps = 0
        while (true) {
            if (o >= m.size) return null
            val l = m[o].toInt() and 0xFF
            when {
                l == 0 -> {
                    if (end < 0) end = o + 1
                    break
                }
                (l and 0xC0) == 0xC0 -> {
                    if (!allowPointers || o + 1 >= m.size || ++jumps > 20) return null
                    if (end < 0) end = o + 2
                    o = ((l and 0x3F) shl 8) or (m[o + 1].toInt() and 0xFF)
                }
                (l and 0xC0) != 0 -> return null
                else -> {
                    if (o + 1 + l > m.size) return null
                    if (sb.isNotEmpty()) sb.append('.')
                    for (i in o + 1..o + l) sb.append((m[i].toInt() and 0xFF).toChar().lowercaseChar())
                    if (sb.length > 253) return null
                    o += 1 + l
                }
            }
        }
        return sb.toString() to end
    }

    /** Builds a query. Used by tests and the "test the shield" check. */
    fun buildQuery(id: Int, name: String, type: Int): ByteArray {
        val labels = name.trimEnd('.').split('.')
        val q = java.io.ByteArrayOutputStream()
        val h = ByteArray(HEADER)
        Packets.put16(h, 0, id)
        Packets.put16(h, 2, 0x0100) // recursion desired
        Packets.put16(h, 4, 1)
        q.write(h)
        labels.forEach { q.write(it.length); q.write(it.toByteArray(Charsets.US_ASCII)) }
        q.write(0)
        q.write(type ushr 8); q.write(type and 0xFF)
        q.write(0); q.write(1)
        return q.toByteArray()
    }

    private const val BLOCKED_TTL = 300
}
