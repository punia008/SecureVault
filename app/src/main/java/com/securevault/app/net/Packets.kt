package com.securevault.app.net

/**
 * IPv4, TCP and UDP packets for the vault VPN tunnel.
 * Plain Kotlin with no Android calls, so every function runs in JVM unit tests.
 * Sequence numbers are kept as Int: subtracting two of them gives the right signed
 * distance even when the 32-bit counter wraps around.
 */
object Packets {
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    const val FIN = 0x01
    const val SYN = 0x02
    const val RST = 0x04
    const val PSH = 0x08
    const val ACK = 0x10

    private const val IP_HEADER = 20
    private const val TCP_HEADER = 20
    private const val UDP_HEADER = 8

    /** The IPv4 header fields the engine needs. */
    class Ip4(
        val headerLen: Int,
        val totalLen: Int,
        val protocol: Int,
        val src: Int,
        val dst: Int,
    )

    class Tcp(
        val srcPort: Int,
        val dstPort: Int,
        val seq: Int,
        val ack: Int,
        val flags: Int,
        val window: Int,
        /** Maximum segment size the sender asked for (SYN only), or null. */
        val mss: Int?,
        val payload: ByteArray,
    ) {
        fun has(flag: Int) = (flags and flag) != 0
    }

    class Udp(val srcPort: Int, val dstPort: Int, val payload: ByteArray)

    /** Reads an IPv4 header. Returns null for IPv6, fragments, or anything malformed. */
    fun parseIp4(b: ByteArray, len: Int): Ip4? {
        if (len < IP_HEADER) return null
        if ((b[0].toInt() and 0xF0) != 0x40) return null
        val ihl = (b[0].toInt() and 0x0F) * 4
        if (ihl < IP_HEADER || ihl > len) return null
        val total = u16(b, 2)
        if (total < ihl || total > len) return null
        // More-fragments flag or a fragment offset: the tunnel MTU is 1500, so real apps don't send these.
        if ((u16(b, 6) and 0x3FFF) != 0) return null
        return Ip4(ihl, total, b[9].toInt() and 0xFF, s32(b, 12), s32(b, 16))
    }

    fun parseTcp(b: ByteArray, ip: Ip4): Tcp? {
        val o = ip.headerLen
        val segLen = ip.totalLen - o
        if (segLen < TCP_HEADER) return null
        val dataOff = ((b[o + 12].toInt() and 0xF0) shr 4) * 4
        if (dataOff < TCP_HEADER || dataOff > segLen) return null
        var mss: Int? = null
        var i = o + TCP_HEADER
        val optEnd = o + dataOff
        while (i < optEnd) {
            val kind = b[i].toInt() and 0xFF
            if (kind == 0) break // end of options
            if (kind == 1) { i++; continue } // no-op padding
            if (i + 1 >= optEnd) break
            val l = b[i + 1].toInt() and 0xFF
            if (l < 2 || i + l > optEnd) break
            if (kind == 2 && l == 4) mss = u16(b, i + 2)
            i += l
        }
        return Tcp(
            srcPort = u16(b, o),
            dstPort = u16(b, o + 2),
            seq = s32(b, o + 4),
            ack = s32(b, o + 8),
            flags = b[o + 13].toInt() and 0x3F,
            window = u16(b, o + 14),
            mss = mss,
            payload = b.copyOfRange(o + dataOff, ip.totalLen),
        )
    }

    fun parseUdp(b: ByteArray, ip: Ip4): Udp? {
        val o = ip.headerLen
        if (ip.totalLen - o < UDP_HEADER) return null
        val udpLen = u16(b, o + 4)
        if (udpLen < UDP_HEADER || o + udpLen > ip.totalLen) return null
        return Udp(u16(b, o), u16(b, o + 2), b.copyOfRange(o + UDP_HEADER, o + udpLen))
    }

    /** Builds a full IPv4 + TCP packet. [mss] adds the MSS option (used on SYN-ACK). */
    fun buildTcp(
        src: Int, srcPort: Int, dst: Int, dstPort: Int,
        seq: Int, ack: Int, flags: Int, window: Int,
        payload: ByteArray = EMPTY, off: Int = 0, len: Int = 0,
        mss: Int? = null,
    ): ByteArray {
        val tcpHeader = if (mss != null) TCP_HEADER + 4 else TCP_HEADER
        val tcpLen = tcpHeader + len
        val p = ByteArray(IP_HEADER + tcpLen)
        writeIp4Header(p, IP_HEADER + tcpLen, PROTO_TCP, src, dst)
        val o = IP_HEADER
        put16(p, o, srcPort)
        put16(p, o + 2, dstPort)
        put32(p, o + 4, seq)
        put32(p, o + 8, ack)
        p[o + 12] = ((tcpHeader / 4) shl 4).toByte()
        p[o + 13] = flags.toByte()
        put16(p, o + 14, window.coerceIn(0, 0xFFFF))
        if (mss != null) {
            p[o + 20] = 2
            p[o + 21] = 4
            put16(p, o + 22, mss)
        }
        if (len > 0) System.arraycopy(payload, off, p, o + tcpHeader, len)
        put16(p, o + 16, transportChecksum(p, PROTO_TCP, src, dst, o, tcpLen))
        return p
    }

    fun buildUdp(src: Int, srcPort: Int, dst: Int, dstPort: Int, payload: ByteArray, off: Int = 0, len: Int = payload.size): ByteArray {
        val udpLen = UDP_HEADER + len
        val p = ByteArray(IP_HEADER + udpLen)
        writeIp4Header(p, IP_HEADER + udpLen, PROTO_UDP, src, dst)
        val o = IP_HEADER
        put16(p, o, srcPort)
        put16(p, o + 2, dstPort)
        put16(p, o + 4, udpLen)
        System.arraycopy(payload, off, p, o + UDP_HEADER, len)
        val sum = transportChecksum(p, PROTO_UDP, src, dst, o, udpLen)
        put16(p, o + 6, if (sum == 0) 0xFFFF else sum) // 0 means "no checksum" in UDP
        return p
    }

    /** True when the IPv4 header checksum is right. Used by tests. */
    fun ipChecksumOk(p: ByteArray): Boolean = fold(sum(p, 0, IP_HEADER, 0)) == 0

    /** True when the TCP or UDP checksum (with the pseudo-header) is right. Used by tests. */
    fun transportChecksumOk(p: ByteArray): Boolean {
        val ip = parseIp4(p, p.size) ?: return false
        val len = ip.totalLen - ip.headerLen
        return fold(pseudoSum(ip.src, ip.dst, ip.protocol, len) + sum(p, ip.headerLen, len, 0)) == 0
    }

    private var nextId = 1

    private fun writeIp4Header(p: ByteArray, total: Int, proto: Int, src: Int, dst: Int) {
        p[0] = 0x45
        put16(p, 2, total)
        put16(p, 4, synchronized(this) { nextId = (nextId + 1) and 0xFFFF; nextId })
        put16(p, 6, 0x4000) // don't fragment
        p[8] = 64 // time to live
        p[9] = proto.toByte()
        put32(p, 12, src)
        put32(p, 16, dst)
        put16(p, 10, fold(sum(p, 0, IP_HEADER, 0)))
    }

    private fun transportChecksum(p: ByteArray, proto: Int, src: Int, dst: Int, off: Int, len: Int): Int =
        fold(pseudoSum(src, dst, proto, len) + sum(p, off, len, 0))

    private fun pseudoSum(src: Int, dst: Int, proto: Int, len: Int): Long =
        ((src ushr 16).toLong() + (src and 0xFFFF) + (dst ushr 16) + (dst and 0xFFFF) + proto + len)

    private fun sum(b: ByteArray, off: Int, len: Int, start: Long): Long {
        var s = start
        var i = off
        val end = off + len
        while (i + 1 < end) {
            s += ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) s += (b[i].toInt() and 0xFF) shl 8
        return s
    }

    private fun fold(sum: Long): Int {
        var s = sum
        while ((s ushr 16) != 0L) s = (s and 0xFFFF) + (s ushr 16)
        return (s.inv() and 0xFFFF).toInt()
    }

    fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

    fun s32(b: ByteArray, o: Int) =
        ((b[o].toInt() and 0xFF) shl 24) or ((b[o + 1].toInt() and 0xFF) shl 16) or
            ((b[o + 2].toInt() and 0xFF) shl 8) or (b[o + 3].toInt() and 0xFF)

    fun put16(b: ByteArray, o: Int, v: Int) {
        b[o] = (v ushr 8).toByte()
        b[o + 1] = v.toByte()
    }

    fun put32(b: ByteArray, o: Int, v: Int) {
        b[o] = (v ushr 24).toByte()
        b[o + 1] = (v ushr 16).toByte()
        b[o + 2] = (v ushr 8).toByte()
        b[o + 3] = v.toByte()
    }

    /** "10.111.222.3" -> Int. Only for constants and tests. */
    fun ip(text: String): Int {
        val parts = text.split('.').map { it.toInt() }
        require(parts.size == 4 && parts.all { it in 0..255 }) { "bad IPv4 address: $text" }
        return (parts[0] shl 24) or (parts[1] shl 16) or (parts[2] shl 8) or parts[3]
    }

    fun ipText(v: Int) = "${v ushr 24}.${(v ushr 16) and 0xFF}.${(v ushr 8) and 0xFF}.${v and 0xFF}"

    fun ipBytes(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

    val EMPTY = ByteArray(0)
}
