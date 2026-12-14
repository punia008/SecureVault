package com.securevault.app.net

/** A set of domain names. */
interface DomainSet {
    operator fun contains(domain: String): Boolean
    val size: Int
}

/** For the user's own short lists. */
class SmallDomainSet(private val set: Set<String>) : DomainSet {
    override fun contains(domain: String) = domain in set
    override val size get() = set.size
}

/**
 * For the big downloaded lists: a sorted array of 64-bit hashes instead of strings.
 * 250,000 domains take about 2 MB instead of about 20 MB. With 64-bit hashes the chance
 * of a wrong match is about 1 in 70 trillion per lookup, so it is safe to ignore.
 */
class CompactDomainSet private constructor(private val hashes: LongArray) : DomainSet {
    override fun contains(domain: String) = hashes.binarySearch(hash(domain)) >= 0
    override val size get() = hashes.size

    class Builder {
        private var a = LongArray(4096)
        private var n = 0

        fun add(domain: String) {
            if (n == a.size) a = a.copyOf(a.size * 2)
            a[n++] = hash(domain)
        }

        fun build(): CompactDomainSet {
            val sorted = a.copyOf(n).also { it.sort() }
            var w = 0
            for (i in sorted.indices) if (i == 0 || sorted[i] != sorted[i - 1]) sorted[w++] = sorted[i]
            return CompactDomainSet(sorted.copyOf(w))
        }
    }

    /** Saves the hashes (about 8 bytes per domain), so the next start loads in milliseconds, not minutes. */
    fun writeTo(file: java.io.File) {
        val buf = java.nio.ByteBuffer.allocate(HEADER + hashes.size * 8)
        buf.putInt(MAGIC).putInt(hashes.size)
        buf.asLongBuffer().put(hashes)
        val tmp = java.io.File(file.parentFile, file.name + ".tmp")
        tmp.writeBytes(buf.array())
        if (!tmp.renameTo(file)) {
            tmp.delete()
            throw java.io.IOException("could not save ${file.name}")
        }
    }

    companion object {
        private const val MAGIC = 0x53564431 // "SVD1"
        private const val HEADER = 8

        /** Reads a file written by [writeTo]. Returns null if it is missing or damaged. */
        fun readFrom(file: java.io.File): CompactDomainSet? {
            if (!file.exists() || file.length() < HEADER) return null
            val buf = java.nio.ByteBuffer.wrap(file.readBytes())
            if (buf.getInt() != MAGIC) return null
            val n = buf.getInt()
            if (n < 0 || buf.remaining() != n * 8) return null
            val a = LongArray(n)
            buf.asLongBuffer().get(a)
            for (i in 1 until n) if (a[i] <= a[i - 1]) return null // must be sorted and unique
            return CompactDomainSet(a)
        }

        /** FNV-1a over the characters, then a strong final mix (from SplitMix64). */
        fun hash(s: String): Long {
            var h = -0x340d631b7bdddcdbL // FNV offset basis
            for (c in s) {
                h = h xor c.code.toLong()
                h *= 0x100000001b3L // FNV prime
            }
            h = (h xor (h ushr 30)) * -0x40a7b892e31b1a47L
            h = (h xor (h ushr 27)) * -0x6b2fb644ecceee15L
            return h xor (h ushr 31)
        }
    }
}

/**
 * Block and allow lists. Listing "ads.example.com" also blocks every name under it
 * ("x.ads.example.com"), which is how the HaGeZi "domains" lists are meant to be used.
 * The allow list always wins, so the user can unblock a site that breaks.
 */
class DomainBlocklist(
    private val blocked: List<DomainSet>,
    private val allowed: DomainSet = SmallDomainSet(emptySet()),
) {
    constructor(blocked: Set<String>, allowed: Set<String> = emptySet()) :
        this(listOf(SmallDomainSet(blocked)), SmallDomainSet(allowed))

    val size: Int get() = blocked.sumOf { it.size }

    fun isBlocked(name: String): Boolean {
        val d = name.lowercase().trimEnd('.')
        if (d.isEmpty() || blocked.isEmpty()) return false
        if (allowed.size > 0 && matches(d) { it in allowed }) return false
        return matches(d) { s -> blocked.any { s in it } }
    }

    /** Tries the name and each parent: a.b.c.com, b.c.com, c.com, com. */
    private inline fun matches(d: String, test: (String) -> Boolean): Boolean {
        var cur = d
        while (true) {
            if (test(cur)) return true
            val dot = cur.indexOf('.')
            if (dot < 0) return false
            cur = cur.substring(dot + 1)
        }
    }

    companion object {
        val EMPTY = DomainBlocklist(emptyList())

        private val HOSTS_PREFIX = Regex("^(0\\.0\\.0\\.0|127\\.0\\.0\\.1|::1?)\\s")
        private val SPACES = Regex("\\s+")
        private val VALID = Regex("^[a-z0-9_]([a-z0-9_-]{0,62})(\\.[a-z0-9_]([a-z0-9_-]{0,62}))+$")

        /** Names in hosts files that are not ad domains. */
        private val HOSTS_NOISE = setOf(
            "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost",
            "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters",
            "ip6-allhosts", "0.0.0.0",
        )

        /**
         * Reads one line of a block list. Understands plain domains ("ads.example.com"),
         * hosts files ("0.0.0.0 ads.example.com") and simple adblock rules ("||ads.example.com^").
         * Returns null for comments, rules with options, wildcards and anything that is not a domain.
         */
        fun parseLine(raw: String): String? {
            var line = raw.trim()
            if (line.isEmpty() || line[0] == '#' || line[0] == '!' || line[0] == '[') return null
            val hash = line.indexOf('#')
            if (hash > 0) line = line.substring(0, hash).trim()
            line = when {
                line.startsWith("||") -> {
                    if (!line.endsWith("^")) return null
                    line.substring(2, line.length - 1)
                }
                HOSTS_PREFIX.containsMatchIn(line) -> {
                    val parts = line.split(SPACES)
                    if (parts.size < 2) return null
                    parts[1]
                }
                else -> line
            }
            val d = line.lowercase().trimEnd('.')
            if (d in HOSTS_NOISE || d.length > 253 || !VALID.matches(d)) return null
            if (d.all { it.isDigit() || it == '.' }) return null // an IPv4 address is not a domain
            return d
        }

        /** Passes every domain found in [lines] to [add]. Returns how many there were. */
        inline fun parseInto(lines: Sequence<String>, add: (String) -> Unit): Int {
            var n = 0
            for (l in lines) {
                val d = parseLine(l) ?: continue
                add(d)
                n++
            }
            return n
        }

        /** Cleans what a user typed ("https://Ads.Example.com/x" -> "ads.example.com"). */
        fun normalizeUserDomain(input: String): String? {
            var s = input.trim().lowercase()
            s = s.substringAfter("://")
            s = s.substringBefore('/').substringBefore('?').substringBefore(':')
            s = s.removePrefix("*.").trimEnd('.')
            return parseLine(s)
        }
    }
}
