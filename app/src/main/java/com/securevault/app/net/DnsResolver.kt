package com.securevault.app.net

import java.io.IOException
import java.util.concurrent.atomic.AtomicLong

/**
 * The vault's filtering resolver. For each query:
 * blocked name -> null answer; IPv6 question -> empty answer (the tunnel is IPv4 only);
 * cached -> cached answer; otherwise ask the encrypted upstream, and block the answer too
 * if it points (by CNAME) at a blocked name. Upstream failure -> SERVFAIL, never plain DNS.
 */
class DnsResolver(
    private val blocklist: () -> DomainBlocklist,
    /** Sends a query (ID 0) to the encrypted upstream and returns the raw answer. */
    private val upstream: (ByteArray) -> ByteArray,
    private val cache: DnsCache = DnsCache(),
    val stats: DnsStats = DnsStats(),
    private val clock: () -> Long = System::currentTimeMillis,
) {
    /** Returns the reply, or null to drop a malformed query. */
    fun resolve(query: ByteArray): ByteArray? {
        val q = Dns.parseQuestion(query) ?: return null
        stats.queries.incrementAndGet()
        // Firefox checks this name and turns its own DNS-over-HTTPS off if it doesn't resolve,
        // so Firefox in the vault uses this filter (the same trick Pi-hole uses).
        if (q.name == FIREFOX_CANARY) return Dns.nxDomain(query, q)
        // Trap names: answered here, never sent upstream (TrapAlarm learns who asked, from the tunnel).
        if (com.securevault.app.trap.Traps.isTrapHost(q.name)) return Dns.nxDomain(query, q)
        // "Test my protection": always blocked, never sent upstream, not counted as a real block.
        if (q.name == SELF_TEST_HOST) return Dns.blockedResponse(query, q)
        val list = blocklist()
        if (list.isBlocked(q.name)) {
            stats.blocked(q.name)
            return Dns.blockedResponse(query, q)
        }
        if (q.type == Dns.TYPE_AAAA) return Dns.noDataResponse(query, q)

        val now = clock()
        cache.get(q.name, q.type, now)?.let { return Dns.withId(it, q.id) }

        val answer = try {
            upstream(Dns.withId(query, 0))
        } catch (_: IOException) {
            stats.failures.incrementAndGet()
            return Dns.servFail(query, q)
        }
        if (answer.size < 12 || Dns.responseQuestionName(answer) != q.name) {
            stats.failures.incrementAndGet()
            return Dns.servFail(query, q)
        }
        if (Dns.cnameTargets(answer).any { list.isBlocked(it) }) {
            stats.blocked(q.name)
            return Dns.blockedResponse(query, q)
        }
        // Blocked by the DNS server itself (AdGuard DNS answers 0.0.0.0): count it too.
        if (Dns.hasNullAddress(answer)) stats.blocked(q.name)
        val ttl = when (Dns.rcode(answer)) {
            Dns.RCODE_OK, Dns.RCODE_NXDOMAIN -> (Dns.minAnswerTtl(answer) ?: NEGATIVE_TTL_S)
            else -> 0L // don't cache failures
        }
        if (ttl > 0) cache.put(q.name, q.type, answer, now + ttl.coerceIn(MIN_TTL_S, MAX_TTL_S) * 1000)
        return Dns.withId(answer, q.id)
    }

    fun clearCache() = cache.clear()

    companion object {
        const val FIREFOX_CANARY = "use-application-dns.net"
        /** Blocked by every Shield, so the app can prove the filter works (see SelfTest). */
        const val SELF_TEST_HOST = "shield-selftest.securevault.invalid"
        private const val NEGATIVE_TTL_S = 60L
        private const val MIN_TTL_S = 30L
        private const val MAX_TTL_S = 3600L
    }
}

/** A small LRU cache of DNS answers. Thread-safe. */
class DnsCache(private val maxEntries: Int = 2000) {
    private class Entry(val answer: ByteArray, val expiresAt: Long)

    private val map = object : LinkedHashMap<String, Entry>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Entry>?) = size > maxEntries
    }

    @Synchronized
    fun get(name: String, type: Int, now: Long): ByteArray? {
        val k = "$type/$name"
        val e = map[k] ?: return null
        if (e.expiresAt <= now) {
            map.remove(k)
            return null
        }
        return e.answer
    }

    @Synchronized
    fun put(name: String, type: Int, answer: ByteArray, expiresAt: Long) {
        map["$type/$name"] = Entry(answer, expiresAt)
    }

    @Synchronized
    fun clear() = map.clear()

    @get:Synchronized
    val size: Int get() = map.size
}

/** Counters shown on the Shield screen. Kept in memory; the service saves the daily count. */
class DnsStats {
    val queries = AtomicLong()
    val blockedCount = AtomicLong()
    val failures = AtomicLong()
    private val recent = ArrayDeque<Pair<String, Long>>()

    fun blocked(name: String) {
        blockedCount.incrementAndGet()
        synchronized(recent) {
            recent.removeAll { it.first == name }
            recent.addFirst(name to System.currentTimeMillis())
            while (recent.size > RECENT) recent.removeLast()
        }
    }

    fun recentBlocked(): List<String> = synchronized(recent) { recent.map { it.first } }

    /** Newest first, with the time of the last block. For the live list on the home screen. */
    fun recentBlockedWithTime(): List<Pair<String, Long>> = synchronized(recent) { recent.toList() }

    private companion object {
        const val RECENT = 50
    }
}
