package com.securevault.app.net

/**
 * A summary of what each vault app did on the network, built from Android's own network log
 * (DevicePolicyManager network logging). Android records name lookups and connections for every app in
 * the work profile, also while Vault Shield is off and for apps that skip the Shield: a second witness.
 *
 * Pure Kotlin (no Android types), so it can be unit-tested. Kept small: per app, the servers it used in
 * the last [MAX_AGE_MS], at most [MAX_TARGETS] of them.
 */
class NetActivity {
    /** One record from Android's log. [time] in milliseconds. */
    sealed interface Record {
        val pkg: String
        val time: Long
    }

    /** A name lookup ([host]) and the addresses Android returned for it. */
    data class Lookup(override val pkg: String, override val time: Long, val host: String, val addresses: List<String>) : Record

    /** A connection to [address]:[port]. */
    data class Connect(override val pkg: String, override val time: Long, val address: String, val port: Int) : Record

    /**
     * A server an app used. [name] is a host name, or an address when the app connected without looking a
     * name up first ([direct]): some apps use their own DNS, but fixed addresses are also a malware habit.
     */
    data class Target(
        val name: String,
        val direct: Boolean,
        var lookups: Int = 0,
        var connects: Int = 0,
        val ports: MutableSet<Int> = sortedSetOf(),
        var first: Long = 0,
        var last: Long = 0,
    )

    private class App {
        val targets = HashMap<String, Target>()
        /** Address -> the host name it was looked up as (so later connections get a name). */
        val names = LinkedHashMap<String, String>()
    }

    private val apps = HashMap<String, App>()

    /** Adds a batch from Android. Records are handled in time order (Android sends them that way anyway). */
    fun add(records: List<Record>) {
        for (r in records.sortedBy { it.time }) {
            val pkg = clean(r.pkg, 200)
            if (pkg.isEmpty()) continue
            val app = apps.getOrPut(pkg) { App() }
            when (r) {
                is Lookup -> {
                    val host = clean(r.host, 253).lowercase().trimEnd('.')
                    if (host.isEmpty()) continue
                    touch(app, host, false, r.time).lookups++
                    for (a in r.addresses.take(MAX_ADDRESSES_PER_LOOKUP)) {
                        val addr = clean(a, 64)
                        if (addr.isNotEmpty()) {
                            app.names.remove(addr)
                            app.names[addr] = host // re-insert: newest last
                        }
                    }
                    while (app.names.size > MAX_NAMES) app.names.remove(app.names.keys.first())
                }
                is Connect -> {
                    val addr = clean(r.address, 64)
                    if (addr.isEmpty() || isLoopback(addr)) continue
                    val host = app.names[addr]
                    val t = if (host != null) touch(app, host, false, r.time) else touch(app, addr, true, r.time)
                    t.connects++
                    if (r.port in 1..65535 && t.ports.size < MAX_PORTS) t.ports += r.port
                }
            }
        }
    }

    private fun touch(app: App, name: String, direct: Boolean, time: Long): Target {
        val t = app.targets.getOrPut(name) { Target(name, direct, first = time, last = time) }
        if (time > t.last) t.last = time
        if (time < t.first) t.first = time
        return t
    }

    /** Drops servers not seen for [maxAgeMs], keeps the [maxTargets] most recent per app, drops empty apps. */
    fun prune(now: Long, maxAgeMs: Long = MAX_AGE_MS, maxTargets: Int = MAX_TARGETS) {
        val it = apps.entries.iterator()
        while (it.hasNext()) {
            val app = it.next().value
            app.targets.values.removeAll { now - it.last > maxAgeMs }
            if (app.targets.size > maxTargets) {
                app.targets.values.sortedBy { it.last }.take(app.targets.size - maxTargets).forEach { app.targets.remove(it.name) }
            }
            if (app.targets.isEmpty()) it.remove()
        }
    }

    /** Servers [pkg] used, newest first. */
    fun of(pkg: String): List<Target> = apps[pkg]?.targets?.values?.sortedByDescending { it.last }.orEmpty()

    fun packages(): Set<String> = apps.keys.toSet()

    fun forget(pkg: String) {
        apps.remove(pkg)
    }

    /** A plain text form, one item per line, for saving to a file. */
    fun encode(): String = buildString {
        for ((pkg, app) in apps.toSortedMap()) {
            append("A\t").append(pkg).append('\n')
            for (t in app.targets.values) {
                append("T\t").append(t.name).append('\t').append(if (t.direct) 1 else 0).append('\t')
                    .append(t.lookups).append('\t').append(t.connects).append('\t')
                    .append(t.ports.joinToString(",")).append('\t').append(t.first).append('\t').append(t.last).append('\n')
            }
            for ((addr, host) in app.names) append("N\t").append(addr).append('\t').append(host).append('\n')
        }
    }

    companion object {
        const val MAX_AGE_MS = 7L * 24 * 60 * 60 * 1000
        const val MAX_TARGETS = 300
        private const val MAX_NAMES = 1000
        private const val MAX_PORTS = 20
        private const val MAX_ADDRESSES_PER_LOOKUP = 10

        /** Reads [encode]'s form. Damaged lines are skipped, never fatal. */
        fun decode(text: String): NetActivity {
            val n = NetActivity()
            var app: App? = null
            for (line in text.lineSequence()) {
                val f = line.split('\t')
                runCatching {
                    when (f[0]) {
                        "A" -> app = n.apps.getOrPut(f[1]) { App() }
                        "T" -> app?.let { a ->
                            val ports = f[5].split(',').mapNotNull { it.toIntOrNull() }.toSortedSet()
                            a.targets[f[1]] = Target(f[1], f[2] == "1", f[3].toInt(), f[4].toInt(), ports, f[6].toLong(), f[7].toLong())
                        }
                        "N" -> app?.names?.put(f[1], f[2])
                    }
                }
            }
            return n
        }

        /** App-controlled text (host names come from the app): no tabs or line breaks, limited length. */
        private fun clean(s: String, max: Int): String =
            s.filter { it > ' ' && it != '\u007f' }.take(max)

        private fun isLoopback(addr: String) = addr.startsWith("127.") || addr == "::1" || addr == "0:0:0:0:0:0:0:1"
    }
}
