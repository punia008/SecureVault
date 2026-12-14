package com.securevault.app.net

/*
 * The per-app firewall's rules. Pure logic, no Android calls, so it is unit-tested.
 * The Shield's engine asks [FlowPolicy] about every new connection; AppFirewall answers on the phone.
 */

/** What one vault app may reach. */
enum class FirewallMode(val title: String, val description: String) {
    NORMAL("Normal", "Internet and your home network, filtered by Vault Shield."),
    NO_LAN(
        "No home network",
        "Internet only. It can't reach your router, printer, TV, cameras or other devices on your Wi-Fi.",
    ),
    NO_INTERNET("No internet", "No connections at all. Good for apps that should work offline, like a calculator or a game."),
    ;

    companion object {
        fun parse(name: String?): FirewallMode = entries.firstOrNull { it.name == name } ?: NORMAL
    }
}

object Firewall {
    /** May an app with [mode] open a new connection to [dstIp] (IPv4 as an Int, big-endian)? */
    fun allows(mode: FirewallMode, dstIp: Int): Boolean = when (mode) {
        FirewallMode.NORMAL -> true
        FirewallMode.NO_LAN -> !isLocalNetwork(dstIp)
        FirewallMode.NO_INTERNET -> false
    }

    /**
     * DNS questions never reach the home network: the Shield answers them itself, whatever address the
     * app used. So only "No internet" stops them (DNS can carry data out).
     */
    fun allowsDns(mode: FirewallMode): Boolean = mode != FirewallMode.NO_INTERNET

    fun allowsDns(rules: Map<Int, FirewallMode>, uid: Int): Boolean = uid < 0 || allowsDns(rules[uid] ?: FirewallMode.NORMAL)

    /** With a UID -> mode map: unknown owners (uid < 0) and apps without a rule are allowed. */
    fun allows(rules: Map<Int, FirewallMode>, uid: Int, dstIp: Int): Boolean =
        uid < 0 || allows(rules[uid] ?: FirewallMode.NORMAL, dstIp)

    /**
     * Addresses that stay inside a home or office network: private ranges (RFC 1918), link-local,
     * multicast and broadcast. Carrier-grade NAT (100.64/10) is the mobile operator's, not the home's,
     * so it counts as internet.
     */
    fun isLocalNetwork(ip: Int): Boolean {
        val a = (ip ushr 24) and 0xFF
        val b = (ip ushr 16) and 0xFF
        return a == 10 ||
            (a == 172 && b in 16..31) ||
            (a == 192 && b == 168) ||
            (a == 169 && b == 254) ||
            a in 224..239 || // multicast (device discovery: mDNS, SSDP)
            ip == -1 || // 255.255.255.255
            a == 0
    }
}

/** What the Shield's engine needs to know to apply the per-app firewall. */
interface FlowPolicy {
    /** False when no app has a rule: then the engine skips the owner lookup (it costs a system call). */
    fun active(): Boolean

    /** The app (Linux UID) that owns this connection, or -1 if Android can't say. */
    fun ownerUid(protocol: Int, srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int): Int

    /** May [uid] connect to [dstIp]? Unknown owners are allowed: blocking them would break DNS and the system. */
    fun allows(uid: Int, dstIp: Int): Boolean

    /** May [uid] ask the Shield's DNS? (Answered by the Shield, so the home-network rule doesn't apply.) */
    fun allowsDns(uid: Int): Boolean = allows(uid, 0x08080808)

    /** For the "blocked" counter and the log. */
    fun onBlocked(uid: Int, dstIp: Int, dstPort: Int) {}

    /** DNS names worth knowing who asked (trap data). Checked for every question, so keep it cheap. */
    fun watches(name: String): Boolean = false

    /** [uid] (or -1) asked for a watched name. Called on the tunnel thread: hand slow work to another thread. */
    fun onWatched(uid: Int, name: String) {}

    companion object {
        val ALLOW_ALL = object : FlowPolicy {
            override fun active() = false
            override fun ownerUid(protocol: Int, srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int) = -1
            override fun allows(uid: Int, dstIp: Int) = true
        }
    }
}
