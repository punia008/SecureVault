package com.securevault.app.net

import android.content.Context
import android.net.ConnectivityManager
import android.system.OsConstants
import android.util.Log
import androidx.core.content.edit
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

/**
 * The per-app firewall on the phone: the user's choice per vault app, and the [FlowPolicy] the Shield's
 * engine asks. Works only while Vault Shield runs (the rules live inside its tunnel). Apps that skip the
 * Shield are outside the tunnel, so their rules can't apply.
 */
object AppFirewall {
    private const val TAG = "AppFirewall"

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("firewall", Context.MODE_PRIVATE)

    fun mode(ctx: Context, pkg: String): FirewallMode = FirewallMode.parse(prefs(ctx).getString(pkg, null))

    /** Saves the choice and applies it to the running Shield at once (open connections are cut). */
    fun setMode(ctx: Context, pkg: String, mode: FirewallMode) {
        prefs(ctx).edit { if (mode == FirewallMode.NORMAL) remove(pkg) else putString(pkg, mode.name) }
        VaultVpnService.applyFirewallRules()
    }

    /** Package -> mode, for apps with a rule. */
    fun all(ctx: Context): Map<String, FirewallMode> =
        prefs(ctx).all.mapNotNull { (pkg, v) -> FirewallMode.parse(v as? String).takeIf { it != FirewallMode.NORMAL }?.let { pkg to it } }
            .toMap()

    fun forget(ctx: Context, pkg: String) = prefs(ctx).edit { remove(pkg) }

    /** The engine's view: UID -> mode. Built from the saved choices; rebuilt after changes and installs. */
    class Policy(private val ctx: Context) : FlowPolicy {
        @Volatile private var rules: Map<Int, FirewallMode> = emptyMap()
        /** Panic button: no app gets anything, not even DNS. Our own upstream sockets skip the tunnel. */
        @Volatile private var panic = false
        /** Auto-protect: the malware and scam list, to learn which app asked for a bad server. */
        @Volatile private var threats: DomainBlocklist? = null

        fun reloadThreats() {
            threats = runCatching { BlocklistStore.loadThreats(ctx) }.getOrNull()
        }
        private val cm = ctx.getSystemService(ConnectivityManager::class.java)
        private val blockedLog = ConcurrentHashMap<Int, Long>()
        private val dnsOwnersSeen = ConcurrentHashMap.newKeySet<Int>()
        @Volatile var blockedCount = 0L
            private set

        /** Re-reads the choices. Apps not installed (yet) are skipped; reload after installs. */
        fun reload() {
            val pm = ctx.packageManager
            rules = all(ctx).mapNotNull { (pkg, mode) ->
                runCatching { pm.getPackageUid(pkg, 0) }.getOrNull()?.let { it to mode }
            }.toMap()
            panic = com.securevault.app.vault.PanicMode.isOn(ctx)
            if (threats == null) reloadThreats()
            Log.i(TAG, "Firewall rules for ${rules.size} app(s)" + if (panic) ", PANIC" else "")
        }

        override fun active() = panic || rules.isNotEmpty()

        override fun allows(uid: Int, dstIp: Int) = !panic && Firewall.allows(rules, uid, dstIp)

        override fun allowsDns(uid: Int) = !panic && Firewall.allowsDns(rules, uid)

        override fun ownerUid(protocol: Int, srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int): Int {
            val proto = if (protocol == Packets.PROTO_TCP) OsConstants.IPPROTO_TCP else OsConstants.IPPROTO_UDP
            val local = InetSocketAddress(InetAddress.getByAddress(Packets.ipBytes(srcIp)), srcPort)
            val remote = InetSocketAddress(InetAddress.getByAddress(Packets.ipBytes(dstIp)), dstPort)
            // Only the active VPN app may ask; Android returns INVALID_UID (-1) when it doesn't know.
            val uid = cm.getConnectionOwnerUid(proto, local, remote)
            // Which app does Android name for DNS questions? Through its own resolver it may be the
            // system's DNS service, not the app (open question U2 in the research report). Logged once per UID.
            if (dstPort == 53 && dnsOwnersSeen.add(uid)) Log.i(TAG, "DNS question owner: uid $uid")
            return uid
        }

        override fun watches(name: String) =
            com.securevault.app.trap.Traps.isTrapHost(name) || com.securevault.app.scam.ScamRules.watches(name) ||
                threats?.isBlocked(name) == true

        override fun onWatched(uid: Int, name: String) {
            val shield = com.securevault.app.net.Shield.title(ctx)
            kotlin.concurrent.thread(name = "vault-watch") {
                runCatching {
                    if (com.securevault.app.trap.Traps.isTrapHost(name)) {
                        com.securevault.app.trap.TrapAlarm.tripped(ctx, uid = uid, pkg = null, host = name, via = shield)
                    } else if (com.securevault.app.scam.ScamRules.watches(name)) {
                        // A remote-control session, or a bank opening: the screen-share scam check.
                        com.securevault.app.scam.ScamWatch.onLookup(ctx, name)
                    } else {
                        com.securevault.app.apps.AutoProtect.threat(ctx, uid = uid, pkg = null, host = name, via = shield)
                    }
                }.onFailure { Log.w(TAG, "Watch alarm failed", it) }
            }
        }

        override fun onBlocked(uid: Int, dstIp: Int, dstPort: Int) {
            blockedCount++
            val now = System.currentTimeMillis()
            // One log line per app per 10 seconds is enough to test with, without flooding the log.
            val last = blockedLog[uid] ?: 0L
            if (now - last > 10_000) {
                blockedLog[uid] = now
                Log.i(TAG, "Blocked uid $uid -> ${InetAddress.getByAddress(Packets.ipBytes(dstIp)).hostAddress}:$dstPort")
            }
        }
    }

    /** True if [pkg] skips the Shield (then the firewall can't see its traffic). */
    fun skipsShield(ctx: Context, pkg: String): Boolean = pkg in ShieldSettings(ctx).skipApps
}
