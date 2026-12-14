package com.securevault.app.net

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import androidx.core.content.ContextCompat
import com.securevault.app.MainActivity
import com.securevault.app.apps.AutoProtect
import com.securevault.app.apps.UntrustedApps
import com.securevault.app.notify.Notifications
import com.securevault.app.vault.CanaryWatch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Executors
import kotlin.concurrent.thread

/**
 * Vault Shield: a full-tunnel VPN for the vault only ("Design B").
 * All vault traffic enters the tunnel, so it works with Android's lockdown mode. DNS is filtered
 * and sent encrypted (DoH); everything else is relayed unchanged through protected sockets.
 * Nothing leaves the phone except the encrypted DNS questions and the apps' own traffic.
 */
class VaultVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    private var engine: TunEngine? = null
    private var doh: DohClient? = null
    private var reader: Thread? = null
    private var ticker: Thread? = null
    @Volatile private var running = false
    @Volatile private var blocklist = DomainBlocklist.EMPTY
    @Volatile private var strict = false
    private var resolver: DnsResolver? = null
    private var savedBlocked = 0L

    /**
     * Starting and stopping the tunnel ask Android for things (establish, waiting for the reader), which
     * can take many seconds when the phone is busy. Doing that on the main thread made Android declare
     * the app "not responding" and kill it, so it runs here, one job at a time, in order.
     */
    private val tunnelWork = Executors.newSingleThreadExecutor { r -> Thread(r, "vault-vpn-tunnel") }
    @Volatile private var destroyed = false

    /** The per-app firewall; its rules are re-read on changes and installs. */
    private val firewall by lazy { AppFirewall.Policy(this) }

    /** Installs and updates: new apps from unknown sources get their rules, and firewall rules find the new app. */
    private val installWatcher = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            UntrustedApps.syncAsync(context)
            firewallChanged()
            // A new app built like malware is stopped within seconds, not at the next 15-minute check.
            thread(name = "vault-autoprotect") { runCatching { AutoProtect.checkApps(context) } }
        }
    }

    /** Applies changed firewall rules: re-reads them and cuts connections they no longer allow. */
    fun firewallChanged() {
        thread(name = "vault-firewall") {
            runCatching { firewall.reload() }.onFailure { Log.w(TAG, "Could not load firewall rules", it) }
            engine?.recheck()
        }
    }

    override fun onCreate() {
        super.onCreate()
        current = this
        // A new app from an unknown source gets its permission blocks within seconds, not 15 minutes.
        runCatching {
            ContextCompat.registerReceiver(this, installWatcher, UntrustedApps.installFilter(), ContextCompat.RECEIVER_NOT_EXPORTED)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            tunnelWork.execute {
                stopTunnel()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return START_NOT_STICKY
        }
        goForeground()
        val restart = intent?.action == ACTION_RESTART
        tunnelWork.execute {
            if (restart) stopTunnel()
            startTunnel()
        }
        return START_STICKY
    }

    private fun goForeground() {
        val n = Notifications.shield(this, blockedToday = ShieldSettings(this).blockedToday())
        if (Build.VERSION.SDK_INT >= 34) {
            // systemExempted: allowed for profile owners and always-on VPN apps.
            // specialUse is the declared fallback (see the manifest property).
            try {
                startForeground(Notifications.ID_SHIELD, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            } catch (_: Exception) {
                startForeground(Notifications.ID_SHIELD, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            }
        } else {
            startForeground(Notifications.ID_SHIELD, n)
        }
    }

    @Synchronized
    private fun startTunnel() {
        if (engine != null || destroyed) return
        val s = ShieldSettings(this)
        strict = s.strict
        val builder = Builder()
            .setSession(Shield.title(this))
            .setMtu(MTU)
            .addAddress(TUN_IP, 24)
            .addRoute("0.0.0.0", 0) // full tunnel: required for lockdown mode (day-1 test result)
            .addDnsServer(DNS_IP)
            .setConfigureIntent(
                PendingIntent.getActivity(
                    this, 0, Intent(this, MainActivity::class.java).putExtra(MainActivity.EXTRA_OPEN_SHIELD, true),
                    PendingIntent.FLAG_IMMUTABLE,
                ),
            )
        // No IPv6 address or route: Android then blocks IPv6 for vault apps instead of leaking it.
        builder.setMetered(false)
        for (pkg in s.skipApps) runCatching { builder.addDisallowedApplication(pkg) }

        val pfd = try {
            builder.establish()
        } catch (e: Exception) {
            Log.w(TAG, "establish failed", e)
            null
        }
        if (pfd == null) {
            s.lastError = "Android did not allow the VPN. Turn the Shield off and on again."
            stopSelf()
            return
        }
        s.lastError = null
        tun = pfd

        val protector = object : Protector {
            override fun protect(s: Socket) = this@VaultVpnService.protect(s)
            override fun protect(s: DatagramSocket) = this@VaultVpnService.protect(s)
        }
        val client = DohClient(s.dohServer(), protector)
        doh = client
        val r = DnsResolver({ blocklist }, { q -> client.query(q) }, stats = stats)
        resolver = r
        val out = FileOutputStream(pfd.fileDescriptor)
        val writeTun: (ByteArray) -> Unit = { p ->
            synchronized(out) {
                try {
                    out.write(p)
                } catch (_: IOException) {
                    // tunnel closing, or the kernel queue is full: drop, TCP will resend
                }
            }
        }
        runCatching { firewall.reload() }.onFailure { Log.w(TAG, "Could not load firewall rules", it) }
        val e = TunEngine(
            writeTun, protector, r, Packets.ip(DNS_IP),
            strict = { strict }, log = { Log.w(TAG, it) }, policy = firewall,
        )
        engine = e
        running = true
        e.start()
        reader = thread(name = "vault-vpn-reader") { readLoop(pfd, e) }
        ticker = thread(name = "vault-vpn-ticker", isDaemon = true) { tickLoop() }
        thread(name = "vault-vpn-lists") { loadLists() }
        // Apps added while the Shield was off are checked now, not at the next 15-minute check.
        thread(name = "vault-autoprotect") { runCatching { AutoProtect.checkApps(this) } }
        CanaryWatch.start(this)
        status = Status.ON
        runCatching { com.securevault.app.proof.ProtectionWidget.update(this) }
    }

    private fun readLoop(pfd: ParcelFileDescriptor, e: TunEngine) {
        val fd = pfd.fileDescriptor
        val input = FileInputStream(fd)
        val buf = ByteArray(MTU + 100)
        val poll = arrayOf(StructPollfd().apply { this.fd = fd; events = OsConstants.POLLIN.toShort() })
        while (running) {
            try {
                poll[0].revents = 0
                if (Os.poll(poll, 500) <= 0) continue
                while (running) {
                    val n = input.read(buf) // the tunnel is non-blocking: 0 means "nothing more now"
                    if (n <= 0) break
                    e.onTunPacket(buf, n)
                }
            } catch (ex: ErrnoException) {
                if (ex.errno == OsConstants.EINTR) continue
                break
            } catch (_: IOException) {
                break
            }
        }
    }

    /** Every 30 s: checks the Shield can still get out. Every 60 s: saves the counter, refreshes the notification. */
    private fun tickLoop() {
        var tick = 0
        while (running) {
            try {
                Thread.sleep(30_000)
            } catch (_: InterruptedException) {
                return
            }
            if (!running) return
            runCatching { checkHealth() }.onFailure { Log.w(TAG, "Health check failed: $it") }
            if (++tick % 2 == 0) {
                saveCounters()
                runCatching { Notifications.updateShield(this, ShieldSettings(this).blockedToday()) }
            }
        }
    }

    private var failedProbes = 0

    /**
     * Android can leave a stale firewall rule after an app update that drops every reply to the Shield's own
     * (protected) sockets, until the phone restarts. Then every vault app is offline and nothing says why.
     * We probe our DNS server directly; if that fails twice while Android says the phone is online,
     * we tell the user to restart.
     */
    private fun checkHealth() {
        val server = ShieldSettings(this).dohServer()
        val ok = runCatching {
            Socket().use { s ->
                protect(s)
                s.connect(InetSocketAddress(server.bootstrap.first(), 443), 5_000)
            }
        }.isSuccess
        when {
            ok -> {
                failedProbes = 0
                if (cutOff) {
                    cutOff = false
                    Notifications.cancelShieldCutOff(this)
                    Log.i(TAG, "Connection is back")
                }
            }
            !phoneIsOnline() -> failedProbes = 0 // a normal outage, not ours to report
            ++failedProbes >= 2 && !cutOff -> {
                cutOff = true
                Notifications.shieldCutOff(this)
                Log.w(TAG, "Phone is online but the Shield's own connections fail: a restart is needed")
            }
        }
    }

    /** True if a real (non-VPN) network has passed Android's internet check. */
    @Suppress("DEPRECATION") // allNetworks: a one-off check here, a callback would be overkill
    private fun phoneIsOnline(): Boolean {
        val cm = getSystemService(ConnectivityManager::class.java)
        return cm.allNetworks.any { n ->
            val c = cm.getNetworkCapabilities(n) ?: return@any false
            c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
                !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        }
    }

    private fun saveCounters() {
        val now = stats.blockedCount.get()
        synchronized(this) {
            ShieldSettings(this).addBlocked(now - savedBlocked)
            savedBlocked = now
        }
        runCatching { com.securevault.app.proof.ProtectionWidget.update(this) }
    }

    private fun loadLists() {
        val started = System.currentTimeMillis()
        val list = BlocklistStore.load(this)
        blocklist = list
        resolver?.clearCache()
        firewall.reloadThreats() // the malware list may be new: Auto-protect uses it
        if (BlocklistStore.missing(this).isNotEmpty()) BlocklistWorker.schedule(this, runNow = true)
        Log.i(TAG, "Loaded ${list.size} blocked domains in ${System.currentTimeMillis() - started} ms")
    }

    @Synchronized
    private fun stopTunnel() {
        if (!running && engine == null) return
        running = false
        engine?.stop()
        engine = null
        reader?.join(1_500)
        reader = null
        ticker?.interrupt()
        ticker = null
        doh?.shutdown()
        doh = null
        runCatching { tun?.close() }
        tun = null
        resolver = null
        saveCounters()
        status = Status.OFF
        runCatching { com.securevault.app.proof.ProtectionWidget.update(this) }
        if (cutOff) {
            cutOff = false
            Notifications.cancelShieldCutOff(this)
        }
    }

    override fun onRevoke() {
        // Another VPN took over, or the user removed ours in Settings.
        ShieldSettings(this).lastError = "Android stopped the Shield (another VPN app may have taken over)."
        tunnelWork.execute {
            stopTunnel()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(installWatcher) }
        destroyed = true
        tunnelWork.execute { stopTunnel() }
        tunnelWork.shutdown()
        if (current === this) current = null
        super.onDestroy()
    }

    enum class Status { OFF, ON }

    companion object {
        private const val TAG = "VaultShield"
        const val ACTION_STOP = "com.securevault.app.action.SHIELD_STOP"
        const val ACTION_RESTART = "com.securevault.app.action.SHIELD_RESTART"
        const val TUN_IP = "10.111.222.1"
        const val DNS_IP = "10.111.222.3"
        const val MTU = 1500

        /** Counters survive tunnel restarts while the process lives. */
        val stats = DnsStats()

        @Volatile var status = Status.OFF
            private set

        /** True while the Shield's own connections are blocked although the phone is online. */
        @Volatile var cutOff = false
            private set

        @Volatile private var current: VaultVpnService? = null

        /** A firewall rule changed: apply it to the running Shield, if any. */
        fun applyFirewallRules() {
            current?.firewallChanged()
        }

        /** Blocks counted since the service last saved (it saves once a minute). */
        fun unsavedBlocked(): Long = current?.let { stats.blockedCount.get() - it.savedBlocked }?.coerceAtLeast(0) ?: 0

        val activeConnections: Int get() = current?.engine?.let { it.tcpCount + it.udpCount } ?: 0

        /** Re-reads the lists and the user's own domains (after a download or an edit). */
        fun reloadLists() {
            val svc = current ?: return
            thread(name = "vault-vpn-lists") { svc.loadLists() }
        }

        /** Strict mode can change without a restart. */
        fun setStrict(on: Boolean) {
            current?.strict = on
        }
    }
}
