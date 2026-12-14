package com.securevault.app.net

import android.app.admin.ConnectEvent
import android.app.admin.DnsEvent
import android.content.Context
import android.os.Build
import android.util.Log
import com.securevault.app.vault.Vault
import java.io.File

/**
 * Android's network logging for the vault (a work-profile Profile Owner may use it on Android 12+).
 * Android collects name lookups and connections of vault apps and hands them over in batches (every
 * ~90 minutes, or sooner when busy) through VaultAdminReceiver. Only a summary per app is kept, on the
 * phone, for 7 days.
 * While it is on, Android shows the user a notice that the vault's network activity is recorded.
 */
object NetLog {
    private const val TAG = "NetActivity"

    /** Profile Owners of a work profile got network logging in Android 12. */
    val supported: Boolean get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S

    private fun file(ctx: Context) = File(ctx.noBackupFilesDir, "net_activity.txt")

    fun enabled(ctx: Context): Boolean =
        supported && runCatching { Vault.dpm(ctx).isNetworkLoggingEnabled(Vault.admin(ctx)) }.getOrDefault(false)

    /** Turns logging on or off. Off also deletes what was recorded. Returns false if Android refused. */
    fun setEnabled(ctx: Context, on: Boolean): Boolean {
        if (!supported) return false
        val ok = runCatching { Vault.dpm(ctx).setNetworkLoggingEnabled(Vault.admin(ctx), on) }
            .onFailure { Log.w(TAG, "Could not turn network logging ${if (on) "on" else "off"}", it) }.isSuccess
        if (ok) Log.i(TAG, "Network logging ${if (on) "on" else "off"}")
        if (ok && !on) clear(ctx)
        return ok
    }

    /** Called with the batch Android announced. Reads it, adds it to the summary and saves. */
    fun collect(ctx: Context, batchToken: Long) {
        // Turning logging off can still deliver one last batch. Off means nothing is kept.
        if (!enabled(ctx)) {
            Log.i(TAG, "Ignored a network log batch: recording is off")
            return
        }
        val events = runCatching { Vault.dpm(ctx).retrieveNetworkLogs(Vault.admin(ctx), batchToken) }
            .onFailure { Log.w(TAG, "Could not read the network log", it) }.getOrNull() ?: return
        val records = events.mapNotNull { e ->
            when (e) {
                is DnsEvent -> NetActivity.Lookup(e.packageName.orEmpty(), e.timestamp, e.hostname.orEmpty(), e.inetAddresses.mapNotNull { it.hostAddress })
                is ConnectEvent -> NetActivity.Connect(e.packageName.orEmpty(), e.timestamp, e.inetAddress?.hostAddress.orEmpty(), e.port)
                else -> null
            }
        }
        update(ctx) { it.add(records) }
        // Trap data: the network log names the app even when the Shield is off or skipped.
        val lookups = records.filterIsInstance<NetActivity.Lookup>()
        lookups.filter { com.securevault.app.trap.Traps.isTrapHost(it.host) }.forEach {
            runCatching { com.securevault.app.trap.TrapAlarm.tripped(ctx, uid = -1, pkg = it.pkg, host = it.host, via = "Network log") }
        }
        // Auto-protect: also catches apps that skip the Shield, or lookups made while it was off.
        val threats = if (lookups.isEmpty()) null else runCatching { BlocklistStore.loadThreats(ctx) }.getOrNull()
        if (threats != null) {
            lookups.filter { it.pkg.isNotEmpty() && threats.isBlocked(it.host) }.distinctBy { it.pkg to it.host }.forEach {
                runCatching { com.securevault.app.apps.AutoProtect.threat(ctx, uid = -1, pkg = it.pkg, host = it.host, via = "Network log") }
            }
        }
        Log.i(TAG, "Saved ${records.size} network records from ${records.map { it.pkg }.toSet().size} app(s)")
    }

    /** What [pkg] did on the network in the last 7 days, newest first. */
    fun of(ctx: Context, pkg: String): List<NetActivity.Target> = load(ctx).of(pkg)

    fun forget(ctx: Context, pkg: String) = update(ctx) { it.forget(pkg) }

    @Synchronized
    fun clear(ctx: Context) {
        file(ctx).delete()
    }

    @Synchronized
    private fun load(ctx: Context): NetActivity =
        runCatching { NetActivity.decode(file(ctx).readText()) }.getOrElse { NetActivity() }

    @Synchronized
    private fun update(ctx: Context, change: (NetActivity) -> Unit) {
        val a = load(ctx)
        change(a)
        a.prune(System.currentTimeMillis())
        val f = file(ctx)
        val tmp = File(f.parentFile, f.name + ".tmp")
        runCatching {
            tmp.writeText(a.encode())
            if (!tmp.renameTo(f)) error("rename failed")
        }.onFailure { Log.w(TAG, "Could not save network activity", it) }
    }
}
