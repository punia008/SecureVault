package com.securevault.app.apps

import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.content.Context
import android.net.ConnectivityManager
import android.util.Log
import androidx.core.content.edit
import com.securevault.app.notify.Notifications
import java.time.LocalDate

/**
 * "This app sent 300 MB": Android's own data-usage counters, per app, for the vault's apps. The vault
 * copy is the profile owner, which may read them for its own profile without usage access.
 */
object UploadAlarm {
    private const val TAG = "UploadAlarm"
    private const val DAY_MS = 86_400_000L

    /** Bytes sent by each vault app in the last 24 hours. Empty if Android won't say. */
    fun sentLastDay(ctx: Context): Map<String, Long> {
        val nsm = ctx.getSystemService(NetworkStatsManager::class.java) ?: return emptyMap()
        val pm = ctx.packageManager
        val end = System.currentTimeMillis()
        val byUid = HashMap<Int, Long>()
        for (type in listOf(ConnectivityManager.TYPE_WIFI, ConnectivityManager.TYPE_MOBILE)) {
            runCatching {
                @Suppress("DEPRECATION")
                nsm.querySummary(type, null, end - DAY_MS, end).use { stats ->
                    val b = NetworkStats.Bucket()
                    while (stats.hasNextBucket()) {
                        stats.getNextBucket(b)
                        if (b.uid >= 0) byUid[b.uid] = (byUid[b.uid] ?: 0L) + b.txBytes
                    }
                }
            }.onFailure { Log.w(TAG, "No data usage for network type $type: $it") }
        }
        val out = HashMap<String, Long>()
        for ((uid, bytes) in byUid) {
            if (uid % 100_000 < 10_000) continue // Android itself (system, root, DNS...), not an app
            val pkg = pm.getPackagesForUid(uid)?.firstOrNull() ?: continue
            if (pkg == ctx.packageName) continue
            // The phone's own apps (Play services backups, Play Store) are not what this alarm is for.
            val system = runCatching { (pm.getApplicationInfo(pkg, 0).flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0 }.getOrDefault(true)
            if (system) continue
            out[pkg] = (out[pkg] ?: 0L) + bytes
        }
        return out
    }

    /** From the 15-minute vault check. */
    fun check(ctx: Context) {
        val sent = sentLastDay(ctx)
        if (sent.isEmpty()) return
        val p = prefs(ctx)
        val today = LocalDate.now().toString()
        if (p.getString("day", "") != today) p.edit { putString("day", today); putStringSet("warned", emptySet()) }
        val unknown = sent.keys.filter { UnknownAppScanner.originOf(ctx, it).isUnknownSource }.toSet()
        val found = UploadRules.alarms(sent, unknown, muted(ctx), p.getStringSet("warned", emptySet())!!)
        if (found.isEmpty()) return
        p.edit {
            putStringSet("warned", p.getStringSet("warned", emptySet())!! + found.map { it.pkg })
            for (a in found) putInt("count:${a.pkg}", p.getInt("count:${a.pkg}", 0) + 1)
        }
        for (a in found) {
            val label = VaultApps.labelOf(ctx, a.pkg) ?: a.pkg
            Log.w(TAG, "$label sent ${a.sentBytes / UploadRules.MB} MB in 24 h")
            Notifications.upload(ctx, a.pkg, label, a.sentBytes)
            AutoProtect.bigUpload(ctx, a.pkg, android.text.format.Formatter.formatShortFileSize(ctx, a.sentBytes) + " in 24 hours")
        }
    }

    /** How many alarms each app had (for the report card). */
    fun counts(ctx: Context): Map<String, Int> =
        prefs(ctx).all.filterKeys { it.startsWith("count:") }.mapKeys { it.key.removePrefix("count:") }.mapValues { (it.value as? Int) ?: 0 }

    fun muted(ctx: Context): Set<String> = prefs(ctx).getStringSet("muted", emptySet())!!.toSet()

    fun mute(ctx: Context, pkg: String) = prefs(ctx).edit {
        putStringSet("muted", muted(ctx) + pkg)
        remove("count:$pkg")
    }

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("upload_alarm", Context.MODE_PRIVATE)
}
