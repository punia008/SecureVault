package com.securevault.app.trap

import android.content.Context
import android.content.pm.ApplicationInfo
import android.util.Log
import androidx.core.content.edit
import com.securevault.app.apps.Quarantine
import com.securevault.app.notify.Notifications
import com.securevault.app.vault.Vault

/** Something used trap data: find the app, contain it, tell the user. */
object TrapAlarm {
    private const val TAG = "TrapAlarm"
    private const val QUIET_MS = 10 * 60_000L

    data class Event(val time: Long, val pkg: String, val label: String, val kind: Traps.Kind?, val via: String, val contained: Boolean)

    @Synchronized
    fun tripped(ctx: Context, uid: Int, pkg: String?, host: String, via: String) {
        val pm = ctx.packageManager
        val who = pkg?.takeIf { it.isNotEmpty() } ?: if (uid >= 0) pm.getPackagesForUid(uid)?.firstOrNull() else null
        if (who == ctx.packageName) return
        val trap = Traps.match(TrapStore.list(ctx), host)
        val now = System.currentTimeMillis()
        val p = prefs(ctx)
        val quietKey = "last:${who ?: "?"}"
        if (now - p.getLong(quietKey, 0) < QUIET_MS) return // one alarm per app per 10 minutes
        p.edit { putLong(quietKey, now) }

        val info = who?.let { runCatching { pm.getApplicationInfo(it, 0) }.getOrNull() }
        val label = info?.let { pm.getApplicationLabel(it).toString() } ?: who ?: "An unknown app"
        // Never contain the phone's own parts (Android's DNS service may be named as the asker).
        val isSystem = info == null || (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val contained = Vault.isVaultCopy(ctx) && !isSystem &&
            Quarantine.contain(ctx, who!!, "Used trap data (${trap?.kind?.title ?: "trap link"})")
        val e = Event(now, who.orEmpty(), label, trap?.kind, via, contained)
        save(ctx, e)
        Log.w(TAG, "Trap used by $who (uid $uid) via $via: $host, contained=$contained")
        Notifications.trap(ctx, label, trap?.kind?.title, contained, personalSide = !Vault.isVaultCopy(ctx))
    }

    fun events(ctx: Context): List<Event> = prefs(ctx).getString("events", "").orEmpty().lineSequence().mapNotNull { line ->
        val f = line.split('\t')
        if (f.size < 6) null else Event(
            f[0].toLongOrNull() ?: 0, f[1], f[2], runCatching { Traps.Kind.valueOf(f[3]) }.getOrNull(), f[4], f[5] == "1",
        )
    }.toList()

    fun clearEvents(ctx: Context) = prefs(ctx).edit { remove("events") }

    private fun save(ctx: Context, e: Event) {
        val clean = { s: String -> s.replace('\t', ' ').replace('\n', ' ') }
        val line = listOf(e.time.toString(), clean(e.pkg), clean(e.label), e.kind?.name ?: "-", e.via, if (e.contained) "1" else "0").joinToString("\t")
        val all = (listOf(line) + prefs(ctx).getString("events", "").orEmpty().lines().filter { it.isNotBlank() }).take(30)
        prefs(ctx).edit(commit = true) { putString("events", all.joinToString("\n")) }
    }

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("trap_alarm", Context.MODE_PRIVATE)
}
