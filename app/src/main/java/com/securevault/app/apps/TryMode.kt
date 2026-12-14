package com.securevault.app.apps

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.util.Log
import androidx.core.content.edit
import com.securevault.app.notify.Notifications

/**
 * Try an app: it is deleted on its own after 1 or 7 days, unless the user keeps it. When a trial ends the
 * app is quarantined at once (no internet, paused), then removed. The vault copy is the profile owner, so
 * Android usually removes it without asking; if it asks, the app stays in quarantine with a Delete button.
 */
object TryMode {
    private const val TAG = "TryMode"

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("trial", Context.MODE_PRIVATE)

    fun deadline(ctx: Context, pkg: String): Long = prefs(ctx).getLong("end:$pkg", 0)

    fun start(ctx: Context, pkg: String, days: Int) =
        prefs(ctx).edit { putLong("end:$pkg", System.currentTimeMillis() + days * TrialRules.DAY_MS) }

    fun keep(ctx: Context, pkg: String) = prefs(ctx).edit { remove("end:$pkg") }

    /** New apps start on a 7-day trial. */
    fun autoTrial(ctx: Context) = prefs(ctx).getBoolean("auto", false)

    fun setAutoTrial(ctx: Context, on: Boolean) = prefs(ctx).edit {
        putBoolean("auto", on)
        // Only apps installed from now on: remember what is already there.
        putStringSet("seen", VaultApps.list(ctx).map { it.pkg }.toSet())
    }

    /** From the 15-minute vault check. */
    fun check(ctx: Context) {
        val p = prefs(ctx)
        val apps = VaultApps.list(ctx).filter { !it.isSystem }.map { it.pkg }.toSet()
        if (autoTrial(ctx)) {
            val seen = p.getStringSet("seen", emptySet())!!
            (apps - seen).forEach { if (deadline(ctx, it) == 0L) start(ctx, it, 7) }
            p.edit { putStringSet("seen", seen + apps) }
        }
        val deadlines = p.all.filterKeys { it.startsWith("end:") }.mapKeys { it.key.removePrefix("end:") }.mapValues { it.value as Long }
        for (pkg in deadlines.keys - apps) p.edit { remove("end:$pkg") } // already gone
        for (pkg in TrialRules.expired(deadlines.filterKeys { it in apps }, System.currentTimeMillis())) {
            val label = VaultApps.labelOf(ctx, pkg) ?: pkg
            Quarantine.contain(ctx, pkg, "Trial ended")
            p.edit { remove("end:$pkg") }
            uninstall(ctx, pkg)
            Notifications.trialEnded(ctx, pkg, label)
            Log.i(TAG, "Trial of $pkg ended")
        }
    }

    /** Silent for the profile owner on most phones. The result arrives in [Result]. */
    fun uninstall(ctx: Context, pkg: String) {
        val intent = Intent(ctx, Result::class.java).putExtra("pkg", pkg)
        val pi = PendingIntent.getBroadcast(ctx, pkg.hashCode(), intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE)
        runCatching { ctx.packageManager.packageInstaller.uninstall(pkg, pi.intentSender) }
            .onFailure { Log.w(TAG, "Could not remove $pkg", it) }
    }

    class Result : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val pkg = intent.getStringExtra("pkg")
            val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
            // PENDING_USER_ACTION: Android wants the user to confirm. It stays in quarantine; the vault screen offers Delete.
            Log.i(TAG, "Removing $pkg: status $status")
            if (status == PackageInstaller.STATUS_SUCCESS && pkg != null) Quarantine.forget(context, pkg)
        }
    }
}
