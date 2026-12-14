package com.securevault.app.vault

import android.content.Context
import android.util.Log
import androidx.core.content.edit
import com.securevault.app.apps.PauseHolds
import com.securevault.app.apps.UntrustedApps
import com.securevault.app.apps.VaultApps
import java.time.LocalTime

/**
 * Vault apps sleep at set hours (night, work, study): they are paused and can't run, send or notify.
 * Checked by the 15-minute vault worker and whenever the user changes the hours.
 */
object SleepSchedule {
    private const val TAG = "SleepSchedule"

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("sleep", Context.MODE_PRIVATE)

    fun enabled(ctx: Context) = prefs(ctx).getBoolean("on", false)
    fun start(ctx: Context) = prefs(ctx).getInt("start", 23 * 60)
    fun end(ctx: Context) = prefs(ctx).getInt("end", 7 * 60)
    fun isAsleep(ctx: Context) = paused(ctx).isNotEmpty()

    /** Apps the sleep hours paused. */
    fun paused(ctx: Context): Set<String> = prefs(ctx).getStringSet("paused", emptySet())!!.toSet()

    fun set(ctx: Context, on: Boolean, start: Int = start(ctx), end: Int = end(ctx)) {
        prefs(ctx).edit(commit = true) {
            putBoolean("on", on)
            putInt("start", start)
            putInt("end", end)
        }
        apply(ctx)
    }

    @Synchronized
    fun apply(ctx: Context) {
        if (!Vault.isVaultCopy(ctx)) return
        val p = prefs(ctx)
        val now = LocalTime.now().let { it.hour * 60 + it.minute }
        val sleep = enabled(ctx) && SleepRules.inWindow(now, start(ctx), end(ctx))
        val paused = p.getStringSet("paused", emptySet())!!
        if (sleep) {
            val apps = VaultApps.list(ctx).filter { !it.suspended }.map { it.pkg }
            val done = apps.filter { VaultApps.setSuspended(ctx, it, true) }
            if (done.isNotEmpty()) Log.i(TAG, "Sleeping: paused ${done.size} app(s)")
            p.edit(commit = true) { putStringSet("paused", paused + done) }
        } else if (paused.isNotEmpty()) {
            // Wake only what we paused, and not what something else is holding (quarantine, storage limit).
            val held = PauseHolds.heldByOthers(ctx, PauseHolds.Rule.SLEEP)
            for (pkg in PauseHolds.mayResume(paused, held)) VaultApps.setSuspended(ctx, pkg, false)
            p.edit(commit = true) { putStringSet("paused", emptySet()) }
            UntrustedApps.syncAsync(ctx) // apps that must wait for the Shield stay paused
            Log.i(TAG, "Awake: resumed ${paused.size} app(s)")
        }
    }
}
