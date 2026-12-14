package com.securevault.app.apps

import android.content.Context
import android.util.Log
import androidx.core.content.edit
import com.securevault.app.net.AppFirewall
import com.securevault.app.net.FirewallMode

/**
 * "Contain" a vault app at once: no internet (also no DNS, so nothing can leak out) and paused (it can't
 * run, and its notifications are hidden). Its data stays, so the user can look before deleting. Used by
 * trap data, the panic button and the user's own Quarantine button. Vault copy only.
 */
object Quarantine {
    private const val TAG = "Quarantine"

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("quarantine", Context.MODE_PRIVATE)

    /** Apps in quarantine, with the reason shown to the user. */
    fun all(ctx: Context): Map<String, String> =
        prefs(ctx).all.filterKeys { !it.startsWith("prev:") }.mapValues { it.value.toString() }

    fun reason(ctx: Context, pkg: String): String? = prefs(ctx).getString(pkg, null)

    fun contain(ctx: Context, pkg: String, reason: String): Boolean {
        if (pkg == ctx.packageName) return false
        val p = prefs(ctx)
        if (!p.contains(pkg)) {
            // Remember the user's own internet choice, to give it back on release.
            p.edit(commit = true) {
                putString("prev:$pkg", AppFirewall.mode(ctx, pkg).name)
                putString(pkg, reason)
            }
        }
        AppFirewall.setMode(ctx, pkg, FirewallMode.NO_INTERNET)
        val paused = VaultApps.setSuspended(ctx, pkg, true)
        Log.w(TAG, "Contained $pkg ($reason), paused=$paused")
        return paused
    }

    fun release(ctx: Context, pkg: String) {
        AutoProtect.forgive(ctx, pkg) // before the reason is removed: it checks who quarantined it
        val p = prefs(ctx)
        val prev = FirewallMode.parse(p.getString("prev:$pkg", null))
        p.edit(commit = true) {
            remove(pkg)
            remove("prev:$pkg")
        }
        AppFirewall.setMode(ctx, pkg, prev)
        // Still asleep, in panic or over its storage limit? Then it stays paused for that reason.
        if (pkg !in PauseHolds.heldByOthers(ctx, PauseHolds.Rule.QUARANTINE)) VaultApps.setSuspended(ctx, pkg, false)
        UntrustedApps.syncAsync(ctx) // an app from an unknown source may still have to wait for the Shield
        Log.i(TAG, "Released $pkg")
    }

    fun forget(ctx: Context, pkg: String) = prefs(ctx).edit {
        remove(pkg)
        remove("prev:$pkg")
    }
}
