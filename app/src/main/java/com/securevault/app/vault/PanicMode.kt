package com.securevault.app.vault

import android.content.Context
import android.util.Log
import androidx.core.content.edit
import com.securevault.app.apps.PauseHolds
import com.securevault.app.apps.UntrustedApps
import com.securevault.app.apps.VaultApps
import com.securevault.app.net.VaultVpnService

/**
 * The panic button. Both copies: the Shield drops all internet of the apps it covers (vault apps, or the
 * personal side with Phone Shield on). In the vault it also pauses every app and locks the vault.
 */
object PanicMode {
    private const val TAG = "Panic"

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("panic", Context.MODE_PRIVATE)

    fun isOn(ctx: Context) = prefs(ctx).getBoolean("on", false)

    /** Apps the panic paused (vault). */
    fun held(ctx: Context): Set<String> = prefs(ctx).getStringSet("paused", emptySet())!!.toSet()

    /** Returns a message for the user. */
    fun on(ctx: Context): String {
        prefs(ctx).edit(commit = true) { putBoolean("on", true) }
        VaultVpnService.applyFirewallRules()
        Log.w(TAG, "Panic on")
        if (!Vault.isVaultCopy(ctx)) {
            return if (VaultVpnService.status == VaultVpnService.Status.ON) {
                "Internet is cut for all your personal apps. Now follow the emergency steps."
            } else {
                "Phone Shield is off, so it can't cut the internet. Turn on airplane mode now."
            }
        }
        val apps = VaultApps.list(ctx).filter { !it.suspended }.map { it.pkg }
        val done = apps.filter { VaultApps.setSuspended(ctx, it, true) }
        prefs(ctx).edit(commit = true) { putStringSet("paused", held(ctx) + done) }
        val locked = runCatching { Vault.lock(ctx).first }.getOrDefault(false)
        return "All vault apps are paused and cut off" + if (locked) ", and the vault is locked." else "."
    }

    fun off(ctx: Context) {
        val paused = held(ctx)
        prefs(ctx).edit(commit = true) {
            putBoolean("on", false)
            putStringSet("paused", emptySet())
        }
        VaultVpnService.applyFirewallRules()
        if (Vault.isVaultCopy(ctx)) {
            val held = PauseHolds.heldByOthers(ctx, PauseHolds.Rule.PANIC)
            for (pkg in PauseHolds.mayResume(paused, held)) VaultApps.setSuspended(ctx, pkg, false)
            UntrustedApps.syncAsync(ctx)
            SleepSchedule.apply(ctx) // if it is sleep time, they go back to sleep
        }
        Log.i(TAG, "Panic off")
    }
}
