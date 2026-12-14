package com.securevault.app.net

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.UserManager
import android.util.Log
import com.securevault.app.apps.UntrustedApps
import com.securevault.app.vault.Vault

/**
 * Turns the Shield on and off. The personal copy runs its own Shield ("Phone Shield") with Android's
 * normal VPN consent; everything below about always-on applies to the vault.
 *
 * Turns Vault Shield on and off. The vault copy is the profile owner, so it can make the Shield an
 * "always-on VPN" with lockdown for the vault: Android starts it at boot and blocks vault internet
 * while it is not running. No system VPN dialog is needed, so our own disclosure comes first (Play rule).
 */
object Shield {
    private const val TAG = "Shield"

    sealed interface Result {
        data object On : Result
        /** Always-on failed; the caller must show Android's VPN consent with this intent, then call [start]. */
        data class NeedsConsent(val intent: Intent) : Result
        data class Failed(val message: String) : Result
    }

    fun enable(ctx: Context): Result {
        val s = ShieldSettings(ctx)
        s.enabled = true
        s.lastError = null
        // The personal copy is not an admin: Android's normal VPN consent is the only way there.
        val alwaysOn = Vault.isVaultCopy(ctx) && applyAlwaysOn(ctx)
        if (!alwaysOn) {
            VpnService.prepare(ctx)?.let { return Result.NeedsConsent(it) }
        }
        start(ctx)
        BlocklistWorker.schedule(ctx, runNow = true)
        return Result.On
    }

    fun disable(ctx: Context) {
        val s = ShieldSettings(ctx)
        s.enabled = false
        if (Vault.isVaultCopy(ctx)) {
            val dpm = Vault.dpm(ctx)
            val admin = Vault.admin(ctx)
            runCatching { dpm.clearUserRestriction(admin, UserManager.DISALLOW_CONFIG_VPN) }
            runCatching { dpm.setAlwaysOnVpnPackage(admin, null, false, null) }
                .onFailure { Log.w(TAG, "Could not clear always-on VPN", it) }
        }
        runCatching { ctx.startService(Intent(ctx, VaultVpnService::class.java).setAction(VaultVpnService.ACTION_STOP)) }
        BlocklistWorker.cancel(ctx)
        UntrustedApps.syncAsync(ctx) // apps from unknown sources pause until the Shield is back
    }

    /** Starts (or restarts, to apply new settings) the tunnel. */
    fun start(ctx: Context, restart: Boolean = false) {
        val i = Intent(ctx, VaultVpnService::class.java)
        if (restart) i.action = VaultVpnService.ACTION_RESTART
        runCatching { ctx.startForegroundService(i) }.onFailure { Log.w(TAG, "Could not start the Shield", it) }
        UntrustedApps.syncAsync(ctx) // resumes apps from unknown sources that waited for the Shield
    }

    /** After boot, an app update or a vault rules refresh. */
    fun resume(ctx: Context) {
        if (!ShieldSettings(ctx).enabled) return
        if (Vault.isVaultCopy(ctx)) {
            applyAlwaysOn(ctx)
        } else if (VpnService.prepare(ctx) != null) {
            // The user gave the VPN to another app, or took ours away: wait for them to turn it on again.
            return
        }
        start(ctx)
        BlocklistWorker.schedule(ctx, runNow = false)
    }

    /**
     * Makes us the vault's always-on VPN. With lockdown, apps that skip the Shield are put on
     * Android's lockdown allow list, so they still get internet outside the tunnel.
     * Returns false if Android refused (then a normal VPN consent is needed).
     */
    fun applyAlwaysOn(ctx: Context): Boolean {
        val s = ShieldSettings(ctx)
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)
        val ok = runCatching {
            if (s.lockdown) {
                dpm.setAlwaysOnVpnPackage(admin, ctx.packageName, true, s.skipApps)
            } else {
                dpm.setAlwaysOnVpnPackage(admin, ctx.packageName, false, null)
            }
        }.onFailure { Log.w(TAG, "Could not set always-on VPN", it) }.isSuccess
        // Stop vault apps and the user from switching the VPN off or to another app in Settings.
        if (ok) runCatching { dpm.addUserRestriction(admin, UserManager.DISALLOW_CONFIG_VPN) }
        return ok
    }

    /** Each copy has its own Shield: the vault's, and one for the personal side of the phone. */
    fun title(ctx: Context): String = if (Vault.isVaultCopy(ctx)) "Vault Shield" else "Phone Shield"

    /** Who the Shield protects, for sentences: "every vault app" / "every app on this phone". */
    fun apps(ctx: Context): String = if (Vault.isVaultCopy(ctx)) "vault apps" else "apps on this phone"

    fun isAlwaysOn(ctx: Context): Boolean =
        runCatching { Vault.dpm(ctx).getAlwaysOnVpnPackage(Vault.admin(ctx)) == ctx.packageName }.getOrDefault(false)

    fun isLockdown(ctx: Context): Boolean =
        runCatching { Vault.dpm(ctx).isAlwaysOnVpnLockdownEnabled(Vault.admin(ctx)) }.getOrDefault(false)
}
