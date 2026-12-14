package com.securevault.app.vault

import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.CrossProfileApps
import android.os.Build
import android.os.UserHandle
import android.os.UserManager
import com.securevault.app.MainActivity
import com.securevault.app.apps.PermissionLockdown

/**
 * Small helpers shared by both copies of the app.
 *
 * After setup there are TWO copies of this app on the phone:
 *  - the personal copy (a normal app), and
 *  - the vault copy inside the work profile, which is the Profile Owner.
 * Every DevicePolicyManager call must run in the vault copy.
 */
object Vault {
    const val EXTRA_PKG = "com.securevault.app.extra.PKG"
    const val EXTRA_LABEL = "com.securevault.app.extra.LABEL"

    /** The personal copy came from Google Play: prefer Play in the vault (it keeps the app updated). */
    const val EXTRA_FROM_STORE = "com.securevault.app.extra.FROM_STORE"

    /**
     * Where the personal copy's APK files are. Android won't tell the vault (another user) about an app
     * that isn't installed there, so the personal copy says; the vault checks every path (ApkInstaller.findApk).
     */
    const val EXTRA_APK_PATHS = "com.securevault.app.extra.APK_PATHS"

    fun dpm(ctx: Context): DevicePolicyManager =
        ctx.getSystemService(DevicePolicyManager::class.java)

    fun admin(ctx: Context) = ComponentName(ctx, VaultAdminReceiver::class.java)

    /** True when this copy is the vault copy (the Profile Owner of the work profile). */
    fun isVaultCopy(ctx: Context): Boolean = dpm(ctx).isProfileOwnerApp(ctx.packageName)

    fun addToVaultAction(ctx: Context) = "${ctx.packageName}.action.ADD_TO_VAULT"

    /** Personal -> vault: open a link or file with vault apps (OpenInVaultActivity). */
    fun openInVaultAction(ctx: Context) = "${ctx.packageName}.action.OPEN_IN_VAULT"

    const val EXTRA_URL = "com.securevault.app.extra.URL"

    fun provisioningIntent(ctx: Context): Intent =
        Intent(DevicePolicyManager.ACTION_PROVISION_MANAGED_PROFILE)
            .putExtra(DevicePolicyManager.EXTRA_PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME, admin(ctx))

    /** The vault as seen from the personal copy, or null if there is no vault yet. */
    fun vaultProfile(ctx: Context): UserHandle? =
        ctx.getSystemService(CrossProfileApps::class.java).targetUserProfiles.firstOrNull()

    /** True when the user has paused work apps (the vault is "off"). */
    fun isVaultPaused(ctx: Context, profile: UserHandle): Boolean =
        ctx.getSystemService(UserManager::class.java).isQuietModeEnabled(profile)

    /** Opens the vault copy's main screen. Returns false if Android refused (for example, vault paused). */
    fun openVault(activity: Activity): Boolean {
        val profile = vaultProfile(activity) ?: return false
        return runCatching {
            activity.getSystemService(CrossProfileApps::class.java)
                .startMainActivity(ComponentName(activity, MainActivity::class.java), profile)
        }.isSuccess
    }

    /** True when the vault still shares the phone's lock screen instead of having its own PIN. */
    fun needsOwnPin(ctx: Context): Boolean {
        val dpm = dpm(ctx)
        val admin = admin(ctx)
        return runCatching {
            dpm.isUsingUnifiedPassword(admin) ||
                (Build.VERSION.SDK_INT >= 31 && !dpm.isActivePasswordSufficient)
        }.getOrDefault(false)
    }

    const val NEEDS_PIN = "Set a separate vault PIN first. Without it, this would lock the whole phone."

    /** Locks the vault and removes its encryption key from memory (the "panic lock"). */
    fun lockNow(ctx: Context): String = lock(ctx).second

    /** True when the vault has its own PIN, so locking it doesn't lock the whole phone. */
    fun canLock(ctx: Context): Boolean =
        runCatching { !dpm(ctx).isUsingUnifiedPassword(admin(ctx)) }.getOrDefault(false)

    /** Like [lockNow], and also says whether the vault really got locked. */
    fun lock(ctx: Context): Pair<Boolean, String> {
        val dpm = dpm(ctx)
        if (!canLock(ctx)) return false to NEEDS_PIN
        return runCatching {
            dpm.lockNow(DevicePolicyManager.FLAG_EVICT_CREDENTIAL_ENCRYPTION_KEY)
            true to "Vault locked."
        }.getOrElse {
            runCatching { dpm.lockNow(); true to "Vault locked." }
                .getOrElse { e -> false to "Could not lock the vault: ${e.message}" }
        }
    }

    /** Removes the whole vault and everything in it. Call only from the vault copy, after the user confirms. */
    /**
     * Deletes the vault. First removes the vault's permission rules, so a phone that shuts down right after
     * can't be left unable to boot (see [PermissionLockdown.clearAllRules]). Slow: call off the main thread.
     */
    fun deleteVault(ctx: Context) {
        val cleared = PermissionLockdown.clearAllRules(ctx)
        android.util.Log.i("Vault", "Removed $cleared permission rule(s) before deleting the vault")
        // For a work-profile owner this removes the profile only, never the whole phone.
        // Never call wipeDevice(): for apps targeting API 34+ it factory-resets the phone.
        dpm(ctx).wipeData(0)
    }
}
