package com.securevault.app.vault

import android.Manifest
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.UserManager
import android.util.Log
import com.securevault.app.BuildConfig
import com.securevault.app.R
import com.securevault.app.apps.ApkInstaller
import com.securevault.app.storage.VaultRegistry

private const val TAG = "VaultSetup"

/** Runs [block] and logs instead of crashing. One failed policy must not stop the others. */
internal fun safe(what: String, block: () -> Unit) {
    try {
        block()
    } catch (e: Exception) {
        Log.w(TAG, "Could not $what", e)
    }
}

object VaultSetup {
    /** Finishes setup inside the vault. Safe to call more than once. */
    fun finish(ctx: Context) {
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)
        if (!dpm.isProfileOwnerApp(ctx.packageName)) return

        VaultPolicies.applyBase(ctx)

        safe("allow own notifications") {
            if (Build.VERSION.SDK_INT >= 33) {
                dpm.setPermissionGrantState(
                    admin, ctx.packageName, Manifest.permission.POST_NOTIFICATIONS,
                    DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED,
                )
            }
        }
        safe("enable the add-to-vault screen") {
            ctx.packageManager.setComponentEnabledSetting(
                ComponentName(ctx, AddToVaultActivity::class.java),
                PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
                PackageManager.DONT_KILL_APP,
            )
        }
        safe("set profile name") { dpm.setProfileName(admin, ctx.getString(R.string.vault_name)) }
        safe("set support message") { dpm.setShortSupportMessage(admin, ctx.getString(R.string.support_message)) }
        safe("enable the vault") { dpm.setProfileEnabled(admin) }
    }
}

/** The vault's base rules. Applied at setup, after reboot and after app updates. */
object VaultPolicies {
    /**
     * The only request allowed between the two copies of the app: personal -> vault, "add this app to
     * the vault" (AddToVaultActivity). Re-applied after every boot and update.
     */
    fun applyCrossProfileFilters(ctx: Context) {
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)
        val filter = IntentFilter(Vault.addToVaultAction(ctx)).apply { addCategory(Intent.CATEGORY_DEFAULT) }
        // The flag names read backwards. FLAG_MANAGED_CAN_ACCESS_PARENT = "activities in the vault
        // handle intents sent from the personal side", which is what we want. Clearing first also
        // removes wrong filters from older builds; this is the only filter the app owns.
        dpm.clearCrossProfileIntentFilters(admin)
        dpm.addCrossProfileIntentFilter(admin, filter, DevicePolicyManager.FLAG_MANAGED_CAN_ACCESS_PARENT)
        // Open a link or a file in the vault (share menu > Check with Secure Vault). Two filters: links come
        // as an extra, files as content data with any type.
        val open = IntentFilter(Vault.openInVaultAction(ctx)).apply { addCategory(Intent.CATEGORY_DEFAULT) }
        val openFile = IntentFilter(Vault.openInVaultAction(ctx)).apply {
            addCategory(Intent.CATEGORY_DEFAULT)
            addDataScheme("content")
            runCatching { addDataType("*/*") }
        }
        dpm.addCrossProfileIntentFilter(admin, open, DevicePolicyManager.FLAG_MANAGED_CAN_ACCESS_PARENT)
        dpm.addCrossProfileIntentFilter(admin, openFile, DevicePolicyManager.FLAG_MANAGED_CAN_ACCESS_PARENT)
        // Only the vault copy handles it (an update can add the screen to an older vault, so enable it here).
        ctx.packageManager.setComponentEnabledSetting(
            ComponentName(ctx, OpenInVaultActivity::class.java),
            PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
            PackageManager.DONT_KILL_APP,
        )
    }

    fun applyPermissionPolicy(ctx: Context) {
        Vault.dpm(ctx).setPermissionPolicy(
            Vault.admin(ctx),
            if (VaultRegistry(ctx).autoDenyPermissions) {
                DevicePolicyManager.PERMISSION_POLICY_AUTO_DENY
            } else {
                DevicePolicyManager.PERMISSION_POLICY_PROMPT
            },
        )
    }

    fun applyBase(ctx: Context) {
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)

        // Apps ask for permissions as normal (or are denied without asking, if the user chose that);
        // the per-app "Block" switches lock the ones you choose.
        safe("set permission policy") { applyPermissionPolicy(ctx) }
        safe("set up cross-profile requests") { applyCrossProfileFilters(ctx) }

        listOf(
            UserManager.DISALLOW_CROSS_PROFILE_COPY_PASTE, // no copying out of the vault
            UserManager.DISALLOW_SHARE_INTO_MANAGED_PROFILE, // no sharing into the vault
            UserManager.DISALLOW_UNIFIED_PASSWORD, // vault needs its own PIN
            UserManager.DISALLOW_BLUETOOTH_SHARING,
            // No user-installed certificates in the vault: they let someone read vault apps' HTTPS traffic.
            UserManager.DISALLOW_CONFIG_CREDENTIALS,
        ).forEach { r -> safe("add restriction $r") { dpm.addUserRestriction(admin, r) } }

        // ADB inside the vault: allowed in debug builds so you can test, blocked in release.
        safe("set debugging restriction") {
            if (BuildConfig.DEBUG) {
                dpm.clearUserRestriction(admin, UserManager.DISALLOW_DEBUGGING_FEATURES)
            } else {
                dpm.addUserRestriction(admin, UserManager.DISALLOW_DEBUGGING_FEATURES)
            }
        }

        safe("set screenshot rule") {
            dpm.setScreenCaptureDisabled(admin, VaultRegistry(ctx).blockScreenshots)
        }

        // Vault contacts stay in the vault: the personal dialer, contacts search and car Bluetooth can't see them.
        safe("keep vault contacts in the vault") {
            if (Build.VERSION.SDK_INT >= 34) {
                val none = android.app.admin.PackagePolicy(android.app.admin.PackagePolicy.PACKAGE_POLICY_ALLOWLIST)
                dpm.setManagedProfileCallerIdAccessPolicy(none)
                dpm.setManagedProfileContactsAccessPolicy(none)
            } else {
                @Suppress("DEPRECATION")
                dpm.setCrossProfileCallerIdDisabled(admin, true)
                @Suppress("DEPRECATION")
                dpm.setCrossProfileContactsSearchDisabled(admin, true)
            }
            dpm.setBluetoothContactSharingDisabled(admin, true)
        }

        // No "connected apps": no app may talk to its other copy across the vault wall.
        safe("no connected apps") { dpm.setCrossProfilePackages(admin, emptySet()) }

        // MEDIUM = at least a 4-digit PIN without simple patterns. Use HIGH for stricter PINs.
        safe("set PIN complexity") {
            if (Build.VERSION.SDK_INT >= 31) {
                dpm.setRequiredPasswordComplexity(DevicePolicyManager.PASSWORD_COMPLEXITY_MEDIUM)
            } else {
                // Android 11 has no complexity API: the old quality rule gives the same MEDIUM bar
                // (a PIN of 4+ digits without repeats or sequences like 1234). Without this the vault
                // on Android 11 had no PIN rule at all (found by the first CI run on API 30).
                @Suppress("DEPRECATION")
                dpm.setPasswordQuality(admin, DevicePolicyManager.PASSWORD_QUALITY_NUMERIC_COMPLEX)
                @Suppress("DEPRECATION")
                dpm.setPasswordMinimumLength(admin, 4)
            }
        }

        // Only system accessibility services may run in the vault. This also closes the path where an
        // APK installed through a session skips Android's "restricted settings" gate.
        safe("limit accessibility services") {
            dpm.setPermittedAccessibilityServices(admin, emptyList())
        }

        // Only the phone's own keyboards in the vault. A keyboard sees every PIN and password typed.
        safe("limit keyboards") { dpm.setPermittedInputMethods(admin, emptyList()) }

        // Only the phone's own notification readers on the personal side may see vault notifications
        // (they carry bank codes and messages). Downloaded "notification reader" apps can't.
        safe("limit notification readers") { dpm.setPermittedCrossProfileNotificationListeners(admin, emptyList()) }

        safe("set install rule") { applyInstallRule(ctx) }

        // Android 15+: on-device scanning that warns about deceptive apps (fake banks, scams).
        safe("turn on content protection") {
            if (Build.VERSION.SDK_INT >= 35) {
                dpm.setContentProtectionPolicy(admin, DevicePolicyManager.CONTENT_PROTECTION_ENABLED)
            }
        }
    }

    /**
     * Apps in the vault can't install other apps from files or the browser, unless the user allowed it.
     * Left alone while our own install is running: it lifted the block for that install and puts it back.
     */
    fun applyInstallRule(ctx: Context) {
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)
        when {
            VaultRegistry(ctx).allowApkInstalls ->
                dpm.clearUserRestriction(admin, UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES)
            !ApkInstaller.installInProgress(ctx) ->
                dpm.addUserRestriction(admin, UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES)
        }
    }
}
