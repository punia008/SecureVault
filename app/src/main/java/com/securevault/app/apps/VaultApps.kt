package com.securevault.app.apps

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.MediaStore
import android.provider.Settings
import androidx.core.net.toUri
import com.securevault.app.net.AppFirewall
import com.securevault.app.net.NetLog
import com.securevault.app.storage.VaultRegistry
import com.securevault.app.vault.Vault

/** Apps inside the vault. Everything here runs in the VAULT copy. */
object VaultApps {
    private const val PLAY_STORE = "com.android.vending"

    data class AppEntry(
        val pkg: String,
        val label: String,
        val isSystem: Boolean,
        val hidden: Boolean,
        val suspended: Boolean,
    )

    sealed interface AddResult {
        data object AlreadyThere : AddResult
        data object EnabledSystemApp : AddResult
        data object OpenedPlayStore : AddResult
        data object NotAvailable : AddResult

        /** Full build: the app's APK on this phone can be copied into the vault. */
        data class CanCopyApk(val apk: ApkInstaller.Apk) : AddResult
    }

    /** Preinstalled apps the user can switch on inside the vault with one tap. */
    enum class SystemAppKind(val title: String) {
        BROWSER("Web browser"),
        CAMERA("Camera"),
        GALLERY("Photos / Gallery"),
        FILES("Files"),
        CALCULATOR("Calculator"),
        CALENDAR("Calendar");

        fun intent(): Intent = when (this) {
            BROWSER -> Intent(Intent.ACTION_VIEW, "https://example.com".toUri())
                .addCategory(Intent.CATEGORY_BROWSABLE)
            CAMERA -> Intent(MediaStore.ACTION_IMAGE_CAPTURE)
            GALLERY -> Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_APP_GALLERY)
            FILES -> Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_APP_FILES)
            CALCULATOR -> Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_APP_CALCULATOR)
            CALENDAR -> Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_APP_CALENDAR)
        }
    }

    /** Lists apps in the vault: launchable ones, plus hidden ones we remember. */
    fun list(ctx: Context): List<AppEntry> {
        val pm = ctx.packageManager
        val reg = VaultRegistry(ctx)
        val launchable = pm.queryIntentActivities(
            Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0,
        ).map { it.activityInfo.packageName }.toSet() - ctx.packageName

        launchable.forEach { pkg -> reg.remember(pkg, labelOf(ctx, pkg) ?: pkg) }

        return (launchable + reg.knownPackages())
            .mapNotNull { pkg ->
                entry(ctx, pkg).also {
                    if (it == null) {
                        reg.forget(pkg)
                        AppFirewall.forget(ctx, pkg) // a reinstall starts with no firewall rule
                        NetLog.forget(ctx, pkg)
                        Quarantine.forget(ctx, pkg)
                        AutoProtect.forget(ctx, pkg)
                    }
                }
            }
            .sortedBy { it.label.lowercase() }
    }

    /** One app's state, or null if it is no longer in the vault. */
    fun entry(ctx: Context, pkg: String): AppEntry? {
        if (pkg == ctx.packageName) return null
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)
        val hidden = runCatching { dpm.isApplicationHidden(admin, pkg) }.getOrDefault(false)
        val info = appInfo(ctx, pkg)
        if (info == null && !hidden) return null
        val suspended = runCatching { dpm.isPackageSuspended(admin, pkg) }.getOrDefault(false)
        return AppEntry(
            pkg = pkg,
            label = info?.let { ctx.packageManager.getApplicationLabel(it).toString() }
                ?: VaultRegistry(ctx).label(pkg) ?: pkg,
            isSystem = info != null && (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
            hidden = hidden,
            suspended = suspended,
        )
    }

    /**
     * Adds an app the user picked on the personal side:
     * 1) already here? 2) a preinstalled app we can switch on? 3) otherwise open Play Store in the vault.
     * Android never lets a normal Profile Owner install an app silently, so step 3 needs the user's tap.
     */
    /** [preferStore]: the personal copy came from Google Play, so get it from Play (with updates) when possible. */
    fun addToVault(
        ctx: Context,
        pkg: String,
        label: String,
        preferStore: Boolean = true,
        apkPaths: List<String> = emptyList(),
    ): AddResult {
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)
        if (runCatching { dpm.isApplicationHidden(admin, pkg) }.getOrDefault(false)) {
            runCatching { dpm.setApplicationHidden(admin, pkg, false) }
            return AddResult.AlreadyThere
        }
        if (appInfo(ctx, pkg) != null) {
            VaultRegistry(ctx).remember(pkg, label)
            return AddResult.AlreadyThere
        }
        runCatching { dpm.enableSystemApp(admin, pkg) } // fails for non-system apps; that's fine
        if (appInfo(ctx, pkg) != null) {
            VaultRegistry(ctx).remember(pkg, label)
            return AddResult.EnabledSystemApp
        }
        // Works only when the vault is on a company-managed phone (Android requires an "affiliated" profile);
        // trying costs nothing.
        if (runCatching { dpm.installExistingPackage(admin, pkg) }.getOrDefault(false) && appInfo(ctx, pkg) != null) {
            VaultRegistry(ctx).remember(pkg, label)
            return AddResult.EnabledSystemApp
        }
        // Never copy store apps: Android keeps one "installer" per app for all users, so a copy would make
        // the store stop updating the personal copy. Those come from Play Store inside the vault instead.
        if (!preferStore) ApkInstaller.findApk(ctx, pkg, apkPaths)?.let { return AddResult.CanCopyApk(it) }
        return if (openPlayStore(ctx, pkg)) AddResult.OpenedPlayStore else AddResult.NotAvailable
    }

    /** Switches on preinstalled apps of the chosen kinds. Returns how many were enabled. */
    fun addSystemApps(ctx: Context, kinds: Collection<SystemAppKind>): Int {
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)
        return kinds.sumOf { kind -> runCatching { dpm.enableSystemApp(admin, kind.intent()) }.getOrDefault(0) }
    }

    /** Opens Play Store inside the vault, at an app's page if [pkg] is given. */
    fun openPlayStore(ctx: Context, pkg: String? = null): Boolean {
        fun build(): Intent? = if (pkg != null) {
            Intent(Intent.ACTION_VIEW, "market://details?id=$pkg".toUri()).setPackage(PLAY_STORE)
        } else {
            ctx.packageManager.getLaunchIntentForPackage(PLAY_STORE)
        }
        fun tryStart(i: Intent?): Boolean = i != null && try {
            ctx.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            true
        } catch (_: ActivityNotFoundException) {
            false
        }
        if (tryStart(build())) return true
        runCatching { Vault.dpm(ctx).enableSystemApp(Vault.admin(ctx), PLAY_STORE) }
        return tryStart(build())
    }

    /** Pause (true) or resume (false). A paused app can't open and its notifications are hidden. */
    fun setSuspended(ctx: Context, pkg: String, suspended: Boolean): Boolean = runCatching {
        Vault.dpm(ctx).setPackagesSuspended(Vault.admin(ctx), arrayOf(pkg), suspended).isEmpty()
    }.getOrDefault(false)

    /** Hide (true) removes the icon but keeps the data. */
    fun setHidden(ctx: Context, pkg: String, hidden: Boolean): Boolean = runCatching {
        Vault.dpm(ctx).setApplicationHidden(Vault.admin(ctx), pkg, hidden)
    }.getOrDefault(false)

    fun launch(ctx: Context, pkg: String): Boolean {
        val i = ctx.packageManager.getLaunchIntentForPackage(pkg) ?: return false
        return runCatching { ctx.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }.isSuccess
    }

    /** Android's own app page (with Uninstall, Clear storage, etc.). */
    fun openAppSettings(ctx: Context, pkg: String) {
        runCatching {
            ctx.startActivity(
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", pkg, null))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
        }
    }

    fun labelOf(ctx: Context, pkg: String): String? =
        appInfo(ctx, pkg)?.let { ctx.packageManager.getApplicationLabel(it).toString() }

    @Suppress("DEPRECATION")
    private fun appInfo(ctx: Context, pkg: String): ApplicationInfo? = try {
        ctx.packageManager.getApplicationInfo(pkg, 0)
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }
}
