package com.securevault.app.apps

import android.accessibilityservice.AccessibilityService
import android.app.admin.DeviceAdminReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.LauncherApps
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.UserHandle
import android.provider.Settings
import android.service.notification.NotificationListenerService
import android.util.Log
import androidx.core.content.edit
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.securevault.app.notify.Notifications
import com.securevault.app.vault.Vault
import java.util.concurrent.TimeUnit

/** One app on the personal side that did not come from the phone or a trusted store. */
data class UnknownApp(
    val pkg: String,
    val label: String,
    val versionCode: Long,
    val origin: Origin,
    val originText: String,
    val report: RiskReport,
    val installedAt: Long,
) {
    /** We notify once per app version. */
    val key get() = "$pkg:$versionCode"
}

/**
 * Finds personal-side apps from unknown sources (APK files, adb, apps that aren't stores).
 * Runs in the personal copy only: the vault copy can't see personal apps.
 */
object UnknownAppScanner {
    private const val TAG = "UnknownApps"

    fun scan(ctx: Context): List<UnknownApp> {
        val pm = ctx.packageManager
        val accessibility = servicePackages(pm, Intent(AccessibilityService.SERVICE_INTERFACE))
        val listeners = servicePackages(pm, Intent(NotificationListenerService.SERVICE_INTERFACE))
        val admins = pm.queryBroadcastReceivers(Intent(DeviceAdminReceiver.ACTION_DEVICE_ADMIN_ENABLED), 0)
            .map { it.activityInfo.packageName }.toSet()
        val trusted = ScannerState(ctx).trusted
        val out = mutableListOf<UnknownApp>()
        for (info in installedPackages(pm)) {
            val app = info.applicationInfo ?: continue
            if (info.packageName == ctx.packageName || info.packageName in trusted) continue
            val origin = runCatching { AppOrigin.classify(facts(pm, info.packageName, app)) }
                .getOrElse { Origin(OriginKind.UNKNOWN) }
            if (!origin.isUnknownSource) continue
            val report = RiskScore.assess(
                permissions = info.requestedPermissions?.toSet() ?: emptySet(),
                hasAccessibilityService = info.packageName in accessibility,
                hasNotificationListener = info.packageName in listeners,
                hasDeviceAdmin = info.packageName in admins,
            )
            out += UnknownApp(
                pkg = info.packageName,
                label = pm.getApplicationLabel(app).toString(),
                versionCode = info.longVersionCode,
                origin = origin,
                originText = AppOrigin.describe(origin) { labelOf(pm, it) },
                report = report,
                installedAt = info.firstInstallTime,
            )
        }
        // Most dangerous first, then newest.
        return out.sortedWith(compareByDescending<UnknownApp> { it.report.risk }.thenByDescending { it.installedAt })
    }

    /** Where one personal app came from. */
    fun originOf(ctx: Context, pkg: String): Origin = runCatching {
        val pm = ctx.packageManager
        AppOrigin.classify(facts(pm, pkg, pm.getApplicationInfo(pkg, 0)))
    }.getOrElse { Origin(OriginKind.UNKNOWN) }

    private fun facts(pm: PackageManager, pkg: String, app: ApplicationInfo): SourceFacts {
        val src = pm.getInstallSourceInfo(pkg)
        val source = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) src.packageSource else AppOrigin.SOURCE_UNSPECIFIED
        return SourceFacts(
            isSystemApp = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
            initiator = src.initiatingPackageName,
            initiatorIsSystem = isSystem(pm, src.initiatingPackageName),
            installer = src.installingPackageName,
            installerIsSystem = isSystem(pm, src.installingPackageName),
            packageSource = source,
        )
    }

    private fun isSystem(pm: PackageManager, pkg: String?): Boolean {
        if (pkg == null) return false
        if (pkg == AppOrigin.SHELL) return true
        return runCatching { (pm.getApplicationInfo(pkg, 0).flags and ApplicationInfo.FLAG_SYSTEM) != 0 }.getOrDefault(false)
    }

    private fun labelOf(pm: PackageManager, pkg: String): String =
        runCatching { pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString() }.getOrDefault(pkg)

    private fun installedPackages(pm: PackageManager): List<PackageInfo> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        }

    private fun servicePackages(pm: PackageManager, intent: Intent): Set<String> =
        pm.queryIntentServices(intent, 0).map { it.serviceInfo.packageName }.toSet()

    /** True if the app is installed inside the vault too (then the personal copy can go). */
    fun isInVault(ctx: Context, pkg: String, vault: UserHandle?): Boolean {
        vault ?: return false
        val la = ctx.getSystemService(LauncherApps::class.java)
        return runCatching { la.getActivityList(pkg, vault).isNotEmpty() }.getOrDefault(false)
    }

    /**
     * Notifies about apps we haven't told the user about yet. Uses getChangedPackages so the
     * 15-minute check costs almost nothing when nothing was installed.
     */
    fun checkAndNotify(ctx: Context, force: Boolean = false) {
        val state = ScannerState(ctx)
        val boot = Settings.Global.getInt(ctx.contentResolver, Settings.Global.BOOT_COUNT, 0)
        val sameBoot = state.bootCount == boot
        val changes = if (sameBoot) ctx.packageManager.getChangedPackages(state.sequence) else null
        if (!force && sameBoot && changes == null && state.sequence > 0) return
        val apps = scan(ctx)
        val fresh = apps.filter { it.key !in state.notified }
        if (fresh.isNotEmpty()) {
            Notifications.unknownApps(ctx, fresh.map { it.label }, fresh.any { it.report.risk == Risk.HIGH })
            state.notified = state.notified + fresh.map { it.key }
        }
        state.bootCount = boot
        state.sequence = changes?.sequenceNumber ?: ctx.packageManager.getChangedPackages(0)?.sequenceNumber ?: 0
        state.lastScan = System.currentTimeMillis()
        Log.i(TAG, "Scan: ${apps.size} from unknown sources, ${fresh.size} new")
    }
}

/** Scanner memory (personal copy). */
class ScannerState(ctx: Context) {
    private val p = ctx.getSharedPreferences("scanner", Context.MODE_PRIVATE)

    /** Apps the user said are fine. */
    var trusted: Set<String>
        get() = p.getStringSet("trusted", emptySet())!!.toSet()
        set(v) = p.edit { putStringSet("trusted", v) }

    var notified: Set<String>
        get() = p.getStringSet("notified", emptySet())!!.toSet()
        set(v) = p.edit { putStringSet("notified", v.toList().takeLast(500).toSet()) }

    var sequence: Int
        get() = p.getInt("sequence", 0)
        set(v) = p.edit { putInt("sequence", v) }

    var bootCount: Int
        get() = p.getInt("boot_count", -1)
        set(v) = p.edit { putInt("boot_count", v) }

    var lastScan: Long
        get() = p.getLong("last_scan", 0)
        set(v) = p.edit { putLong("last_scan", v) }

    fun trust(pkg: String) {
        trusted = trusted + pkg
    }
}

/** Every 15 minutes (Android's minimum for background work). */
class ScanWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        if (Vault.isVaultCopy(applicationContext)) return Result.success()
        runCatching { UnknownAppScanner.checkAndNotify(applicationContext) }
            .onFailure { Log.w("UnknownApps", "Scan failed", it) }
        // Accessibility or admin can be switched on without any install, so this runs every time.
        runCatching { SpyCheck.checkAndNotify(applicationContext) }
            .onFailure { Log.w("SpyCheck", "Spy check failed", it) }
        runCatching { com.securevault.app.notify.WeeklyReport.maybeSend(applicationContext) }
            .onFailure { Log.w("WeeklyReport", "Failed", it) }
        return Result.success()
    }

    companion object {
        fun schedule(ctx: Context) {
            WorkManager.getInstance(ctx).enqueueUniquePeriodicWork(
                "unknown_app_scan",
                ExistingPeriodicWorkPolicy.KEEP,
                PeriodicWorkRequestBuilder<ScanWorker>(15, TimeUnit.MINUTES).build(),
            )
        }
    }
}
