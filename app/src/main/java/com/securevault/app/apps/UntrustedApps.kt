package com.securevault.app.apps

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.util.Log
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.securevault.app.net.ShieldSettings
import com.securevault.app.storage.VaultRegistry
import com.securevault.app.vault.Vault
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Applies [UntrustedRules] in the VAULT copy: apps from unknown sources start with risky permissions
 * blocked, and stay paused while Vault Shield is off (so they never reach the internet unfiltered).
 *
 * Android has no "app installed" callback for a Profile Owner whose process isn't running, so this runs
 * when it can: when the vault opens, when the Shield turns on or off, after our own installs, at boot,
 * on install broadcasts while the Shield's service runs, and every 15 minutes.
 */
object UntrustedApps {
    private const val TAG = "UntrustedApps"
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "untrusted-apps") }

    /** Non-system apps in the vault that did not come from a trusted store. */
    fun find(ctx: Context): Set<String> {
        @Suppress("DEPRECATION")
        val apps = ctx.packageManager.getInstalledApplications(0)
        return apps.asSequence()
            .filter { it.packageName != ctx.packageName && (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 }
            .filter { UnknownAppScanner.originOf(ctx, it.packageName).isUnknownSource }
            .map { it.packageName }
            .toSet()
    }

    /** Applies the rules now. Cheap when nothing changed. Call off the main thread. */
    @Synchronized
    fun sync(ctx: Context) {
        if (!Vault.isVaultCopy(ctx)) return
        val reg = VaultRegistry(ctx)
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)
        val untrusted = runCatching { find(ctx) }.getOrElse {
            Log.w(TAG, "Could not list vault apps", it)
            return
        }
        val ruleOn = reg.strictUnknownApps
        if (ruleOn) {
            for (pkg in UntrustedRules.needsDefaults(untrusted, reg.defaultsApplied())) {
                val blocked = UntrustedRules.groupsToBlock(PermissionLockdown.requestedGroups(ctx, pkg))
                blocked.forEach { PermissionLockdown.setDenied(ctx, pkg, it, true) }
                reg.markDefaultsApplied(pkg)
                Log.i(TAG, "$pkg is from an unknown source: blocked ${blocked.map { it.name }}")
            }
        }
        val before = reg.shieldPaused()
        val suspended = (untrusted + before).filter { pkg ->
            runCatching { dpm.isPackageSuspended(admin, pkg) }.getOrDefault(false)
        }.toSet()
        val plan = UntrustedRules.gate(
            untrusted = untrusted,
            shieldOn = ShieldSettings(ctx).enabled,
            ruleOn = ruleOn,
            suspended = suspended,
            pausedByUs = before,
            // Apps another rule holds (quarantine, sleep, panic, storage limit) are never resumed by this one.
            quotaPaused = PauseHolds.heldByOthers(ctx, PauseHolds.Rule.WAIT_FOR_SHIELD),
        )
        var after = plan.pausedByUs
        if (plan.freeze.isNotEmpty()) {
            // Returns the apps Android could NOT pause.
            val failed = runCatching { dpm.setPackagesSuspended(admin, plan.freeze.toTypedArray(), true).toSet() }
                .getOrDefault(plan.freeze)
            after = after - failed
            Log.i(TAG, "Vault Shield is off: paused ${plan.freeze - failed}" + if (failed.isEmpty()) "" else ", could not pause $failed")
        }
        if (plan.release.isNotEmpty()) {
            runCatching { dpm.setPackagesSuspended(admin, plan.release.toTypedArray(), false) }
            Log.i(TAG, "Released ${plan.release}")
        }
        if (after != before) reg.setShieldPaused(after)
    }

    /** [sync] on a background thread, one at a time. */
    fun syncAsync(ctx: Context) {
        val app = ctx.applicationContext
        worker.execute { runCatching { sync(app) }.onFailure { Log.w(TAG, "Sync failed", it) } }
    }

    /** Apps this rule paused (shown as "Paused until Vault Shield is on"). */
    fun pausedForShield(ctx: Context): Set<String> = VaultRegistry(ctx).shieldPaused()

    /** True if resuming [pkg] by hand would only be undone at the next check. */
    fun mustStayPaused(ctx: Context, pkg: String): Boolean =
        VaultRegistry(ctx).strictUnknownApps && !ShieldSettings(ctx).enabled && pkg in pausedForShield(ctx)

    /** Install and update broadcasts, for a receiver while one of our services runs. */
    fun installFilter() = IntentFilter().apply {
        addAction(Intent.ACTION_PACKAGE_ADDED)
        addAction(Intent.ACTION_PACKAGE_REPLACED)
        addDataScheme("package")
    }
}

/** The 15-minute backup check, in case an app arrived while none of our code ran. */
class UntrustedAppsWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        runCatching { UntrustedApps.sync(applicationContext) }
            .onFailure { Log.w("UntrustedApps", "Check failed", it) }
        runCatching { AutoProtect.checkApps(applicationContext) }
            .onFailure { Log.w("AutoProtect", "Check failed", it) }
        runCatching { TryMode.check(applicationContext) }
            .onFailure { Log.w("TryMode", "Check failed", it) }
        runCatching { UploadAlarm.check(applicationContext) }
            .onFailure { Log.w("UploadAlarm", "Check failed", it) }
        runCatching { com.securevault.app.vault.SleepSchedule.apply(applicationContext) }
            .onFailure { Log.w("SleepSchedule", "Check failed", it) }
        runCatching { com.securevault.app.notify.WeeklyReport.maybeSend(applicationContext) }
            .onFailure { Log.w("WeeklyReport", "Failed", it) }
        return Result.success()
    }

    companion object {
        fun schedule(ctx: Context) {
            if (!Vault.isVaultCopy(ctx)) return
            WorkManager.getInstance(ctx).enqueueUniquePeriodicWork(
                "untrusted_apps",
                ExistingPeriodicWorkPolicy.KEEP,
                PeriodicWorkRequestBuilder<UntrustedAppsWorker>(15, TimeUnit.MINUTES).build(),
            )
        }
    }
}
