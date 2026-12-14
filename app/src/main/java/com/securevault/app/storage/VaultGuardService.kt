package com.securevault.app.storage

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import com.securevault.app.notify.Notifications
import com.securevault.app.vault.CanaryWatch
import com.securevault.app.vault.Vault
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import android.os.SystemClock
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.TimeUnit

/**
 * Checks storage limits every 90 seconds while any limit is set.
 * WorkManager can't run more often than every 15 minutes, which is too slow.
 * Android 14+ allows the "systemExempted" service type for Profile Owner apps.
 */
class VaultGuardService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var loop: Job? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val notification = Notifications.guard(this)
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(Notifications.ID_GUARD, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(Notifications.ID_GUARD, notification)
        }
        CanaryWatch.start(this)
        if (loop?.isActive != true) {
            loop = scope.launch {
                val last = HashMap<String, Pair<Long, Long>>() // package -> (bytes used, time)
                while (isActive) {
                    if (!VaultRegistry(this@VaultGuardService).hasAnyLimit()) {
                        stopSelf()
                        break
                    }
                    val now = SystemClock.elapsedRealtime()
                    val measured = runCatching { QuotaChecker.run(this@VaultGuardService) }.getOrDefault(emptyList())
                    val samples = measured.filter { !it.paused }.map { m ->
                        val prev = last[m.pkg]
                        val growth = if (prev != null && now > prev.second) {
                            (m.used - prev.first).coerceAtLeast(0) * 1000.0 / (now - prev.second)
                        } else {
                            0.0
                        }
                        QuotaPolicy.Sample(m.used, m.limit, growth)
                    }
                    measured.forEach { last[it.pkg] = it.used to now }
                    // Sooner when an app is near its limit or growing fast; rarely when all is calm.
                    delay(QuotaPolicy.nextCheckDelayMs(samples))
                }
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null


}

/** Starts or stops the storage guard to match the current limits. Call after any limit change. */
object Guard {
    private const val BACKUP_WORK = "quota_backup"

    /** [sync] off the main thread: starting a service can wait on a busy Android for seconds. */
    fun syncAsync(ctx: Context) {
        val app = ctx.applicationContext
        kotlin.concurrent.thread(name = "vault-guard-sync") { runCatching { sync(app) } }
    }

    fun sync(ctx: Context) {
        if (!Vault.isVaultCopy(ctx)) return
        val wm = WorkManager.getInstance(ctx)
        if (VaultRegistry(ctx).hasAnyLimit()) {
            runCatching { ctx.startForegroundService(Intent(ctx, VaultGuardService::class.java)) }
            // Backup in case Android or the phone maker kills the service.
            wm.enqueueUniquePeriodicWork(
                BACKUP_WORK,
                ExistingPeriodicWorkPolicy.KEEP,
                PeriodicWorkRequestBuilder<QuotaWorker>(15, TimeUnit.MINUTES).build(),
            )
        } else {
            ctx.stopService(Intent(ctx, VaultGuardService::class.java))
            wm.cancelUniqueWork(BACKUP_WORK)
        }
    }
}
