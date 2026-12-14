package com.securevault.app.storage

import android.content.Context
import android.content.Intent
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters

/** Backup check every 15 minutes. Also restarts the guard service if it was killed. */
class QuotaWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        val ctx = applicationContext
        QuotaChecker.run(ctx)
        if (VaultRegistry(ctx).hasAnyLimit()) {
            runCatching { ctx.startForegroundService(Intent(ctx, VaultGuardService::class.java)) }
        }
        return Result.success()
    }
}
