package com.securevault.app.notify

import android.content.Context
import androidx.core.content.edit
import com.securevault.app.apps.Grade
import com.securevault.app.apps.Quarantine
import com.securevault.app.apps.ReportCards
import com.securevault.app.apps.SpyCheck
import com.securevault.app.apps.SpyLevel
import com.securevault.app.apps.UploadAlarm
import com.securevault.app.apps.VaultApps
import com.securevault.app.net.ShieldSettings
import com.securevault.app.trap.TrapAlarm
import com.securevault.app.vault.Vault

/** Once a week, from the 15-minute checks: a short safety summary. Each copy sends its own. */
object WeeklyReport {
    private const val WEEK_MS = 7 * 86_400_000L

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("weekly", Context.MODE_PRIVATE)

    fun enabled(ctx: Context) = prefs(ctx).getBoolean("on", true)
    fun setEnabled(ctx: Context, on: Boolean) = prefs(ctx).edit { putBoolean("on", on) }

    fun maybeSend(ctx: Context) {
        val p = prefs(ctx)
        val now = System.currentTimeMillis()
        val last = p.getLong("last", 0)
        val total = ShieldSettings(ctx).blockedTotal()
        if (last == 0L) {
            // First run: start counting now, report next week.
            p.edit { putLong("last", now); putLong("blocked_at_last", total) }
            return
        }
        if (now - last < WEEK_MS || !enabled(ctx)) return
        val vault = Vault.isVaultCopy(ctx)
        val week = if (vault) {
            val apps = VaultApps.list(ctx).map { it.pkg }
            WeeklyText.Week(
                vault = true,
                blocked = (total - p.getLong("blocked_at_last", 0)).coerceAtLeast(0),
                trapsCaught = TrapAlarm.events(ctx).count { it.time >= last },
                uploadAlarms = UploadAlarm.counts(ctx).values.sum(),
                quarantined = Quarantine.all(ctx).size,
                riskyApps = ReportCards.loadAll(ctx, apps).values.count { it.grade == Grade.RISKY },
                spyApps = 0,
            )
        } else {
            WeeklyText.Week(
                vault = false,
                blocked = (total - p.getLong("blocked_at_last", 0)).coerceAtLeast(0),
                trapsCaught = 0, uploadAlarms = 0, quarantined = 0, riskyApps = 0,
                spyApps = SpyCheck.scan(ctx).count { it.level == SpyLevel.DANGER },
            )
        }
        val files = com.securevault.app.safe.SafeStats.stoppedCount(ctx)
        val qrs = com.securevault.app.upi.UpiGuard.scams(ctx)
        val alarms = com.securevault.app.scam.ScamWatch.alarms(ctx)
        val full = week.copy(
            filesStopped = (files - p.getInt("files_at_last", 0)).coerceAtLeast(0),
            scamQrs = (qrs - p.getInt("qrs_at_last", 0)).coerceAtLeast(0),
            scamAlarms = (alarms - p.getInt("alarms_at_last", 0)).coerceAtLeast(0),
        )
        Notifications.weekly(ctx, WeeklyText.title(full), WeeklyText.body(full))
        p.edit {
            putLong("last", now); putLong("blocked_at_last", total)
            putInt("files_at_last", files); putInt("qrs_at_last", qrs); putInt("alarms_at_last", alarms)
        }
    }
}
