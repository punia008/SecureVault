package com.securevault.app.proof

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews
import com.securevault.app.MainActivity
import com.securevault.app.R
import com.securevault.app.net.Shield
import com.securevault.app.net.ShieldSettings
import com.securevault.app.net.VaultVpnService
import com.securevault.app.safe.SafeStats
import com.securevault.app.upi.UpiCheckActivity
import com.securevault.app.upi.UpiGuard

/** Home-screen widget: is the Shield on, what it blocked today, and one-tap "Scan QR". */
class ProtectionWidget : AppWidgetProvider() {
    override fun onUpdate(ctx: Context, mgr: AppWidgetManager, ids: IntArray) {
        ids.forEach { mgr.updateAppWidget(it, views(ctx)) }
    }

    companion object {
        /** Refreshes any widgets on the home screen. Cheap when there are none. */
        fun update(ctx: Context) {
            val mgr = AppWidgetManager.getInstance(ctx) ?: return
            val ids = runCatching { mgr.getAppWidgetIds(ComponentName(ctx, ProtectionWidget::class.java)) }.getOrNull() ?: return
            if (ids.isEmpty()) return
            val v = views(ctx)
            ids.forEach { mgr.updateAppWidget(it, v) }
        }

        private fun views(ctx: Context): RemoteViews {
            val s = ShieldSettings(ctx)
            val on = s.enabled && VaultVpnService.status == VaultVpnService.Status.ON
            val v = RemoteViews(ctx.packageName, R.layout.widget_protection)
            v.setTextViewText(R.id.widget_status, if (on) "${Shield.title(ctx)}: on" else "${Shield.title(ctx)}: off")
            v.setTextColor(R.id.widget_status, if (on) 0xFF2E7D32.toInt() else 0xFFB26A00.toInt())
            val blocked = s.blockedToday() + VaultVpnService.unsavedBlocked()
            val extra = buildList {
                add("$blocked blocked today")
                SafeStats.stoppedCount(ctx).takeIf { it > 0 }?.let { add("$it bad files stopped") }
                UpiGuard.scams(ctx).takeIf { it > 0 }?.let { add("$it scam QRs") }
            }
            v.setTextViewText(R.id.widget_detail, extra.joinToString(" · "))
            v.setOnClickPendingIntent(
                R.id.widget_root,
                PendingIntent.getActivity(
                    ctx, 10, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                    PendingIntent.FLAG_IMMUTABLE,
                ),
            )
            v.setOnClickPendingIntent(
                R.id.widget_scan,
                PendingIntent.getActivity(
                    ctx, 11,
                    Intent(ctx, UpiCheckActivity::class.java).putExtra(UpiCheckActivity.EXTRA_MODE, UpiCheckActivity.MODE_SCAN)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                    PendingIntent.FLAG_IMMUTABLE,
                ),
            )
            return v
        }
    }
}
