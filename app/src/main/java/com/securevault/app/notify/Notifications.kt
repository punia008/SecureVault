package com.securevault.app.notify

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.text.format.DateFormat
import android.text.format.Formatter
import com.securevault.app.MainActivity
import com.securevault.app.R
import java.util.Date

/**
 * Our own notifications. Android's "app paused" dialog can't show custom text for a
 * Profile Owner (SuspendDialogInfo is a system-only API), so we tell the user here.
 */
object Notifications {
    private const val CH_GUARD = "guard"
    private const val CH_LIMITS = "limits"
    private const val CH_SHIELD = "shield"
    private const val CH_ALERTS = "alerts"
    private const val CH_SCANNER = "scanner"
    const val ID_GUARD = 1
    const val ID_SHIELD = 2
    private const val ID_CANARY = 3
    private const val ID_SCANNER = 4
    private const val ID_SHIELD_CUT_OFF = 5
    private const val ID_SPY = 6
    private const val ID_TRAP = 7
    private const val ID_WEEKLY = 8
    private const val ID_PANIC = 9
    private const val ID_SCAM = 10

    fun createChannels(ctx: Context) {
        ctx.getSystemService(NotificationManager::class.java).createNotificationChannels(
            listOf(
                NotificationChannel(CH_GUARD, "Storage guard", NotificationManager.IMPORTANCE_LOW),
                NotificationChannel(CH_LIMITS, "Storage limits", NotificationManager.IMPORTANCE_DEFAULT),
                NotificationChannel(CH_SHIELD, "Shield", NotificationManager.IMPORTANCE_LOW),
                NotificationChannel(CH_ALERTS, "Security alerts", NotificationManager.IMPORTANCE_HIGH),
                NotificationChannel(CH_SCANNER, "Unknown apps", NotificationManager.IMPORTANCE_DEFAULT),
            ),
        )
    }

    /** The always-visible notification of the storage guard service. */
    fun guard(ctx: Context): Notification =
        Notification.Builder(ctx, CH_GUARD)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("Vault storage guard is on")
            .setContentText("Checking app storage limits every 90 seconds")
            .setContentIntent(openApp(ctx, null))
            .setOngoing(true)
            .build()

    /** The always-visible notification of Vault Shield (the vault VPN). */
    fun shield(ctx: Context, blockedToday: Long): Notification =
        Notification.Builder(ctx, CH_SHIELD)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("${com.securevault.app.net.Shield.title(ctx)} is on")
            .setContentText(
                if (blockedToday > 0) "%,d requests blocked today".format(blockedToday) else "Filtering the internet of ${com.securevault.app.net.Shield.apps(ctx)}",
            )
            .setContentIntent(openShield(ctx))
            .setOngoing(true)
            .build()

    fun updateShield(ctx: Context, blockedToday: Long) = post(ctx, ID_SHIELD, shield(ctx, blockedToday))

    /** The trap file was touched: root, ADB or forensic access. */
    fun canary(ctx: Context, locked: Boolean, at: Long) = post(
        ctx, ID_CANARY,
        Notification.Builder(ctx, CH_ALERTS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(if (locked) "Possible break-in: vault was locked" else "Possible break-in in your vault")
            .setContentText("Something with root or computer (ADB) access opened a vault trap file.")
            .setWhen(at)
            .setShowWhen(true)
            .setStyle(
                Notification.BigTextStyle().bigText(
                    "At ${DateFormat.getTimeFormat(ctx).format(Date(at))}, something with root or computer (ADB) " +
                        "access opened a vault trap file" +
                        (
                            if (locked) {
                                ", so the vault was locked."
                            } else {
                                ". The vault could not be locked because it has no PIN of its own: tap here, then " +
                                    "\"Set vault PIN\"."
                            }
                        ) +
                        " If you didn't do this, your phone may be rooted or infected: back up and reset it.",
                ),
            )
            .setContentIntent(openApp(ctx, null))
            .setAutoCancel(true)
            .build(),
    )

    /** The Shield's own connections fail although the phone is online (see VaultVpnService.checkHealth). */
    fun shieldCutOff(ctx: Context) = post(
        ctx, ID_SHIELD_CUT_OFF,
        Notification.Builder(ctx, CH_ALERTS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("Vault apps are offline: restart your phone")
            .setContentText("Android is blocking Vault Shield's connection. A restart fixes it.")
            .setStyle(Notification.BigTextStyle().bigText(SHIELD_CUT_OFF_TEXT))
            .setContentIntent(openShield(ctx))
            .build(),
    )

    fun cancelShieldCutOff(ctx: Context) =
        ctx.getSystemService(NotificationManager::class.java).cancel(ID_SHIELD_CUT_OFF)

    const val SHIELD_CUT_OFF_TEXT =
        "Your phone is online, but Android is blocking Vault Shield's own connection, so vault apps can't reach " +
            "the internet. This can happen right after Secure Vault is updated. Restart your phone to fix it."

    /** New apps from unknown sources on the personal side. */
    fun unknownApps(ctx: Context, labels: List<String>, anyHigh: Boolean) {
        if (labels.isEmpty()) return
        val title = if (labels.size == 1) "Unknown app found: ${labels[0]}" else "${labels.size} unknown apps found"
        post(
            ctx, ID_SCANNER,
            Notification.Builder(ctx, CH_SCANNER)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle(title)
                .setContentText(
                    if (anyHigh) {
                        "One looks dangerous. Tap to review."
                    } else {
                        "Not from an app store. Tap to move it to the vault or remove it."
                    },
                )
                .setContentIntent(openApp(ctx, null))
                .setAutoCancel(true)
                .build(),
        )
    }

    /** A vault app sent a lot of data. Tapping opens its page. */
    fun upload(ctx: Context, pkg: String, label: String, bytes: Long) {
        val size = android.text.format.Formatter.formatShortFileSize(ctx, bytes)
        val text = "$label sent $size from the vault in the last 24 hours. If you didn't upload anything with it, " +
            "open it in Secure Vault and quarantine it."
        post(
            ctx, ("upload:$pkg").hashCode(),
            Notification.Builder(ctx, CH_ALERTS)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle("$label sent $size")
                .setContentText(text)
                .setStyle(Notification.BigTextStyle().bigText(text))
                .setContentIntent(openApp(ctx, pkg))
                .setAutoCancel(true)
                .build(),
        )
    }

    fun trialEnded(ctx: Context, pkg: String, label: String) = post(
        ctx, ("trial:$pkg").hashCode(),
        Notification.Builder(ctx, CH_SCANNER)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("Trial of $label ended")
            .setContentText("It was cut off and paused, and is being removed from the vault.")
            .setContentIntent(openApp(ctx, null))
            .setAutoCancel(true)
            .build(),
    )

    /** The weekly summary. */
    fun weekly(ctx: Context, title: String, text: String) = post(
        ctx, ID_WEEKLY,
        Notification.Builder(ctx, CH_SCANNER)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(openApp(ctx, null))
            .setAutoCancel(true)
            .build(),
    )

    /** Auto-protect quarantined an app, or warns about one. Tapping opens the app's page. */
    fun autoProtect(ctx: Context, pkg: String, label: String, reason: String, quarantined: Boolean, personalSide: Boolean) {
        val text = when {
            quarantined -> "$reason. Secure Vault cut its internet and paused it. Delete it, or release it if you trust it."
            personalSide -> "$reason. Open Secure Vault, check it in Spy check and remove it if you don't know it."
            else -> "$reason. Secure Vault is watching it. Quarantine it on its page if you didn't expect this."
        }
        post(
            ctx, ("auto:$pkg").hashCode(),
            Notification.Builder(ctx, CH_ALERTS)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle(if (quarantined) "Auto-protect stopped $label" else "Warning: $label")
                .setContentText(text)
                .setStyle(Notification.BigTextStyle().bigText(text))
                .setContentIntent(openApp(ctx, if (personalSide) null else pkg))
                .setAutoCancel(true)
                .build(),
        )
    }

    /** An app used trap data. */
    fun trap(ctx: Context, label: String, what: String?, contained: Boolean, personalSide: Boolean) {
        val text = when {
            personalSide -> "$label used vault trap data on the personal side. Vault data may have leaked: open Secure Vault."
            contained -> "$label used ${what?.lowercase() ?: "a trap link"}. Secure Vault cut its internet and paused it."
            else -> "Something used ${what?.lowercase() ?: "a trap link"}. Open Secure Vault to see which app."
        }
        post(
            ctx, ID_TRAP,
            Notification.Builder(ctx, CH_ALERTS)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle("Caught: $label touched your trap data")
                .setContentText(text)
                .setStyle(Notification.BigTextStyle().bigText(text + " Your real data was never in the trap."))
                .setContentIntent(openApp(ctx, null))
                .setAutoCancel(true)
                .build(),
        )
    }

    /** Screen-share scam: a remote-control session and then a bank app. One tap to call family. */
    fun scamAlarm(ctx: Context, title: String, text: String, helper: com.securevault.app.scam.FamilyHelper.Person?) {
        val b = Notification.Builder(ctx, CH_ALERTS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setCategory(Notification.CATEGORY_ALARM)
            .setContentIntent(openApp(ctx, null))
            .setAutoCancel(true)
        if (helper != null) {
            val dial = PendingIntent.getActivity(
                ctx, -3,
                Intent(Intent.ACTION_DIAL, android.net.Uri.fromParts("tel", helper.number, null)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_IMMUTABLE,
            )
            b.addAction(Notification.Action.Builder(null, "Call ${helper.name}", dial).build())
        }
        post(ctx, ID_SCAM, b.build())
    }

    /** The spy check found an app that can watch the user. High priority: this can't wait. */
    fun spyWarning(ctx: Context, labels: List<String>) {
        if (labels.isEmpty()) return
        val title = if (labels.size == 1) "${labels[0]} can spy on this phone" else "${labels.size} apps can spy on this phone"
        post(
            ctx, ID_SPY,
            Notification.Builder(ctx, CH_ALERTS)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle(title)
                .setContentText("It can read your screen, codes or location. Tap to see it and take the access away.")
                .setStyle(Notification.BigTextStyle().bigText("It can read your screen, codes or location. Tap to see it and take the access away."))
                .setContentIntent(openApp(ctx, null))
                .setAutoCancel(true)
                .build(),
        )
    }

    fun warn(ctx: Context, pkg: String, label: String, used: Long, limit: Long) {
        val pct = (used * 100 / limit).coerceAtMost(100)
        post(
            ctx, pkg.hashCode(),
            limitsBuilder(ctx, pkg)
                .setContentTitle("$label is at $pct% of its storage limit")
                .setContentText("${size(ctx, used)} of ${size(ctx, limit)} used. Tap to clean up or raise the limit.")
                .build(),
        )
    }

    fun overLimit(ctx: Context, pkg: String, label: String, limit: Long) {
        post(
            ctx, pkg.hashCode(),
            limitsBuilder(ctx, pkg)
                .setContentTitle("Paused: $label")
                .setContentText("It went over its ${size(ctx, limit)} storage limit. Tap to clean up.")
                .build(),
        )
    }

    fun cannotPause(ctx: Context, pkg: String, label: String) {
        post(
            ctx, pkg.hashCode(),
            limitsBuilder(ctx, pkg)
                .setContentTitle("Could not pause $label")
                .setContentText("Android does not allow pausing this app. Clean it up or remove its limit.")
                .build(),
        )
    }

    private fun limitsBuilder(ctx: Context, pkg: String) =
        Notification.Builder(ctx, CH_LIMITS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentIntent(openApp(ctx, pkg))
            .setAutoCancel(true)

    private fun openApp(ctx: Context, pkg: String?): PendingIntent =
        PendingIntent.getActivity(
            ctx,
            pkg?.hashCode() ?: 0,
            Intent(ctx, MainActivity::class.java)
                .putExtra(MainActivity.EXTRA_OPEN_PKG, pkg)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

    private fun openShield(ctx: Context): PendingIntent =
        PendingIntent.getActivity(
            ctx,
            -2,
            Intent(ctx, MainActivity::class.java)
                .putExtra(MainActivity.EXTRA_OPEN_SHIELD, true)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

    private fun post(ctx: Context, id: Int, n: Notification) {
        if (Build.VERSION.SDK_INT >= 33 &&
            ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        ctx.getSystemService(NotificationManager::class.java).notify(id, n)
    }

    private fun size(ctx: Context, bytes: Long) = Formatter.formatShortFileSize(ctx, bytes)
}
