package com.securevault.app.apps

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import android.util.Log
import android.view.accessibility.AccessibilityManager
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.edit
import com.securevault.app.notify.Notifications

/**
 * "Is someone spying on my phone?" for the personal side: which apps can read the screen, read
 * notifications, act as device admin, track location or listen, right now. Works without root because it
 * only reads what Android shows any app; it can't take powers away itself, so each finding opens the
 * Android screen that does.
 */
object SpyCheck {
    private const val TAG = "SpyCheck"

    fun scan(ctx: Context): List<SpyFinding> {
        val pm = ctx.packageManager
        val screenReaders = runCatching {
            ctx.getSystemService(AccessibilityManager::class.java)
                .getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .mapNotNull { it.resolveInfo?.serviceInfo?.packageName }.toSet()
        }.getOrDefault(emptySet())
        val admins = runCatching {
            ctx.getSystemService(DevicePolicyManager::class.java).activeAdmins.orEmpty().map { it.packageName }.toSet()
        }.getOrDefault(emptySet())
        val notificationReaders = runCatching { NotificationManagerCompat.getEnabledListenerPackages(ctx) }.getOrDefault(emptySet())
        val trusted = ScannerState(ctx).trusted
        val now = System.currentTimeMillis()

        @Suppress("DEPRECATION")
        val apps = pm.getInstalledApplications(0)
        val out = mutableListOf<SpyFinding>()
        for (app in apps) {
            val pkg = app.packageName
            if (pkg == ctx.packageName || pkg in trusted) continue
            if ((app.flags and ApplicationInfo.FLAG_SYSTEM) != 0) continue // the phone's own apps
            fun granted(perm: String) = pm.checkPermission(perm, pkg) == PackageManager.PERMISSION_GRANTED
            val powers = AppPowers(
                pkg = pkg,
                label = runCatching { pm.getApplicationLabel(app).toString() }.getOrDefault(pkg),
                fromUnknownSource = UnknownAppScanner.originOf(ctx, pkg).isUnknownSource,
                screenReader = pkg in screenReaders,
                deviceAdmin = pkg in admins,
                notificationReader = pkg in notificationReaders,
                locationAlways = granted(Manifest.permission.ACCESS_BACKGROUND_LOCATION),
                location = granted(Manifest.permission.ACCESS_FINE_LOCATION) || granted(Manifest.permission.ACCESS_COARSE_LOCATION),
                camera = granted(Manifest.permission.CAMERA),
                microphone = granted(Manifest.permission.RECORD_AUDIO),
                sms = granted(Manifest.permission.READ_SMS) || granted(Manifest.permission.RECEIVE_SMS),
                remoteControl = pkg in SpyRules.REMOTE_CONTROL_APPS,
                installedDaysAgo = runCatching {
                    ((now - pm.getPackageInfo(pkg, 0).firstInstallTime) / 86_400_000L).toInt()
                }.getOrNull(),
            )
            SpyRules.assess(powers)?.let { out += it }
        }
        return SpyRules.sort(out)
    }

    /** For the 15-minute background check: warns once about each new danger. */
    fun checkAndNotify(ctx: Context) {
        val found = scan(ctx).filter { it.level == SpyLevel.DANGER }
        val p = ctx.getSharedPreferences("spy_check", Context.MODE_PRIVATE)
        val seen = p.getStringSet("warned", emptySet())!!
        val fresh = found.filter { it.key !in seen }
        if (fresh.isNotEmpty()) Notifications.spyWarning(ctx, fresh.map { it.label })
        p.edit { putStringSet("warned", (seen + fresh.map { it.key }).toList().takeLast(300).toSet()) }
        Log.i(TAG, "Spy check: ${found.size} dangerous, ${fresh.size} new")
    }

    /** The user has looked at the list: don't warn again about what they saw. */
    fun markSeen(ctx: Context, findings: List<SpyFinding>) {
        val p = ctx.getSharedPreferences("spy_check", Context.MODE_PRIVATE)
        val seen = p.getStringSet("warned", emptySet())!!
        p.edit { putStringSet("warned", (seen + findings.map { it.key }).toList().takeLast(300).toSet()) }
    }

    /** Opens the Android screen for [fix]. Returns an error message, or null. */
    fun open(ctx: Context, fix: SpyFix, pkg: String): String? {
        val intent = when (fix) {
            SpyFix.SCREEN_ACCESS -> Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)
            SpyFix.NOTIFICATION_ACCESS -> Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)
            // There is no public screen for one admin; the security screen lists "Device admin apps".
            SpyFix.ADMIN -> Intent(Settings.ACTION_SECURITY_SETTINGS)
            SpyFix.PERMISSIONS -> Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", pkg, null))
            SpyFix.REMOVE -> Intent(Intent.ACTION_DELETE, Uri.fromParts("package", pkg, null))
        }.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return try {
            ctx.startActivity(intent)
            null
        } catch (_: ActivityNotFoundException) {
            "Couldn't open that screen. Look for the app in Settings > Apps."
        }
    }
}
