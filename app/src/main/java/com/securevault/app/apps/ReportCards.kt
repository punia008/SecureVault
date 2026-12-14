package com.securevault.app.apps

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.PackageManager
import android.view.accessibility.AccessibilityManager
import androidx.core.app.NotificationManagerCompat
import com.securevault.app.net.BlocklistStore
import com.securevault.app.net.NetLog
import com.securevault.app.storage.VaultRegistry
import com.securevault.app.trap.TrapAlarm

/** Collects the facts for [ReportCard] inside the vault. Slow (reads lists): call off the main thread. */
object ReportCards {
    fun load(ctx: Context, pkg: String): Report = loadAll(ctx, listOf(pkg)).getValue(pkg)

    fun loadAll(ctx: Context, pkgs: List<String>): Map<String, Report> {
        val pm = ctx.packageManager
        val reg = VaultRegistry(ctx)
        // The block lists are big: read them only if some app has recorded activity.
        val list by lazy { runCatching { BlocklistStore.load(ctx) }.getOrNull() }
        val screenReaders = runCatching {
            ctx.getSystemService(AccessibilityManager::class.java)
                .getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
                .mapNotNull { it.resolveInfo?.serviceInfo?.packageName }.toSet()
        }.getOrDefault(emptySet())
        val listeners = runCatching { NotificationManagerCompat.getEnabledListenerPackages(ctx) }.getOrDefault(emptySet())
        val admins = runCatching { ctx.getSystemService(DevicePolicyManager::class.java).activeAdmins.orEmpty().map { it.packageName }.toSet() }
            .getOrDefault(emptySet())
        val trapped = TrapAlarm.events(ctx).map { it.pkg }.toSet()
        val quarantined = Quarantine.all(ctx).keys
        val uploads = UploadAlarm.counts(ctx)
        return pkgs.associateWith { pkg ->
            @Suppress("DEPRECATION")
            val perms = runCatching { pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS).requestedPermissions?.toSet() }
                .getOrNull().orEmpty()
            val net = NetLog.of(ctx, pkg)
            val names = net.filter { !it.direct }
            ReportCard.grade(
                ReportFacts(
                    fromUnknownSource = UnknownAppScanner.originOf(ctx, pkg).isUnknownSource,
                    permissions = RiskScore.assess(perms, pkg in screenReaders, pkg in listeners, pkg in admins),
                    usedTrap = pkg in trapped,
                    quarantined = pkg in quarantined,
                    networkKnown = net.isNotEmpty(),
                    servers = net.size,
                    trackers = if (names.isEmpty()) 0 else list?.let { l -> names.count { l.isBlocked(it.name) } } ?: 0,
                    directAddresses = net.count { it.direct },
                    blockedPermissionGroups = reg.denials(pkg).size,
                    uploadAlarms = uploads[pkg] ?: 0,
                ),
            )
        }
    }
}
