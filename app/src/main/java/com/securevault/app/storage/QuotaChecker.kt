package com.securevault.app.storage

import android.app.usage.StorageStatsManager
import android.content.Context
import android.os.Process
import android.os.storage.StorageManager
import com.securevault.app.notify.Notifications
import com.securevault.app.vault.Vault

/**
 * The soft storage limit. Android has no hard quota API, so we measure and then pause.
 * An app that writes very fast can still go over the limit between two checks.
 */
object QuotaChecker {
    /** App size plus data (data already includes cache), or null if we can't measure. */
    fun usedBytes(ctx: Context, pkg: String): Long? = runCatching {
        val s = ctx.getSystemService(StorageStatsManager::class.java)
            .queryStatsForPackage(StorageManager.UUID_DEFAULT, pkg, Process.myUserHandle())
        s.appBytes + s.dataBytes
    }.getOrNull()

    /** One measurement, for the adaptive check timing. */
    data class Measured(val pkg: String, val used: Long, val limit: Long, val paused: Boolean)

    fun run(ctx: Context): List<Measured> {
        if (!Vault.isVaultCopy(ctx) || !UsageAccess.granted(ctx)) return emptyList()
        val reg = VaultRegistry(ctx)
        val measured = mutableListOf<Measured>()
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)

        val over = mutableListOf<String>()
        for (pkg in reg.packagesWithLimit()) {
            val limit = reg.limitBytes(pkg)
            val used = usedBytes(ctx, pkg) ?: continue
            val suspended = runCatching { dpm.isPackageSuspended(admin, pkg) }.getOrDefault(false)
            measured += Measured(pkg, used, limit, suspended)
            when (QuotaPolicy.decide(used, limit, suspended, reg.warned(pkg))) {
                QuotaPolicy.Action.PAUSE -> over += pkg
                QuotaPolicy.Action.WARN -> {
                    Notifications.warn(ctx, pkg, reg.label(pkg) ?: pkg, used, limit)
                    reg.setWarned(pkg, true)
                }
                QuotaPolicy.Action.CLEAR_WARNING -> reg.setWarned(pkg, false)
                QuotaPolicy.Action.NONE -> Unit
            }
        }
        if (over.isEmpty()) return measured

        // Returns the packages Android could NOT pause (for example a launcher or dialer).
        val failed = runCatching { dpm.setPackagesSuspended(admin, over.toTypedArray(), true).toSet() }
            .getOrDefault(over.toSet())
        val paused = over - failed
        paused.forEach { reg.setQuotaPaused(it, true) }
        paused.forEach { Notifications.overLimit(ctx, it, reg.label(it) ?: it, reg.limitBytes(it)) }
        failed.forEach { Notifications.cannotPause(ctx, it, reg.label(it) ?: it) }
        return measured
    }
}
