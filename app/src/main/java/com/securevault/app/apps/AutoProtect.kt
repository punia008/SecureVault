package com.securevault.app.apps

import android.accessibilityservice.AccessibilityService
import android.app.admin.DeviceAdminReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.service.notification.NotificationListenerService
import android.util.Log
import androidx.core.content.edit
import com.securevault.app.notify.Notifications
import com.securevault.app.vault.Vault
import java.time.LocalDate

/**
 * Auto-protect: quarantines a vault app by itself on a clear bad sign, and tells the user. The rules are in
 * [AutoProtectRules]. On the personal side we can't quarantine anything, so Phone Shield only warns.
 */
object AutoProtect {
    private const val TAG = "AutoProtect"

    data class Event(val time: Long, val pkg: String, val label: String, val reason: String, val quarantined: Boolean)

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("auto_protect", Context.MODE_PRIVATE)

    fun enabled(ctx: Context) = prefs(ctx).getBoolean("on", true)
    fun setEnabled(ctx: Context, on: Boolean) = prefs(ctx).edit { putBoolean("on", on) }

    /** After the user releases an app: Auto-protect won't quarantine it again, only warn. */
    fun forgive(ctx: Context, pkg: String) {
        if (Quarantine.reason(ctx, pkg)?.startsWith(PREFIX) != true) return
        prefs(ctx).edit { putStringSet("forgiven", forgiven(ctx) + pkg) }
    }

    fun forget(ctx: Context, pkg: String) = prefs(ctx).edit {
        putStringSet("forgiven", forgiven(ctx) - pkg)
        remove("threats:$pkg")
        remove("checked:$pkg")
    }

    private fun forgiven(ctx: Context): Set<String> = prefs(ctx).getStringSet("forgiven", emptySet())!!.toSet()

    /** An app asked for a server on the malware and scam list (Shield by UID, or the network log by package). */
    @Synchronized
    fun threat(ctx: Context, uid: Int, pkg: String?, host: String, via: String) {
        val who = resolve(ctx, uid, pkg) ?: return
        // A browser asks for a bad site because the user tapped a bad link, not because the browser is bad.
        // The Shield already blocked the site; quarantining Chrome would only hurt.
        if (who in browsers(ctx)) return
        // Different bad servers today, for store apps (see AutoProtectRules.STORE_THREAT_LIMIT).
        val p = prefs(ctx)
        val today = LocalDate.now().toString()
        val saved = p.getString("threats:$who", "").orEmpty().split('|')
        val servers = (if (saved.firstOrNull() == today) saved.drop(1) else emptyList()).toMutableSet()
        servers += host.lowercase()
        p.edit { putString("threats:$who", (listOf(today) + servers.take(20)).joinToString("|")) }
        act(ctx, who, AutoProtectRules.Signal.THREAT_SERVER, "$host, seen by $via", servers.size)
    }

    /** The upload alarm fired. */
    fun bigUpload(ctx: Context, pkg: String, detail: String) = act(ctx, pkg, AutoProtectRules.Signal.BIG_UPLOAD, detail, 1)

    /** New or updated vault apps from unknown sources that are built like spy or banking malware. */
    fun checkApps(ctx: Context) {
        if (!Vault.isVaultCopy(ctx) || !enabled(ctx)) return
        val pm = ctx.packageManager
        val accessibility = servicePackages(pm, Intent(AccessibilityService.SERVICE_INTERFACE))
        val listeners = servicePackages(pm, Intent(NotificationListenerService.SERVICE_INTERFACE))
        val admins = pm.queryBroadcastReceivers(Intent(DeviceAdminReceiver.ACTION_DEVICE_ADMIN_ENABLED), 0)
            .map { it.activityInfo.packageName }.toSet()
        val p = prefs(ctx)
        for (app in VaultApps.list(ctx).filter { !it.isSystem }) {
            @Suppress("DEPRECATION")
            val info = runCatching { pm.getPackageInfo(app.pkg, PackageManager.GET_PERMISSIONS) }.getOrNull() ?: continue
            val version = "${info.longVersionCode}:${info.lastUpdateTime}"
            if (p.getString("checked:${app.pkg}", null) == version) continue // each version is checked once
            p.edit { putString("checked:${app.pkg}", version) }
            val spy = AutoProtectRules.hasSpyPowers(
                app.pkg in accessibility, app.pkg in admins, app.pkg in listeners, info.requestedPermissions?.toSet().orEmpty(),
            )
            if (spy) act(ctx, app.pkg, AutoProtectRules.Signal.SPY_POWERS, "found when it was installed or updated", 1)
        }
    }

    private fun act(ctx: Context, pkg: String, signal: AutoProtectRules.Signal, detail: String, servers: Int) {
        val vault = Vault.isVaultCopy(ctx)
        val unknown = UnknownAppScanner.originOf(ctx, pkg).isUnknownSource
        val action = if (!vault) {
            // Personal side: nothing to quarantine with. Only a malware server is worth a warning there.
            if (enabled(ctx) && signal == AutoProtectRules.Signal.THREAT_SERVER) AutoProtectRules.Action.WARN else AutoProtectRules.Action.NONE
        } else {
            AutoProtectRules.decide(
                AutoProtectRules.Facts(
                    signal = signal,
                    enabled = enabled(ctx),
                    fromUnknownSource = unknown,
                    forgiven = pkg in forgiven(ctx),
                    threatServersToday = servers,
                    alreadyQuarantined = Quarantine.reason(ctx, pkg) != null,
                ),
            )
        }
        if (action == AutoProtectRules.Action.NONE) return
        val label = labelOf(ctx, pkg)
        if (action == AutoProtectRules.Action.QUARANTINE) {
            Quarantine.contain(ctx, pkg, "$PREFIX${signal.reason}")
            save(ctx, Event(System.currentTimeMillis(), pkg, label, "${signal.reason} ($detail)", true))
            Notifications.autoProtect(ctx, pkg, label, signal.reason, quarantined = true, personalSide = false)
            Log.w(TAG, "Quarantined $pkg: ${signal.reason} ($detail)")
            return
        }
        // A warning at most once a day per app, so a chatty app doesn't flood the user.
        val p = prefs(ctx)
        val key = "warned:$pkg"
        val today = LocalDate.now().toString()
        if (p.getString(key, null) == today) return
        p.edit { putString(key, today) }
        save(ctx, Event(System.currentTimeMillis(), pkg, label, "${signal.reason} ($detail)", false))
        Notifications.autoProtect(ctx, pkg, label, signal.reason, quarantined = false, personalSide = !vault)
        Log.i(TAG, "Warned about $pkg: ${signal.reason} ($detail)")
    }

    /** The app behind a UID or package, or null for us and for the phone's own parts. */
    private fun resolve(ctx: Context, uid: Int, pkg: String?): String? {
        val pm = ctx.packageManager
        val who = pkg?.takeIf { it.isNotEmpty() } ?: if (uid >= 0) pm.getPackagesForUid(uid)?.firstOrNull() else null
        if (who == null || who == ctx.packageName) return null
        val info = runCatching { pm.getApplicationInfo(who, 0) }.getOrNull() ?: return null
        return if ((info.flags and ApplicationInfo.FLAG_SYSTEM) != 0) null else who
    }

    private fun labelOf(ctx: Context, pkg: String) = runCatching {
        ctx.packageManager.getApplicationLabel(ctx.packageManager.getApplicationInfo(pkg, 0)).toString()
    }.getOrDefault(pkg)

    private fun browsers(ctx: Context): Set<String> = runCatching {
        val view = Intent(Intent.ACTION_VIEW, android.net.Uri.parse("https://example.com/")).addCategory(Intent.CATEGORY_BROWSABLE)
        ctx.packageManager.queryIntentActivities(view, PackageManager.MATCH_ALL).map { it.activityInfo.packageName }.toSet()
    }.getOrDefault(emptySet())

    private fun servicePackages(pm: PackageManager, intent: Intent): Set<String> =
        pm.queryIntentServices(intent, 0).map { it.serviceInfo.packageName }.toSet()

    fun events(ctx: Context): List<Event> = prefs(ctx).getString("events", "").orEmpty().lineSequence().mapNotNull { line ->
        val f = line.split('\t')
        if (f.size < 5) null else Event(f[0].toLongOrNull() ?: 0, f[1], f[2], f[3], f[4] == "1")
    }.toList()

    fun clearEvents(ctx: Context) = prefs(ctx).edit { remove("events") }

    private fun save(ctx: Context, e: Event) {
        val clean = { s: String -> s.replace('\t', ' ').replace('\n', ' ') }
        val line = listOf(e.time.toString(), clean(e.pkg), clean(e.label), clean(e.reason), if (e.quarantined) "1" else "0").joinToString("\t")
        val all = (listOf(line) + prefs(ctx).getString("events", "").orEmpty().lines().filter { it.isNotBlank() }).take(30)
        prefs(ctx).edit(commit = true) { putString("events", all.joinToString("\n")) }
    }

    /** Quarantine reasons Auto-protect writes start with this, so Release knows to forgive. */
    const val PREFIX = "Auto-protect: "
}
