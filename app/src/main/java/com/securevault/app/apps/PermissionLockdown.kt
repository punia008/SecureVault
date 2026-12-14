package com.securevault.app.apps

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.LauncherApps
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.os.Process
import com.securevault.app.storage.VaultRegistry
import com.securevault.app.vault.Vault

/**
 * Permission groups the user can block per app. A Profile Owner can always DENY,
 * but since Android 12 it can never GRANT camera, microphone, location or sensors.
 * Names are strings so newer permissions don't need a newer minSdk.
 */
enum class PermGroup(val title: String, val perms: List<String>) {
    CAMERA("Camera", listOf("android.permission.CAMERA")),
    MICROPHONE("Microphone", listOf("android.permission.RECORD_AUDIO")),
    LOCATION(
        "Location",
        listOf(
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
        ),
    ),
    CONTACTS(
        "Contacts",
        listOf("android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS", "android.permission.GET_ACCOUNTS"),
    ),
    PHONE(
        "Phone and call logs",
        listOf(
            "android.permission.READ_PHONE_STATE", "android.permission.READ_PHONE_NUMBERS",
            "android.permission.CALL_PHONE", "android.permission.ANSWER_PHONE_CALLS",
            "android.permission.READ_CALL_LOG", "android.permission.WRITE_CALL_LOG",
            "android.permission.ADD_VOICEMAIL", "android.permission.USE_SIP",
        ),
    ),
    SMS(
        "SMS",
        listOf(
            "android.permission.SEND_SMS", "android.permission.RECEIVE_SMS", "android.permission.READ_SMS",
            "android.permission.RECEIVE_WAP_PUSH", "android.permission.RECEIVE_MMS",
        ),
    ),
    CALENDAR("Calendar", listOf("android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR")),
    MEDIA(
        "Photos, videos, music and files",
        listOf(
            "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO",
            "android.permission.READ_MEDIA_AUDIO", "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
            "android.permission.ACCESS_MEDIA_LOCATION",
        ),
    ),
    NEARBY(
        "Nearby devices",
        listOf(
            "android.permission.BLUETOOTH_SCAN", "android.permission.BLUETOOTH_CONNECT",
            "android.permission.BLUETOOTH_ADVERTISE", "android.permission.NEARBY_WIFI_DEVICES",
            "android.permission.UWB_RANGING",
        ),
    ),
    SENSORS(
        "Body sensors and physical activity",
        listOf(
            "android.permission.BODY_SENSORS", "android.permission.BODY_SENSORS_BACKGROUND",
            "android.permission.ACTIVITY_RECOGNITION",
        ),
    ),
    NOTIFICATIONS("Notifications", listOf("android.permission.POST_NOTIFICATIONS")),
}

object PermissionLockdown {
    fun requestedPermissions(ctx: Context, pkg: String): Set<String> = try {
        @Suppress("DEPRECATION")
        ctx.packageManager.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS).requestedPermissions?.toSet()
            ?: emptySet()
    } catch (_: PackageManager.NameNotFoundException) {
        emptySet()
    }

    /** Groups this app actually asks for. */
    fun requestedGroups(ctx: Context, pkg: String): List<PermGroup> {
        val requested = requestedPermissions(ctx, pkg)
        return PermGroup.entries.filter { g -> g.perms.any { it in requested } }
    }

    fun isDenied(ctx: Context, pkg: String, group: PermGroup): Boolean {
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)
        val requested = requestedPermissions(ctx, pkg)
        val perms = group.perms.filter { it in requested }
        return perms.isNotEmpty() && perms.all {
            runCatching { dpm.getPermissionGrantState(admin, pkg, it) }.getOrNull() ==
                DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED
        }
    }

    /** Blocks (locked off) or releases (user decides) every permission in the group. */
    fun setDenied(ctx: Context, pkg: String, group: PermGroup, denied: Boolean) {
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)
        val state = if (denied) {
            DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED
        } else {
            DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT
        }
        val requested = requestedPermissions(ctx, pkg)
        group.perms.filter { it in requested }.forEach { perm ->
            runCatching { dpm.setPermissionGrantState(admin, pkg, perm, state) }
        }
        VaultRegistry(ctx).setDenied(pkg, group.name, denied)
    }

    /**
     * For turning "Deny new permission requests" off. Android leaves everything it auto-denied locked
     * (policy-fixed), so the user could never be asked again. And on Android 14+ getPermissionGrantState
     * only reports what the admin set itself, so we can't see which ones auto-deny locked. So for every
     * app in the vault: each runtime permission that isn't granted and isn't one of the user's own Block
     * switches is set to DENIED and then DEFAULT, which clears the lock and leaves it denied but askable.
     * Slow (many system calls): call off the main thread. Returns how many permissions it released.
     */
    fun releaseAutoDenied(ctx: Context): Int {
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)
        val pm = ctx.packageManager
        val keep = VaultRegistry(ctx).allDenials().flatMap { (pkg, groups) ->
            groups.mapNotNull { name -> PermGroup.entries.firstOrNull { it.name == name } }
                .flatMap { g -> g.perms.map { pkg to it } }
        }.toSet()
        val runtime = HashMap<String, Boolean>()
        fun isRuntime(perm: String) = runtime.getOrPut(perm) {
            runCatching {
                pm.getPermissionInfo(perm, 0).protection == PermissionInfo.PROTECTION_DANGEROUS
            }.getOrDefault(false)
        }
        val apps = ctx.getSystemService(LauncherApps::class.java)
            .getActivityList(null, Process.myUserHandle())
            .map { it.applicationInfo.packageName }
            .toSet() - ctx.packageName // our own notification permission is granted on purpose
        var released = 0
        for (pkg in apps) {
            for (perm in requestedPermissions(ctx, pkg)) {
                if ((pkg to perm) in keep || !isRuntime(perm)) continue
                if (pm.checkPermission(perm, pkg) == PackageManager.PERMISSION_GRANTED) continue
                val ok = runCatching {
                    dpm.setPermissionGrantState(admin, pkg, perm, DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED) &&
                        dpm.setPermissionGrantState(admin, pkg, perm, DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT)
                }.getOrDefault(false)
                if (ok) released++
            }
        }
        return released
    }

    /**
     * Takes back every per-app permission rule the vault set (blocks, our own notification grant, the
     * auto-deny policy). Call before deleting the vault: Android 14-16 clean these rules up only ~25 seconds
     * after the profile is gone, and if the phone shuts down in that window they stay in Android's policy
     * file. A later boot then tries to apply them to a user that no longer exists and crashes before the
     * phone starts (seen on Android 16: "No PermissionController package ... for user N").
     * Slow (a system call per permission): call off the main thread. Returns how many rules it removed.
     */
    fun clearAllRules(ctx: Context): Int {
        val dpm = Vault.dpm(ctx)
        val admin = Vault.admin(ctx)
        runCatching { dpm.setPermissionPolicy(admin, DevicePolicyManager.PERMISSION_POLICY_PROMPT) }
        @Suppress("DEPRECATION")
        val packages = runCatching { ctx.packageManager.getInstalledPackages(PackageManager.GET_PERMISSIONS) }.getOrDefault(emptyList())
        var cleared = 0
        for (p in packages) {
            for (perm in p.requestedPermissions.orEmpty()) {
                val state = runCatching { dpm.getPermissionGrantState(admin, p.packageName, perm) }
                    .getOrDefault(DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT)
                if (state == DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT) continue
                val ok = runCatching {
                    dpm.setPermissionGrantState(admin, p.packageName, perm, DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT)
                }.getOrDefault(false)
                if (ok) cleared++
            }
        }
        return cleared
    }

    /** Applies saved blocks again, for example after an app update added new permissions. */
    fun reapplyAll(ctx: Context) {
        VaultRegistry(ctx).allDenials().forEach { (pkg, groups) ->
            groups.mapNotNull { name -> PermGroup.entries.firstOrNull { it.name == name } }
                .forEach { setDenied(ctx, pkg, it, true) }
        }
    }
}
