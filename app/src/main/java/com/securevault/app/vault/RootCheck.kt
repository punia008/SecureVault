package com.securevault.app.vault

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.io.File

/**
 * Signs that the phone is rooted or its bootloader is unlocked. Root can read every vault app's data,
 * so the vault can't protect against it; we can only warn. Root hiders (Magisk DenyList, Shamiko) defeat
 * these checks, so "no signs" never means "not rooted". A real check needs Play Integrity and a server.
 */
object RootCheck {
    /** What we looked at. Pure input, so [assess] is unit-tested. */
    data class Facts(
        val buildTags: String?,
        val buildType: String?,
        val existingSuPaths: List<String>,
        val rootApps: List<String>,
        val verifiedBootState: String?,
    )

    val SU_PATHS = listOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/vendor/bin/su",
        "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su",
        "/data/adb/magisk", "/data/adb/ksu", "/data/adb/ap",
    )

    val ROOT_APPS = mapOf(
        "com.topjohnwu.magisk" to "Magisk",
        "io.github.huskydg.magisk" to "Magisk (Delta)",
        "me.weishu.kernelsu" to "KernelSU",
        "me.bmax.apatch" to "APatch",
        "eu.chainfire.supersu" to "SuperSU",
        "com.koushikdutta.superuser" to "Superuser",
    )

    fun assess(f: Facts): List<String> {
        val out = mutableListOf<String>()
        if (f.rootApps.isNotEmpty()) out += "A root app is installed: ${f.rootApps.joinToString()}"
        if (f.existingSuPaths.isNotEmpty()) out += "Root files found: ${f.existingSuPaths.joinToString()}"
        if (f.buildTags?.contains("test-keys") == true) out += "Android is signed with test keys (a custom build)"
        if (f.buildType == "userdebug" || f.buildType == "eng") out += "This is a debug build of Android (${f.buildType})"
        when (f.verifiedBootState) {
            "orange" -> out += "The bootloader is unlocked"
            "yellow", "red" -> out += "Verified boot reports a problem (${f.verifiedBootState})"
        }
        return out
    }

    fun check(ctx: Context): List<String> = assess(
        Facts(
            buildTags = Build.TAGS,
            buildType = Build.TYPE,
            existingSuPaths = SU_PATHS.filter { runCatching { File(it).exists() }.getOrDefault(false) },
            rootApps = ROOT_APPS.filterKeys { installed(ctx.packageManager, it) }.values.toList(),
            verifiedBootState = prop("ro.boot.verifiedbootstate"),
        ),
    )

    private fun installed(pm: PackageManager, pkg: String) = runCatching { pm.getPackageInfo(pkg, 0); true }.getOrDefault(false)

    /** getprop is readable by apps for ro.boot.verifiedbootstate. Returns null if not. */
    private fun prop(name: String): String? = runCatching {
        val p = ProcessBuilder("/system/bin/getprop", name).redirectErrorStream(true).start()
        p.inputStream.bufferedReader().use { it.readLine()?.trim() }.also { p.waitFor() }
    }.getOrNull()?.ifEmpty { null }
}
