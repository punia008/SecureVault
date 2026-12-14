package com.securevault.app.apps

/*
 * Where did an app come from, and how risky does it look? Pure logic, no Android calls, so it is unit-tested.
 * UnknownAppScanner collects the facts from PackageManager.
 */

/** What Android told us about one installed app. */
data class SourceFacts(
    val isSystemApp: Boolean,
    /** InstallSourceInfo.initiatingPackageName: set by Android, can't be faked by the installer. */
    val initiator: String?,
    val initiatorIsSystem: Boolean,
    /** InstallSourceInfo.installingPackageName: can be faked (adb install -i com.android.vending). */
    val installer: String?,
    val installerIsSystem: Boolean,
    /** InstallSourceInfo.packageSource (Android 13+), else [AppOrigin.SOURCE_UNSPECIFIED]. */
    val packageSource: Int = AppOrigin.SOURCE_UNSPECIFIED,
)

enum class OriginKind {
    /** Came with the phone. */
    SYSTEM,

    /** A store that came with the phone (Google Play, Galaxy Store...). */
    STORE,

    /** A store you installed yourself (F-Droid, Aurora...). Not checked by Play Protect's install-time scan. */
    OTHER_STORE,

    /** Installed from a computer with adb. */
    ADB,

    /** Installed from an APK file, or by an app that is not a store. */
    SIDELOADED,

    /** Android doesn't say. */
    UNKNOWN,
}

data class Origin(val kind: OriginKind, val via: String? = null) {
    /** Apps we warn about. */
    val isUnknownSource: Boolean get() = kind != OriginKind.SYSTEM && kind != OriginKind.STORE
}

object AppOrigin {
    // PackageInstaller.PACKAGE_SOURCE_* (Android 13+), copied so this file has no Android imports.
    const val SOURCE_UNSPECIFIED = 0
    const val SOURCE_OTHER = 1
    const val SOURCE_STORE = 2
    const val SOURCE_LOCAL_FILE = 3
    const val SOURCE_DOWNLOADED_FILE = 4

    /** Stores we trust, but only when they are preinstalled (a sideloaded app can't take a system app's name). */
    val TRUSTED_STORES = mapOf(
        "com.android.vending" to "Google Play",
        "com.sec.android.app.samsungapps" to "Galaxy Store",
        "com.huawei.appmarket" to "AppGallery",
        "com.xiaomi.market" to "Xiaomi GetApps",
        "com.xiaomi.mipicks" to "Xiaomi GetApps",
        "com.heytap.market" to "App Market",
        "com.oppo.market" to "App Market",
        "com.bbk.appstore" to "vivo App Store",
        "com.amazon.venezia" to "Amazon Appstore",
    )

    /** Well-known stores people install themselves. Better than a random APK, still outside Play Protect's install check. */
    val OTHER_STORES = mapOf(
        "org.fdroid.fdroid" to "F-Droid",
        "org.fdroid.basic" to "F-Droid",
        "com.looker.droidify" to "Droid-ify",
        "com.machiav3lli.fdroid" to "Neo Store",
        "com.aurora.store" to "Aurora Store",
        "dev.imranr.obtainium" to "Obtainium",
    )

    /** Android's own "install this APK?" screen. */
    val PACKAGE_INSTALLERS = setOf(
        "com.google.android.packageinstaller",
        "com.android.packageinstaller",
        "com.samsung.android.packageinstaller",
    )

    const val SHELL = "com.android.shell"

    fun classify(f: SourceFacts): Origin {
        if (f.isSystemApp) return Origin(OriginKind.SYSTEM)
        // Prefer the initiator: Android records it itself.
        val who = f.initiator
        val whoIsSystem = f.initiatorIsSystem
        if (who == null) {
            // Very old installs (before Android 11) have no initiator. The installer name is weaker evidence.
            val store = f.installer?.let { TRUSTED_STORES[it] }
            return if (store != null && f.installerIsSystem) Origin(OriginKind.STORE, store) else Origin(OriginKind.UNKNOWN)
        }
        TRUSTED_STORES[who]?.let { store ->
            return if (whoIsSystem) Origin(OriginKind.STORE, store) else Origin(OriginKind.SIDELOADED, who)
        }
        OTHER_STORES[who]?.let { return Origin(OriginKind.OTHER_STORE, it) }
        if (who == SHELL) return Origin(OriginKind.ADB)
        if (who in PACKAGE_INSTALLERS ||
            f.packageSource == SOURCE_LOCAL_FILE ||
            f.packageSource == SOURCE_DOWNLOADED_FILE
        ) {
            return Origin(OriginKind.SIDELOADED)
        }
        // Another app installed it: a store we don't know, or a "dropper" that installs malware.
        return Origin(OriginKind.SIDELOADED, who)
    }

    /** One line for the user. [label] turns a package name into an app name. */
    fun describe(o: Origin, label: (String) -> String = { it }): String = when (o.kind) {
        OriginKind.SYSTEM -> "Came with the phone"
        OriginKind.STORE -> "From ${o.via}"
        OriginKind.OTHER_STORE -> "From ${o.via} (not checked by Google Play)"
        OriginKind.ADB -> "Installed from a computer (ADB)"
        OriginKind.SIDELOADED ->
            if (o.via == null) "Installed from an APK file" else "Installed by ${label(o.via)}, which is not an app store"
        OriginKind.UNKNOWN -> "Android doesn't say where it came from"
    }
}

enum class Risk { LOW, MEDIUM, HIGH }

data class RiskReport(val risk: Risk, val reasons: List<String>)

/**
 * How much harm an app could do, from what it asks for. This is not a malware scan: it flags the powers
 * that banking trojans and stalkerware need, so the user can decide.
 */
object RiskScore {
    private val HIGH_PERMISSIONS = linkedMapOf(
        "android.permission.READ_SMS" to "Can read your text messages, including bank codes",
        "android.permission.RECEIVE_SMS" to "Can read your text messages, including bank codes",
        "android.permission.BIND_DEVICE_ADMIN" to "Wants to be a device admin (can lock or wipe the phone)",
    )

    private val MEDIUM_PERMISSIONS = linkedMapOf(
        "android.permission.SYSTEM_ALERT_WINDOW" to "Can draw over other apps (fake login screens)",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "Can install other apps",
        "android.permission.MANAGE_EXTERNAL_STORAGE" to "Can read all your files",
        "android.permission.READ_CONTACTS" to "Can read your contacts",
        "android.permission.READ_CALL_LOG" to "Can read your call history",
        "android.permission.RECORD_AUDIO" to "Can use the microphone",
        "android.permission.CAMERA" to "Can use the camera",
        "android.permission.ACCESS_FINE_LOCATION" to "Can see your exact location",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "Can see your location all the time",
        "android.permission.QUERY_ALL_PACKAGES" to "Can see every app you have",
    )

    fun assess(
        permissions: Set<String>,
        hasAccessibilityService: Boolean,
        hasNotificationListener: Boolean,
        hasDeviceAdmin: Boolean,
    ): RiskReport {
        val high = mutableListOf<String>()
        if (hasAccessibilityService) high += "Can read your screen and tap for you (accessibility)"
        if (hasNotificationListener) high += "Can read all your notifications, including codes"
        if (hasDeviceAdmin) high += HIGH_PERMISSIONS.getValue("android.permission.BIND_DEVICE_ADMIN")
        HIGH_PERMISSIONS.filterKeys { it in permissions }.values.forEach { if (it !in high) high += it }
        val medium = MEDIUM_PERMISSIONS.filterKeys { it in permissions }.values.distinct()
        val risk = when {
            high.isNotEmpty() -> Risk.HIGH
            medium.isNotEmpty() -> Risk.MEDIUM
            else -> Risk.LOW
        }
        return RiskReport(risk, high + medium)
    }
}
