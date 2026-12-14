package com.securevault.app.apps

/**
 * When does Auto-protect quarantine an app by itself? Pure, so it can be tested.
 *
 * Apps no store checked get no second chance: one clear bad sign is enough. Store apps can contain an ad
 * library that once touches a bad server, so they need several different bad servers in a day, and a big
 * upload or strong powers alone only warn (the upload alarm and report card already show those).
 */
object AutoProtectRules {
    enum class Signal(val reason: String) {
        THREAT_SERVER("Contacted a known malware or scam server"),
        BIG_UPLOAD("Sent a lot of data out"),
        SPY_POWERS("Built like spy or banking malware (screen reading, admin or SMS)"),
    }

    enum class Action { QUARANTINE, WARN, NONE }

    /** Different bad servers a store app may touch in 24 hours before it is quarantined. */
    const val STORE_THREAT_LIMIT = 3

    data class Facts(
        val signal: Signal,
        val enabled: Boolean,
        val fromUnknownSource: Boolean,
        /** The user released this app from an earlier Auto-protect quarantine: from now on we only warn. */
        val forgiven: Boolean = false,
        /** Different bad servers this app touched in the last 24 hours, this one included. */
        val threatServersToday: Int = 1,
        val alreadyQuarantined: Boolean = false,
    )

    fun decide(f: Facts): Action {
        if (!f.enabled || f.alreadyQuarantined) return Action.NONE
        if (f.forgiven) return if (f.signal == Signal.SPY_POWERS) Action.NONE else Action.WARN
        return when (f.signal) {
            Signal.THREAT_SERVER -> when {
                f.fromUnknownSource -> Action.QUARANTINE
                f.threatServersToday >= STORE_THREAT_LIMIT -> Action.QUARANTINE
                else -> Action.WARN
            }
            Signal.BIG_UPLOAD -> if (f.fromUnknownSource) Action.QUARANTINE else Action.NONE
            Signal.SPY_POWERS -> if (f.fromUnknownSource) Action.QUARANTINE else Action.NONE
        }
    }

    /** The banking-trojan / stalkerware shape, from what an app declares. */
    fun hasSpyPowers(declaresAccessibility: Boolean, declaresDeviceAdmin: Boolean, declaresNotificationListener: Boolean, permissions: Set<String>): Boolean =
        declaresAccessibility || declaresDeviceAdmin || declaresNotificationListener ||
            "android.permission.READ_SMS" in permissions || "android.permission.RECEIVE_SMS" in permissions
}
