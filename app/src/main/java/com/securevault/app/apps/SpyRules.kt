package com.securevault.app.apps

/**
 * What one personal-side app is allowed to do right now (not what it asks for). Filled in by [SpyCheck].
 * The powers below are what phone spy apps and banking trojans use: a fake "wedding card.apk" sent on
 * WhatsApp usually asks for accessibility first, because with it the app can read the screen and tap.
 */
data class AppPowers(
    val pkg: String,
    val label: String,
    val fromUnknownSource: Boolean,
    /** An accessibility service of the app is turned on: it can read the screen and tap for you. */
    val screenReader: Boolean = false,
    /** It is an active device admin: it can lock the phone and is hard to remove. */
    val deviceAdmin: Boolean = false,
    /** It can read every notification, including bank and WhatsApp codes. */
    val notificationReader: Boolean = false,
    val locationAlways: Boolean = false,
    val location: Boolean = false,
    val camera: Boolean = false,
    val microphone: Boolean = false,
    val sms: Boolean = false,
    /** A known remote-control app (AnyDesk, TeamViewer...): scammers ask people to install these. */
    val remoteControl: Boolean = false,
    /** Days since it was installed, if known. */
    val installedDaysAgo: Int? = null,
)

enum class SpyLevel { DANGER, CHECK }

/** Settings screens that take a power away. */
enum class SpyFix { SCREEN_ACCESS, NOTIFICATION_ACCESS, ADMIN, PERMISSIONS, REMOVE }

data class SpyFinding(
    val pkg: String,
    val label: String,
    val level: SpyLevel,
    val reasons: List<String>,
    val fixes: List<SpyFix>,
) {
    /** Changes when the app gets a new power, so we warn again then (and only then). */
    val key: String get() = "$pkg:${level.name}:${reasons.joinToString("|").hashCode()}"
}

object SpyRules {
    /** Package names of remote-control apps. Legitimate tools, but a scammer on the phone uses them to watch you. */
    val REMOTE_CONTROL_APPS = setOf(
        "com.anydesk.anydeskandroid",
        "com.anydesk.adcontrol.ad1",
        "com.teamviewer.quicksupport.market",
        "com.teamviewer.teamviewer.market.mobile",
        "com.teamviewer.host.market",
        "com.rustdesk.rustdesk",
        "com.sand.airdroid",
        "com.sand.airdroidbiz",
        "com.sand.airdroidkidp",
        "com.airdroid.remote",
        "com.splashtop.remote.pad.v2",
        "com.splashtop.streamer.csrs",
        "com.realvnc.viewer.android",
        "com.microsoft.windowsintune.companyportal.remotehelp",
        "com.alpemann.screenshare",
        "com.mobzapp.screenstream",
        "com.zoho.assist",
        "com.zoho.assist.agent",
    )

    /** Null when nothing about the app needs the user's attention. */
    fun assess(p: AppPowers): SpyFinding? {
        val reasons = mutableListOf<String>()
        val fixes = linkedSetOf<SpyFix>()
        if (p.remoteControl) reasons += "Remote-control app: someone can see your screen, and control it if you allow"
        if (p.screenReader) {
            reasons += "Can read everything on your screen and tap for you (accessibility is on)"
            fixes += SpyFix.SCREEN_ACCESS
        }
        if (p.notificationReader) {
            reasons += "Reads all your notifications, including bank and WhatsApp codes"
            fixes += SpyFix.NOTIFICATION_ACCESS
        }
        if (p.deviceAdmin) {
            reasons += "Is a device admin: can lock your phone and is hard to remove"
            fixes += SpyFix.ADMIN
        }
        val strong = p.screenReader || p.notificationReader || p.deviceAdmin || p.remoteControl

        // Everyday permissions matter only for apps no store checked: Maps may see your location, a
        // "wedding card" from WhatsApp should not.
        val everyday = mutableListOf<String>()
        if (p.fromUnknownSource) {
            if (p.locationAlways) everyday += "Sees your location all the time, even when closed"
            else if (p.location) everyday += "Can see your location"
            if (p.microphone) everyday += "Can use the microphone"
            if (p.camera) everyday += "Can use the camera"
            if (p.sms) everyday += "Reads your text messages, including bank codes"
            if (everyday.isNotEmpty()) fixes += SpyFix.PERMISSIONS
        }
        reasons += everyday
        if (reasons.isEmpty()) return null

        val danger = when {
            p.fromUnknownSource && strong -> true
            p.fromUnknownSource && (p.locationAlways || p.sms) -> true
            p.remoteControl && p.screenReader -> true
            // Several spy powers at once, wherever it came from.
            listOf(p.screenReader, p.notificationReader, p.deviceAdmin).count { it } >= 2 -> true
            else -> false
        }
        if (p.fromUnknownSource) reasons += "Not from an app store: nobody checked it" +
            (p.installedDaysAgo?.takeIf { it <= 3 }?.let { if (it == 0) ", installed today" else ", installed $it day(s) ago" } ?: "")
        fixes += SpyFix.REMOVE
        return SpyFinding(p.pkg, p.label, if (danger) SpyLevel.DANGER else SpyLevel.CHECK, reasons, fixes.toList())
    }

    /** Dangerous first, then the ones with the most powers. */
    fun sort(findings: List<SpyFinding>): List<SpyFinding> =
        findings.sortedWith(compareBy<SpyFinding> { it.level.ordinal }.thenByDescending { it.reasons.size }.thenBy { it.label.lowercase() })
}
