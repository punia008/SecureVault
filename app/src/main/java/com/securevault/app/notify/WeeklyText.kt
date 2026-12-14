package com.securevault.app.notify

/** The weekly summary text. Pure, so it can be tested. */
object WeeklyText {
    data class Week(
        val vault: Boolean,
        val blocked: Long,
        val trapsCaught: Int,
        val uploadAlarms: Int,
        val quarantined: Int,
        val riskyApps: Int,
        val spyApps: Int,
        val filesStopped: Int = 0,
        val scamQrs: Int = 0,
        val scamAlarms: Int = 0,
    ) {
        val scams get() = filesStopped + scamQrs + scamAlarms
    }

    fun title(w: Week): String = when {
        w.trapsCaught > 0 -> "This week: ${w.trapsCaught} app(s) caught stealing"
        w.scams > 0 -> "This week: ${w.scams} scam(s) stopped"
        w.spyApps > 0 -> "This week: ${w.spyApps} app(s) can spy on you"
        w.riskyApps > 0 || w.uploadAlarms > 0 -> "This week: some apps need a look"
        else -> "This week: all calm"
    }

    fun body(w: Week): String {
        val lines = mutableListOf<String>()
        if (w.blocked > 0) lines += "%,d ad, tracker or scam connections blocked".format(w.blocked)
        if (w.trapsCaught > 0) lines += "${w.trapsCaught} app(s) used your trap data and were quarantined"
        if (w.filesStopped > 0) lines += "${w.filesStopped} harmful file(s) stopped before they opened"
        if (w.scamQrs > 0) lines += "${w.scamQrs} scam payment QR code(s) caught"
        if (w.scamAlarms > 0) lines += "${w.scamAlarms} screen-share scam alarm(s)"
        if (w.uploadAlarms > 0) lines += "${w.uploadAlarms} big upload alarm(s)"
        if (w.quarantined > 0) lines += "${w.quarantined} app(s) still in quarantine: delete them"
        if (w.riskyApps > 0) lines += "${w.riskyApps} app(s) graded Risky"
        if (w.spyApps > 0) lines += "${w.spyApps} app(s) can read your screen, codes or location"
        if (lines.isEmpty()) lines += if (w.vault) "Nothing suspicious in your vault." else "Nothing suspicious on your phone."
        return lines.joinToString("\n") { "• $it" }
    }
}
