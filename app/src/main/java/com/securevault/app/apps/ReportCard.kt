package com.securevault.app.apps

/** The report card grade of one vault app, from what it asks for and what it actually did. */
enum class Grade(val title: String) { SAFE("Safe"), WATCH("Watch"), RISKY("Risky") }

data class ReportFacts(
    val fromUnknownSource: Boolean = false,
    val permissions: RiskReport = RiskReport(Risk.LOW, emptyList()),
    val usedTrap: Boolean = false,
    val quarantined: Boolean = false,
    /** False when "Record network activity" is off or has nothing yet: then we can't judge behaviour. */
    val networkKnown: Boolean = false,
    val servers: Int = 0,
    val trackers: Int = 0,
    val directAddresses: Int = 0,
    val blockedPermissionGroups: Int = 0,
    val uploadAlarms: Int = 0,
)

data class Report(val grade: Grade, val bad: List<String>, val good: List<String>)

/** Pure rules, so they can be tested. Points add up; trap data and quarantine are always Risky. */
object ReportCard {
    fun grade(f: ReportFacts): Report {
        val bad = mutableListOf<String>()
        val good = mutableListOf<String>()
        var points = 0
        if (f.usedTrap) bad += "Used your trap data: it steals"
        if (f.quarantined) bad += "In quarantine"
        if (f.fromUnknownSource) {
            points += 2
            bad += "Not from an app store: nobody checked it"
        } else {
            good += "From an app store"
        }
        when (f.permissions.risk) {
            Risk.HIGH -> {
                points += 3
                bad += f.permissions.reasons.take(2)
            }
            Risk.MEDIUM -> {
                points += 1
                bad += f.permissions.reasons.take(2)
            }
            Risk.LOW -> good += "Asks for no sensitive permissions"
        }
        if (f.blockedPermissionGroups > 0) good += "You blocked ${f.blockedPermissionGroups} permission group(s)"
        if (f.networkKnown) {
            when {
                f.trackers >= 10 -> { points += 2; bad += "Contacts ${f.trackers} ad or tracker servers" }
                f.trackers >= 1 -> { points += 1; bad += "Contacts ${f.trackers} ad or tracker server(s)" }
                else -> good += "No ad or tracker servers seen"
            }
            when {
                f.directAddresses >= 5 -> { points += 2; bad += "Connects to ${f.directAddresses} servers without a name (often hidden servers)" }
                f.directAddresses >= 1 -> { points += 1; bad += "Connects to ${f.directAddresses} server(s) without a name" }
            }
        }
        if (f.uploadAlarms > 0) {
            points += 2
            bad += "Sent a lot of data out (${f.uploadAlarms} upload alarm(s))"
        }
        val grade = when {
            f.usedTrap || f.quarantined || points >= 5 -> Grade.RISKY
            points >= 2 -> Grade.WATCH
            else -> Grade.SAFE
        }
        return Report(grade, bad.distinct(), good)
    }
}
