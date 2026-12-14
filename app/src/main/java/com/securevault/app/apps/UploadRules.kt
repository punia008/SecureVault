package com.securevault.app.apps

/** When is an upload big enough to tell the user? Pure, so it can be tested. */
object UploadRules {
    const val MB = 1024L * 1024
    /** In 24 hours. Apps nobody checked get a lower limit: a stealer rarely needs 100 MB. */
    const val LIMIT_STORE_APP = 200 * MB
    const val LIMIT_UNKNOWN_APP = 30 * MB

    data class Alarm(val pkg: String, val sentBytes: Long, val limit: Long)

    /**
     * [sent]: bytes each app sent in the last 24 hours. [unknownSource]: apps no store checked.
     * [muted]: apps the user said are fine. [warnedToday]: already told today.
     */
    fun alarms(sent: Map<String, Long>, unknownSource: Set<String>, muted: Set<String>, warnedToday: Set<String>): List<Alarm> =
        sent.mapNotNull { (pkg, bytes) ->
            val limit = if (pkg in unknownSource) LIMIT_UNKNOWN_APP else LIMIT_STORE_APP
            if (bytes >= limit && pkg !in muted && pkg !in warnedToday) Alarm(pkg, bytes, limit) else null
        }.sortedByDescending { it.sentBytes }
}
