package com.securevault.app.apps

/** Try mode: pure rules, so they can be tested. */
object TrialRules {
    const val DAY_MS = 86_400_000L

    /** Apps whose trial is over at [now]. */
    fun expired(deadlines: Map<String, Long>, now: Long): List<String> =
        deadlines.filter { (_, end) -> end in 1..now }.keys.sorted()

    /** "Ends in 3 days" / "Ends in 5 hours" / "Ended". */
    fun describe(end: Long, now: Long): String {
        val left = end - now
        return when {
            left <= 0 -> "Trial ended"
            left >= DAY_MS -> "Trial: deleted in ${(left + DAY_MS - 1) / DAY_MS} day(s)"
            else -> "Trial: deleted in ${((left + 3_599_999) / 3_600_000).coerceAtLeast(1)} hour(s)"
        }
    }
}
