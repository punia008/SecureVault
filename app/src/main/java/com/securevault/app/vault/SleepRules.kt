package com.securevault.app.vault

/** Pure time rules for the sleep schedule. Minutes since midnight, 0..1439. */
object SleepRules {
    /** True if [now] is inside [start, end). A window that crosses midnight (23:00-07:00) works too. */
    fun inWindow(now: Int, start: Int, end: Int): Boolean = when {
        start == end -> false
        start < end -> now in start until end
        else -> now >= start || now < end
    }

    fun format(min: Int): String = "%02d:%02d".format(min / 60, min % 60)
}
