package com.securevault.app.storage

/**
 * The storage-limit rules, with no Android calls, so they can be unit-tested on the JVM.
 * [QuotaChecker] measures; this decides.
 */
object QuotaPolicy {
    enum class Action {
        /** Over the limit and not paused yet: pause it. */
        PAUSE,

        /** At 90% or more for the first time: warn once. */
        WARN,

        /** Back under 80%: forget the old warning, so the next climb warns again. */
        CLEAR_WARNING,

        NONE,
    }

    /** Warn at 90% of the limit. */
    fun warnAt(limit: Long): Long = limit / 10 * 9

    /** A warning resets only below 80%, so an app hovering near 90% doesn't warn again and again. */
    fun resetBelow(limit: Long): Long = limit / 10 * 8

    fun decide(used: Long, limit: Long, suspended: Boolean, warned: Boolean): Action = when {
        limit <= 0 || used < 0 -> Action.NONE
        used >= limit -> if (suspended) Action.NONE else Action.PAUSE
        used >= warnAt(limit) -> if (warned) Action.NONE else Action.WARN
        used < resetBelow(limit) -> if (warned) Action.CLEAR_WARNING else Action.NONE
        else -> Action.NONE
    }

    /** One app's latest measurement. [growthPerSec] is bytes per second since the last check (0 if unknown). */
    data class Sample(val used: Long, val limit: Long, val growthPerSec: Double = 0.0)

    const val MIN_DELAY_MS = 10_000L
    const val MAX_DELAY_MS = 180_000L

    /**
     * When to measure again. Android can't stop an app mid-write, so an app can go over its limit between
     * two checks; checking sooner when an app is close or growing fast keeps that overshoot small, and
     * checking rarely when everything is far from its limit saves battery.
     */
    fun nextCheckDelayMs(samples: List<Sample>): Long {
        var delay = MAX_DELAY_MS
        for (s in samples) {
            if (s.limit <= 0 || s.used < 0) continue
            val headroom = s.limit - s.used
            if (headroom <= 0) return MIN_DELAY_MS
            val byLevel = when {
                s.used >= warnAt(s.limit) -> 30_000L
                s.used >= s.limit / 4 * 3 -> 60_000L
                else -> MAX_DELAY_MS
            }
            // Check again before the app could fill half of what is left at its current speed.
            val byGrowth = if (s.growthPerSec > 0) (headroom / s.growthPerSec * 1000 / 2).toLong() else MAX_DELAY_MS
            delay = minOf(delay, byLevel, byGrowth)
        }
        return delay.coerceIn(MIN_DELAY_MS, MAX_DELAY_MS)
    }
}
