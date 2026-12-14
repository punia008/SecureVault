package com.securevault.app.vault

import java.time.LocalDate
import java.time.format.DateTimeParseException
import java.time.temporal.ChronoUnit

/**
 * How old the phone's last security update is. An old phone has published holes that let malware break
 * out of any app sandbox, the vault included, so we warn. Pure logic, unit-tested.
 */
object PatchAge {
    /** Warn from here on. Google ships fixes monthly, and exploited bugs are patched several times a year. */
    const val WARN_DAYS = 90L

    /** Past this, the warning gets stronger. */
    const val SERIOUS_DAYS = 180L

    enum class Level { OK, OLD, VERY_OLD }

    /** Days since [patch] ("2025-03-05", as in Build.VERSION.SECURITY_PATCH), or null if it can't be read. */
    fun daysOld(patch: String?, today: LocalDate): Long? {
        val date = try {
            LocalDate.parse(patch?.trim() ?: return null)
        } catch (_: DateTimeParseException) {
            return null
        }
        return ChronoUnit.DAYS.between(date, today).coerceAtLeast(0)
    }

    fun level(days: Long?): Level = when {
        days == null -> Level.OK // unknown: don't scare the user with a guess
        days >= SERIOUS_DAYS -> Level.VERY_OLD
        days >= WARN_DAYS -> Level.OLD
        else -> Level.OK
    }

    /** "3 months", "1 year and 2 months": rough, for people, not exact. */
    fun describe(days: Long): String {
        val months = (days / 30.44).toLong()
        val years = months / 12
        val rest = months % 12
        fun plural(n: Long, word: String) = "$n $word" + if (n == 1L) "" else "s"
        return when {
            months < 1 -> plural(days, "day")
            years == 0L -> plural(months, "month")
            rest == 0L -> plural(years, "year")
            else -> plural(years, "year") + " and " + plural(rest, "month")
        }
    }
}
