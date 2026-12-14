package com.securevault.app.vault

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.time.LocalDate

class PatchAgeTest {
    private val today = LocalDate.of(2026, 12, 10)

    @Test fun readsAndroidsFormat() {
        assertEquals(9L, PatchAge.daysOld("2026-12-01", today))
        assertEquals(645L, PatchAge.daysOld("2025-03-05", today))
    }

    @Test fun badOrMissingValuesAreUnknown() {
        assertNull(PatchAge.daysOld(null, today))
        assertNull(PatchAge.daysOld("", today))
        assertNull(PatchAge.daysOld("March 2025", today))
        assertEquals(PatchAge.Level.OK, PatchAge.level(null))
    }

    @Test fun aFutureDateCountsAsNew() {
        assertEquals(0L, PatchAge.daysOld("2027-01-05", today))
    }

    @Test fun levels() {
        assertEquals(PatchAge.Level.OK, PatchAge.level(89))
        assertEquals(PatchAge.Level.OLD, PatchAge.level(90))
        assertEquals(PatchAge.Level.OLD, PatchAge.level(179))
        assertEquals(PatchAge.Level.VERY_OLD, PatchAge.level(180))
    }

    @Test fun describesForPeople() {
        assertEquals("12 days", PatchAge.describe(12))
        assertEquals("1 month", PatchAge.describe(31))
        assertEquals("3 months", PatchAge.describe(95))
        assertEquals("1 year", PatchAge.describe(366))
        assertEquals("1 year and 9 months", PatchAge.describe(645))
    }
}
