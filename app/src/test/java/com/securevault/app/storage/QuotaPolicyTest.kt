package com.securevault.app.storage

import com.securevault.app.storage.QuotaPolicy.Action
import org.junit.Assert.assertEquals
import org.junit.Test

class QuotaPolicyTest {
    private val mb = 1_000_000L
    private val limit = 250 * mb

    private fun decide(used: Long, suspended: Boolean = false, warned: Boolean = false) =
        QuotaPolicy.decide(used, limit, suspended, warned)

    @Test fun `under 80 percent does nothing`() = assertEquals(Action.NONE, decide(100 * mb))

    @Test fun `between 80 and 90 percent does nothing`() = assertEquals(Action.NONE, decide(210 * mb))

    @Test fun `90 percent warns once`() {
        assertEquals(Action.WARN, decide(QuotaPolicy.warnAt(limit)))
        assertEquals(Action.NONE, decide(QuotaPolicy.warnAt(limit), warned = true))
    }

    @Test fun `exactly at the limit pauses`() = assertEquals(Action.PAUSE, decide(limit))

    @Test fun `over the limit pauses`() = assertEquals(Action.PAUSE, decide(254 * mb))

    @Test fun `over the limit but already paused does nothing`() =
        assertEquals(Action.NONE, decide(254 * mb, suspended = true))

    @Test fun `over the limit pauses even if it was warned before`() =
        assertEquals(Action.PAUSE, decide(300 * mb, warned = true))

    @Test fun `warning clears only below 80 percent`() {
        assertEquals(Action.NONE, decide(210 * mb, warned = true)) // 84%: keep the old warning
        assertEquals(Action.CLEAR_WARNING, decide(150 * mb, warned = true)) // 60%: clear it
    }

    @Test fun `no limit or a bad reading does nothing`() {
        assertEquals(Action.NONE, QuotaPolicy.decide(10 * mb, 0, suspended = false, warned = false))
        assertEquals(Action.NONE, QuotaPolicy.decide(-1, limit, suspended = false, warned = false))
    }

    @Test fun `thresholds for the 250 MB limit`() {
        assertEquals(225 * mb, QuotaPolicy.warnAt(limit))
        assertEquals(200 * mb, QuotaPolicy.resetBelow(limit))
    }

    @Test fun `5 GB limit does not overflow`() {
        val big = 5_000 * mb
        assertEquals(4_500 * mb, QuotaPolicy.warnAt(big))
        assertEquals(Action.PAUSE, QuotaPolicy.decide(big + 1, big, suspended = false, warned = false))
    }
}
