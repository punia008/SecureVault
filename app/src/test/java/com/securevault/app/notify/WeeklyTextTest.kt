package com.securevault.app.notify

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WeeklyTextTest {
    private val calm = WeeklyText.Week(vault = false, blocked = 0, trapsCaught = 0, uploadAlarms = 0, quarantined = 0, riskyApps = 0, spyApps = 0)

    @Test fun calmWeek() {
        assertEquals("This week: all calm", WeeklyText.title(calm))
        assertEquals("• Nothing suspicious on your phone.", WeeklyText.body(calm))
    }

    @Test fun scamsAreCounted() {
        val w = calm.copy(blocked = 1234, filesStopped = 1, scamQrs = 2, scamAlarms = 1)
        assertEquals("This week: 4 scam(s) stopped", WeeklyText.title(w))
        val body = WeeklyText.body(w)
        assertTrue(body, body.contains("1,234 ad, tracker or scam connections blocked"))
        assertTrue(body.contains("1 harmful file(s) stopped"))
        assertTrue(body.contains("2 scam payment QR code(s) caught"))
        assertTrue(body.contains("1 screen-share scam alarm(s)"))
    }

    @Test fun trapsComeFirst() {
        assertEquals("This week: 2 app(s) caught stealing", WeeklyText.title(calm.copy(trapsCaught = 2, scamQrs = 3)))
    }
}
