package com.securevault.app.apps

import com.securevault.app.notify.WeeklyText
import com.securevault.app.vault.SleepRules
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SafetyRulesTest {
    @Test fun reportCardGrades() {
        assertEquals(Grade.SAFE, ReportCard.grade(ReportFacts()).grade)
        val tracker = ReportCard.grade(ReportFacts(networkKnown = true, trackers = 3, directAddresses = 1))
        assertEquals(Grade.WATCH, tracker.grade)
        val loanApp = ReportCard.grade(
            ReportFacts(fromUnknownSource = true, permissions = RiskReport(Risk.HIGH, listOf("Can read your text messages"))),
        )
        assertEquals(Grade.RISKY, loanApp.grade)
        assertTrue(loanApp.bad.contains("Can read your text messages"))
        assertEquals("trap data is always Risky", Grade.RISKY, ReportCard.grade(ReportFacts(usedTrap = true)).grade)
        val clean = ReportCard.grade(ReportFacts(networkKnown = true))
        assertTrue(clean.good.contains("No ad or tracker servers seen"))
    }

    @Test fun uploadAlarms() {
        val mb = UploadRules.MB
        val sent = mapOf("store.app" to 150 * mb, "big.store.app" to 250 * mb, "unknown.app" to 40 * mb, "muted.app" to 900 * mb)
        val a = UploadRules.alarms(sent, unknownSource = setOf("unknown.app"), muted = setOf("muted.app"), warnedToday = emptySet())
        assertEquals(listOf("big.store.app", "unknown.app"), a.map { it.pkg })
        assertTrue(UploadRules.alarms(sent, setOf("unknown.app"), setOf("muted.app"), setOf("big.store.app", "unknown.app")).isEmpty())
    }

    @Test fun sleepWindows() {
        val night = 23 * 60 to 7 * 60
        assertTrue(SleepRules.inWindow(23 * 60, night.first, night.second))
        assertTrue(SleepRules.inWindow(2 * 60, night.first, night.second))
        assertFalse(SleepRules.inWindow(7 * 60, night.first, night.second))
        assertFalse(SleepRules.inWindow(12 * 60, night.first, night.second))
        assertTrue(SleepRules.inWindow(10 * 60, 9 * 60, 18 * 60))
        assertFalse(SleepRules.inWindow(10 * 60, 9 * 60, 9 * 60))
        assertEquals("07:05", SleepRules.format(7 * 60 + 5))
    }

    @Test fun trials() {
        val now = 1_000_000_000L
        val d = mapOf("a" to now - 1, "b" to now + 5, "c" to 0L)
        assertEquals(listOf("a"), TrialRules.expired(d, now))
        assertEquals("Trial: deleted in 7 day(s)", TrialRules.describe(now + 7 * TrialRules.DAY_MS, now))
        assertEquals("Trial: deleted in 2 hour(s)", TrialRules.describe(now + 90 * 60_000L, now))
        assertEquals("Trial ended", TrialRules.describe(now, now))
    }

    @Test fun weeklyText() {
        val calm = WeeklyText.Week(vault = true, blocked = 0, trapsCaught = 0, uploadAlarms = 0, quarantined = 0, riskyApps = 0, spyApps = 0)
        assertEquals("This week: all calm", WeeklyText.title(calm))
        assertEquals("• Nothing suspicious in your vault.", WeeklyText.body(calm))
        val busy = calm.copy(blocked = 1240, trapsCaught = 1)
        assertEquals("This week: 1 app(s) caught stealing", WeeklyText.title(busy))
        assertTrue(WeeklyText.body(busy).contains("1,240"))
    }
}

class PauseHoldsTest {
    @Test fun aRuleNeverResumesWhatAnotherHolds() {
        assertEquals(setOf("b"), PauseHolds.mayResume(setOf("a", "b"), heldByOthers = setOf("a", "c")))
    }

    @Test fun shieldComingBackDoesNotWakeAQuarantinedApp() {
        // "Unknown apps wait for the Shield" paused x; then x was quarantined; then the Shield came on.
        val plan = UntrustedRules.gate(
            untrusted = setOf("x"), shieldOn = true, ruleOn = true,
            suspended = setOf("x"), pausedByUs = setOf("x"), quotaPaused = setOf("x"), // x held by quarantine
        )
        assertTrue(plan.release.isEmpty())
    }
}
