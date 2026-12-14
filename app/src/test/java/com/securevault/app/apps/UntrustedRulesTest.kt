package com.securevault.app.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UntrustedRulesTest {
    private val none = emptySet<String>()

    private fun gate(
        untrusted: Set<String> = none,
        shieldOn: Boolean = false,
        ruleOn: Boolean = true,
        suspended: Set<String> = none,
        pausedByUs: Set<String> = none,
        quotaPaused: Set<String> = none,
    ) = UntrustedRules.gate(untrusted, shieldOn, ruleOn, suspended, pausedByUs, quotaPaused)

    @Test fun shieldOffPausesUnknownApps() {
        val p = gate(untrusted = setOf("a", "b"))
        assertEquals(setOf("a", "b"), p.freeze)
        assertEquals(none, p.release)
        assertEquals(setOf("a", "b"), p.pausedByUs)
    }

    @Test fun shieldOnResumesOnlyWhatWePaused() {
        val p = gate(
            untrusted = setOf("a", "user"),
            shieldOn = true,
            suspended = setOf("a", "user"),
            pausedByUs = setOf("a"),
        )
        assertEquals(setOf("a"), p.release)
        assertEquals(none, p.freeze)
        assertEquals(none, p.pausedByUs)
    }

    @Test fun anAppTheUserPausedIsNotClaimed() {
        // Shield off later: "user" stays paused, but turning the Shield on must not resume it.
        val off = gate(untrusted = setOf("user"), suspended = setOf("user"))
        assertEquals(none, off.freeze)
        assertFalse("user" in off.pausedByUs)
        val on = gate(untrusted = setOf("user"), shieldOn = true, suspended = setOf("user"), pausedByUs = off.pausedByUs)
        assertEquals(none, on.release)
    }

    @Test fun storageLimitPausesWin() {
        val p = gate(untrusted = setOf("big"), shieldOn = true, suspended = setOf("big"), pausedByUs = setOf("big"), quotaPaused = setOf("big"))
        assertEquals(none, p.release)
    }

    @Test fun resumedByHandIsPausedAgainWhileShieldIsOff() {
        val p = gate(untrusted = setOf("a"), suspended = none, pausedByUs = setOf("a"))
        assertEquals(setOf("a"), p.freeze)
        assertEquals(setOf("a"), p.pausedByUs)
    }

    @Test fun ruleOffResumesEverythingWePaused() {
        val p = gate(untrusted = setOf("a"), ruleOn = false, suspended = setOf("a"), pausedByUs = setOf("a"))
        assertEquals(setOf("a"), p.release)
        assertEquals(none, p.freeze)
    }

    @Test fun removedAppsAreForgottenButHiddenOnesKept() {
        // "gone" was uninstalled (not listed, not paused). "hidden" is not listed but still paused.
        val p = gate(untrusted = setOf("a"), suspended = setOf("a", "hidden"), pausedByUs = setOf("a", "gone", "hidden"))
        assertEquals(setOf("a", "hidden"), p.pausedByUs)
        assertEquals(none, p.freeze)
    }

    @Test fun nothingToDoWhenAllIsSettled() {
        val p = gate(untrusted = setOf("a"), suspended = setOf("a"), pausedByUs = setOf("a"))
        assertEquals(none, p.freeze)
        assertEquals(none, p.release)
        assertEquals(setOf("a"), p.pausedByUs)
    }

    @Test fun defaultBlocksOnlyWhatTheAppAsksFor() {
        val blocked = UntrustedRules.groupsToBlock(listOf(PermGroup.CAMERA, PermGroup.NOTIFICATIONS, PermGroup.SMS))
        assertEquals(listOf(PermGroup.CAMERA, PermGroup.SMS), blocked)
    }

    @Test fun defaultBlocksCoverWhatSpywareWants() {
        val d = UntrustedRules.DEFAULT_BLOCKED
        listOf(PermGroup.SMS, PermGroup.CONTACTS, PermGroup.MICROPHONE, PermGroup.CAMERA, PermGroup.LOCATION, PermGroup.MEDIA)
            .forEach { assertTrue("$it should be blocked", it in d) }
        assertFalse(PermGroup.NOTIFICATIONS in d)
        assertFalse(PermGroup.NEARBY in d)
    }

    @Test fun defaultsAreAppliedOncePerApp() {
        assertEquals(setOf("new"), UntrustedRules.needsDefaults(setOf("old", "new"), setOf("old", "removed")))
    }
}
