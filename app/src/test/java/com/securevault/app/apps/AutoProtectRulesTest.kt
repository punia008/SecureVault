package com.securevault.app.apps

import com.securevault.app.apps.AutoProtectRules.Action
import com.securevault.app.apps.AutoProtectRules.Facts
import com.securevault.app.apps.AutoProtectRules.Signal
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoProtectRulesTest {
    private fun d(signal: Signal, unknown: Boolean, servers: Int = 1, forgiven: Boolean = false, enabled: Boolean = true, held: Boolean = false) =
        AutoProtectRules.decide(Facts(signal, enabled, unknown, forgiven, servers, held))

    @Test fun unknownAppsGetNoSecondChance() {
        assertEquals(Action.QUARANTINE, d(Signal.THREAT_SERVER, unknown = true))
        assertEquals(Action.QUARANTINE, d(Signal.BIG_UPLOAD, unknown = true))
        assertEquals(Action.QUARANTINE, d(Signal.SPY_POWERS, unknown = true))
    }

    @Test fun storeAppsNeedSeveralBadServers() {
        assertEquals(Action.WARN, d(Signal.THREAT_SERVER, unknown = false, servers = 1))
        assertEquals(Action.WARN, d(Signal.THREAT_SERVER, unknown = false, servers = 2))
        assertEquals(Action.QUARANTINE, d(Signal.THREAT_SERVER, unknown = false, servers = 3))
        assertEquals(Action.NONE, d(Signal.BIG_UPLOAD, unknown = false))
        assertEquals("a password manager may read the screen", Action.NONE, d(Signal.SPY_POWERS, unknown = false))
    }

    @Test fun releasedAppsOnlyGetWarnings() {
        assertEquals(Action.WARN, d(Signal.THREAT_SERVER, unknown = true, servers = 9, forgiven = true))
        assertEquals(Action.WARN, d(Signal.BIG_UPLOAD, unknown = true, forgiven = true))
        assertEquals(Action.NONE, d(Signal.SPY_POWERS, unknown = true, forgiven = true))
    }

    @Test fun offOrAlreadyHeldDoesNothing() {
        assertEquals(Action.NONE, d(Signal.THREAT_SERVER, unknown = true, enabled = false))
        assertEquals(Action.NONE, d(Signal.THREAT_SERVER, unknown = true, held = true))
    }

    @Test fun spyShape() {
        assertTrue(AutoProtectRules.hasSpyPowers(true, false, false, emptySet()))
        assertTrue(AutoProtectRules.hasSpyPowers(false, false, false, setOf("android.permission.RECEIVE_SMS")))
        assertFalse(AutoProtectRules.hasSpyPowers(false, false, false, setOf("android.permission.CAMERA")))
    }
}
