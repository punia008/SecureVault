package com.securevault.app.scam

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScamRulesTest {
    private val now = 1_000_000_000L
    private fun signals(
        remoteAgo: Long? = null, installed: List<String> = emptyList(), inCall: Boolean = false, lastAlarmAgo: Long? = null,
    ) = ScamRules.Signals(
        now = now, remoteSeenAt = remoteAgo?.let { now - it }, remoteName = remoteAgo?.let { "AnyDesk" },
        remoteInstalled = installed, inCall = inCall, lastAlarmAt = lastAlarmAgo?.let { now - it },
    )

    @Test fun recognisesServers() {
        assertEquals("AnyDesk", ScamRules.remoteApp("relay-5f2a.net.anydesk.com"))
        assertEquals("TeamViewer", ScamRules.remoteApp("router7.teamviewer.com."))
        assertNull(ScamRules.remoteApp("notanydesk.com"))
        assertTrue(ScamRules.isMoney("retail.onlinesbi.sbi"))
        assertTrue(ScamRules.isMoney("api.phonepe.com"))
        assertFalse(ScamRules.isMoney("fakesbi.co.in.evil.com"))
        assertTrue(ScamRules.watches("www.hdfcbank.com"))
        assertFalse(ScamRules.watches("www.google.com"))
    }

    @Test fun remoteSessionThenBankAlarms() {
        val a = ScamRules.decide(signals(remoteAgo = 5 * 60_000L))
        assertNotNull(a)
        assertTrue(a!!.text.contains("AnyDesk"))
    }

    @Test fun oldRemoteSessionDoesNot() {
        assertNull(ScamRules.decide(signals(remoteAgo = ScamRules.REMOTE_WINDOW_MS + 1)))
    }

    @Test fun callPlusInstalledRemoteAppAlarms() {
        assertNotNull(ScamRules.decide(signals(installed = listOf("AnyDesk"), inCall = true)))
        // On a call with no remote app, or a remote app with no call: normal life, no alarm.
        assertNull(ScamRules.decide(signals(inCall = true)))
        assertNull(ScamRules.decide(signals(installed = listOf("AnyDesk"))))
    }

    @Test fun staysQuietAfterAnAlarm() {
        assertNull(ScamRules.decide(signals(remoteAgo = 60_000L, lastAlarmAgo = 60_000L)))
        assertNotNull(ScamRules.decide(signals(remoteAgo = 60_000L, lastAlarmAgo = ScamRules.QUIET_MS + 1)))
    }
}
