package com.securevault.verifier

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class ChallengesTest {
    private val key = ByteArray(32) { 3 }
    private var now = 1_000_000L
    private val c = Challenges(key, ttlMillis = 60_000) { now }

    @Test fun issuedChallengeIsAcceptedOnce() {
        val (ch, exp) = c.issue()
        assertEquals(now + 60_000, exp)
        val raw = assertNotNull(c.consume(ch))
        assertEquals(40, raw.size)
        assertNull(c.consume(ch), "a challenge must not be accepted twice")
    }

    @Test fun expiredChallengeIsRejected() {
        val (ch, _) = c.issue()
        now += 60_001
        assertNull(c.consume(ch))
    }

    @Test fun otherServersChallengeIsRejected() {
        val (ch, _) = Challenges(ByteArray(32) { 4 }) { now }.issue()
        assertNull(c.consume(ch))
    }

    @Test fun anotherInstanceWithTheSameKeyAccepts() {
        val (ch, _) = c.issue()
        assertNotNull(Challenges(key) { now }.consume(ch))
    }

    @Test fun tamperedOrGarbageIsRejected() {
        val (ch, _) = c.issue()
        val flipped = (if (ch[3] == 'A') 'B' else 'A').let { ch.substring(0, 3) + it + ch.substring(4) }
        assertNull(c.consume(flipped))
        assertNull(c.consume(""))
        assertNull(c.consume("not base64 !!"))
        assertNull(c.consume("AAAA"))
    }

    @Test fun shortKeyIsRefused() {
        assertFailsWith<IllegalArgumentException> { Challenges(ByteArray(16)) }
    }
}
