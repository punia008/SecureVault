package com.securevault.app.integrity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class VerifierPinsTest {
    @Test fun cloudRunGetsGooglePins() {
        val (host, pins) = VerifierPins.pinsFor("https://vault-verifier-abc-uc.a.run.app", "")!!
        assertEquals("vault-verifier-abc-uc.a.run.app", host)
        assertEquals(VerifierPins.GOOGLE, pins)
        assertNotNull(VerifierPins.pinner("https://x.a.run.app/", ""))
    }

    @Test fun ownDomainUsesTheBuildFlagOrNothing() {
        assertNull(VerifierPins.pinsFor("https://verify.example.com", ""))
        val (_, pins) = VerifierPins.pinsFor("https://verify.example.com", " sha256/AAAA=, junk ,sha256/BBBB=")!!
        assertEquals(listOf("sha256/AAAA=", "sha256/BBBB="), pins)
    }

    @Test fun noUrlNoPins() {
        assertNull(VerifierPins.pinsFor("", ""))
    }
}
