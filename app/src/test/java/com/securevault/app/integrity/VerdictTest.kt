package com.securevault.app.integrity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class VerdictTest {
    private val keys = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val pub = Base64.getEncoder().encodeToString(keys.public.encoded)

    /** Exactly what the server sends: nulls left out, defaults written. */
    private val json = """{"v":1,"outcome":"WARN","reasons":[{"code":"PATCH_OLD","severity":"WARN","text":"Old patch."},""" +
        """{"code":"STRONGBOX","severity":"INFO","text":"StrongBox."},{"code":"X","severity":"FAIL","text":"Bad."}],""" +
        """"packageName":"com.securevault.app","challenge":"abc","issuedAt":1000,"expiresAt":2000,""" +
        """"securityLevel":"STRONG_BOX","bootState":"VERIFIED","deviceLocked":true,"osPatchLevel":202611,""" +
        """"playDeviceVerdicts":["MEETS_DEVICE_INTEGRITY"]}"""

    private fun sign(bytes: ByteArray) = Base64.getEncoder().encodeToString(
        Signature.getInstance("SHA256withECDSA").run { initSign(keys.private); update(bytes); sign() },
    )

    @Test fun signedVerdictOpens() {
        val bytes = json.toByteArray()
        val v = Verdict.open(Base64.getEncoder().encodeToString(bytes), sign(bytes), pub)
        assertNotNull(v)
        v!!
        assertEquals(Verdict.Outcome.WARN, v.outcome)
        assertEquals("abc", v.challenge)
        assertEquals(true, v.deviceLocked)
        assertEquals(202611, v.osPatchLevel)
        assertEquals("STRONG_BOX", v.securityLevel)
        assertEquals(listOf("MEETS_DEVICE_INTEGRITY"), v.playDeviceVerdicts)
        assertEquals(listOf("X", "PATCH_OLD", "STRONGBOX"), v.shown.map { it.code })
        assertTrue(v.expired(now = 2001))
        assertFalse(v.expired(now = 1999))
    }

    @Test fun tamperedOrForeignVerdictIsRejected() {
        val bytes = json.toByteArray()
        val sig = sign(bytes)
        val changed = json.replace("\"WARN\",\"reasons\"", "\"PASS\",\"reasons\"").toByteArray()
        assertNull(Verdict.open(Base64.getEncoder().encodeToString(changed), sig, pub))
        val other = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        assertNull(Verdict.open(Base64.getEncoder().encodeToString(bytes), sig, Base64.getEncoder().encodeToString(other.public.encoded)))
        assertNull(Verdict.open("not base64!", sig, pub))
        assertNull(Verdict.open(Base64.getEncoder().encodeToString(bytes), "AAAA", pub))
    }

    @Test fun missingOptionalFieldsAreNull() {
        val v = Verdict.parse("""{"outcome":"FAIL","reasons":[],"packageName":"p","challenge":"c","issuedAt":1,"expiresAt":2}""")
        assertNull(v.bootState)
        assertNull(v.deviceLocked)
        assertNull(v.osPatchLevel)
        assertTrue(v.playDeviceVerdicts.isEmpty())
    }

    @Test fun requestHashMatchesTheServer() {
        // Same value as the server's requestHashFor(bytes 0..39).
        assertEquals("X6pO7DYRVWgSwtdLQ3yMSa3T-RDxAGPYAUQffXXNXjs", DeviceCheck.requestHashFor(ByteArray(40) { it.toByte() }))
    }
}
