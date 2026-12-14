package com.securevault.verifier

import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SignerTest {
    @Test fun signatureVerifiesWithThePublicKeyOnly() {
        val s = Signer.generate()
        val data = "verdict".toByteArray()
        val sig = s.sign(data)
        assertTrue(Signer.verify(s.publicKeyBase64, data, sig))
        assertFalse(Signer.verify(s.publicKeyBase64, "verdicT".toByteArray(), sig))
        assertFalse(Signer.verify(Signer.generate().publicKeyBase64, data, sig))
        assertFalse(Signer.verify(s.publicKeyBase64, data, "garbage"))
    }

    @Test fun loadsAKeyPairAndRejectsAMismatch() {
        val a = Signer.generate()
        val b = Signer.generate()
        val enc = Base64.getEncoder()
        val loaded = Signer.fromBase64(enc.encodeToString(aPrivate(a)), a.publicKeyBase64)
        assertTrue(Signer.verify(a.publicKeyBase64, byteArrayOf(1), loaded.sign(byteArrayOf(1))))
        assertFailsWith<IllegalArgumentException> { Signer.fromBase64(enc.encodeToString(aPrivate(a)), b.publicKeyBase64) }
    }

    private fun aPrivate(s: Signer): ByteArray = Base64.getDecoder().decode(s.privateKeyBase64)
}
