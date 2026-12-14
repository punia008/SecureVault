package com.securevault.verifier

import com.securevault.verifier.attestation.AppPolicy
import com.securevault.verifier.attestation.AttestationVerifier
import com.securevault.verifier.attestation.KEY_DESCRIPTION_OID
import com.securevault.verifier.attestation.KeyDescriptionParser
import com.securevault.verifier.attestation.StaticRevocationList
import com.securevault.verifier.attestation.TrustedRoots
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Real phones (Pixel 3 to Pixel 10, Sony), old factory keys, RKP keys and the 2026 ECDSA root. */
class RealChainsTest {
    private val dir = File(javaClass.classLoader.getResource("real-chains")!!.toURI())
    private val google = TrustedRoots.google()

    @Suppress("UNCHECKED_CAST")
    private fun certs(f: File): List<X509Certificate> =
        (CertificateFactory.getInstance("X.509").generateCertificates(f.inputStream()) as Collection<X509Certificate>).toList()

    private val samples = dir.listFiles()!!.filter { it.name.endsWith(".pem") && !it.name.startsWith("invalid") }.sortedBy { it.name }

    @Test fun everyRealChainIsTrustedAndReadCorrectly() {
        assertTrue(samples.size >= 10, "test data missing")
        for (pem in samples) {
            val text = File(pem.path.replace(".pem", ".json")).readLines().filterNot { it.trimStart().startsWith("//") }
            val expected = Json.parseToJsonElement(text.joinToString("\n")).jsonObject
            val chain = certs(pem)
            val challenge = Base64.getDecoder().decode(expected.str("attestationChallenge"))
            val sw = expected["softwareEnforced"]!!.jsonObject
            val hw = expected["hardwareEnforced"]!!.jsonObject
            val appId = sw["attestationApplicationId"]!!.jsonObject
            val pkg = appId["packages"]!!.jsonArray.first().jsonObject.str("name")
            val sigs = appId["signatures"]!!.jsonArray.map { Base64.getDecoder().decode(it.jsonPrimitive.content) }
            // Check at the time the key was made, so short-lived RKP certificates are still in date.
            val made = sw.str("creationDateTime")?.toLong()?.let { Instant.ofEpochMilli(it + 60_000) } ?: Instant.now()

            val verifier = AttestationVerifier(google, StaticRevocationList(emptyMap()), AppPolicy(setOf(pkg!!), sigs)) { made }
            val result = verifier.verify(chain.map { it.encoded }, challenge, pkg)
            val name = pem.name
            val codes = result.reasons.map { it.code }
            val fails = result.reasons.filter { it.severity == Severity.FAIL }.map { it.code }
            println("$name: root=${chain.last().publicKey.algorithm} certs=${chain.size} $codes")

            // What Google's own reading of the chain says should fail.
            if (expected.str("attestationSecurityLevel") == "SOFTWARE") {
                // Pixel 1: software attestation, signed by Android's software root, not Google's hardware root.
                assertEquals(listOf("UNTRUSTED_ROOT"), fails, name)
                continue
            }
            val rot = hw["rootOfTrust"]!!.jsonObject
            val expectedFails = buildList {
                if (rot["deviceLocked"]!!.jsonPrimitive.content == "false") add("BOOTLOADER_UNLOCKED")
                if (rot.str("verifiedBootState") in setOf("UNVERIFIED", "FAILED")) add("BOOT_NOT_VERIFIED")
            }
            assertEquals(expectedFails, fails, name)

            val rec = result.record!!
            assertContentEquals(challenge, rec.challenge, name)
            assertEquals(expected.str("attestationSecurityLevel"), rec.attestationSecurityLevel.name, name)
            assertEquals(expected.str("attestationVersion")!!.toInt(), rec.attestationVersion, name)
            assertEquals(rot.str("verifiedBootState"), rec.hardwareEnforced.rootOfTrust!!.verifiedBootState.name, name)
            assertEquals(rot["deviceLocked"]!!.jsonPrimitive.content.toBoolean(), rec.hardwareEnforced.rootOfTrust!!.deviceLocked, name)
            assertEquals(hw.str("osPatchLevel")?.toInt(), rec.hardwareEnforced.osPatchLevel, name)
            assertEquals(hw.str("osVersion")?.toInt(), rec.hardwareEnforced.osVersion, name)
        }
    }

    @Test fun realChainsAreBoundToTheirChallengeAndApp() {
        val pem = samples.first { it.name.startsWith("caiman") && it.name.contains("TEE") }
        val chain = certs(pem).map { it.encoded }
        val kd = KeyDescriptionParser.fromCertificate(certs(pem).first { it.getExtensionValue(KEY_DESCRIPTION_OID) != null })!!
        val pkg = kd.softwareEnforced.applicationId!!.packages.first().name
        val made = Instant.ofEpochMilli(1758900680964 + 60_000)
        val v = AttestationVerifier(google, StaticRevocationList(emptyMap()), AppPolicy(setOf(pkg, "com.securevault.app"))) { made }
        assertEquals("CHALLENGE_MISMATCH", v.verify(chain, ByteArray(40), pkg).reasons.last().code)
        assertTrue("APP_MISMATCH" in v.verify(chain, kd.challenge, "com.securevault.app").reasons.map { it.code })
        // Long after the RKP certificates expired: refused.
        val late = AttestationVerifier(google, StaticRevocationList(emptyMap()), AppPolicy(setOf(pkg))) { made.plusSeconds(3600L * 24 * 400) }
        assertEquals(listOf("CHAIN_EXPIRED"), late.verify(chain, kd.challenge, pkg).reasons.map { it.code })
        // Revoked intermediate.
        val serial = certs(pem)[1].serialNumber.toString(16)
        val revoked = AttestationVerifier(google, StaticRevocationList(mapOf(serial to "REVOKED")), AppPolicy(setOf(pkg))) { made }
        assertEquals(listOf("REVOKED"), revoked.verify(chain, kd.challenge, pkg).reasons.map { it.code })
    }

    @Test fun malformedRealChainsFail() {
        val rot = certs(File(dir, "invalid_malformed_rot_device_locked.pem")).map { it.encoded }
        val v0 = AttestationVerifier(google, StaticRevocationList(emptyMap()), AppPolicy(setOf("x"))) { Instant.now() }
        assertEquals(listOf("ATTESTATION_MALFORMED"), v0.verify(rot, ByteArray(0), "x").reasons.map { it.code })
        for (name in listOf("invalid_malformed_rot_device_locked.pem", "invalid_tags_not_in_ascending_order.pem")) {
            val chain = certs(File(dir, name)).map { it.encoded }
            val v = AttestationVerifier(google, StaticRevocationList(emptyMap()), AppPolicy(setOf("x"))) { Instant.now() }
            val codes = v.verify(chain, ByteArray(0), "x").reasons.map { it.code }
            assertTrue(outcomeOf(v.verify(chain, ByteArray(0), "x").reasons) == Outcome.FAIL, "$name: $codes")
            println("$name: $codes")
        }
    }

    private fun JsonObject.str(k: String) = this[k]?.jsonPrimitive?.content
}
