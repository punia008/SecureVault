package com.securevault.verifier

import com.securevault.verifier.TestChains.Options
import com.securevault.verifier.attestation.AppPolicy
import com.securevault.verifier.attestation.AttestationVerifier
import com.securevault.verifier.attestation.KeyDescriptionParser
import com.securevault.verifier.attestation.SecurityLevel
import com.securevault.verifier.attestation.StaticRevocationList
import com.securevault.verifier.attestation.TrustedRoots
import com.securevault.verifier.attestation.VerifiedBootState
import java.time.Instant
import java.time.ZoneOffset
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class AttestationVerifierTest {
    private val challenge = ByteArray(40) { it.toByte() }
    private val policy = AppPolicy(setOf(TestChains.PACKAGE), listOf(TestChains.APP_CERT_DIGEST))

    private fun verifier(
        roots: TrustedRoots = TestChains.roots,
        revoked: Map<String, String> = emptyMap(),
        revocationAvailable: Boolean = true,
        p: AppPolicy = policy,
    ) = AttestationVerifier(roots, StaticRevocationList(revoked, revocationAvailable), p) { Instant.now() }

    private fun codes(o: Options = Options(challenge), v: AttestationVerifier = verifier(), pkg: String = TestChains.PACKAGE) =
        v.verify(TestChains.chain(o), challenge, pkg).reasons.map { it.code }

    private fun outcome(o: Options = Options(challenge), v: AttestationVerifier = verifier()) =
        outcomeOf(v.verify(TestChains.chain(o), challenge, TestChains.PACKAGE).reasons)

    @Test fun parsesTheRecord() {
        val kd = KeyDescriptionParser.parse(TestChains.keyDescription(Options(challenge, osPatchLevel = 202611)))
        assertEquals(400, kd.attestationVersion)
        assertEquals(SecurityLevel.TRUSTED_ENVIRONMENT, kd.attestationSecurityLevel)
        assertContentEquals(challenge, kd.challenge)
        assertEquals(VerifiedBootState.VERIFIED, kd.hardwareEnforced.rootOfTrust!!.verifiedBootState)
        assertTrue(kd.hardwareEnforced.rootOfTrust!!.deviceLocked)
        assertEquals(202611, kd.hardwareEnforced.osPatchLevel)
        assertEquals(20261105, kd.hardwareEnforced.vendorPatchLevel)
        assertEquals(TestChains.PACKAGE, kd.softwareEnforced.applicationId!!.packages.single().name)
        assertContentEquals(TestChains.APP_CERT_DIGEST, kd.softwareEnforced.applicationId!!.signatureDigests.single())
    }

    @Test fun genuineLockedPhonePasses() {
        val patch = YearMonthNow()
        assertEquals(Outcome.PASS, outcome(Options(challenge, osPatchLevel = patch)))
    }

    @Test fun strongBoxIsNotedButPasses() {
        val r = codes(Options(challenge, securityLevel = 2, osPatchLevel = YearMonthNow()))
        assertEquals(listOf("STRONGBOX"), r)
    }

    @Test fun untrustedRootFails() {
        val other = TestChains.cert("CN=Other", gen(), "CN=Other", gen(), 9, ca = true)
        assertEquals(listOf("UNTRUSTED_ROOT"), codes(v = verifier(roots = TrustedRoots(listOf(other)))))
    }

    @Test fun brokenChainFails() {
        val c = TestChains.chain(Options(challenge)).toMutableList()
        c[1] = TestChains.cert("CN=Test Intermediate", gen(), "CN=Test Root", TestChains.rootKeys, 3, ca = true).encoded
        assertEquals(listOf("CHAIN_BROKEN"), verifier().verify(c, challenge, TestChains.PACKAGE).reasons.map { it.code })
    }

    @Test fun garbageAndEmptyChainsFail() {
        assertEquals(listOf("CHAIN_MALFORMED"), verifier().verify(emptyList(), challenge, TestChains.PACKAGE).reasons.map { it.code })
        assertEquals(listOf("CHAIN_MALFORMED"), verifier().verify(listOf(byteArrayOf(1, 2, 3)), challenge, TestChains.PACKAGE).reasons.map { it.code })
        assertEquals(listOf("CHAIN_MALFORMED"), verifier().verify(List(11) { TestChains.root.encoded }, challenge, TestChains.PACKAGE).reasons.map { it.code })
    }

    @Test fun expiredLeafFails() {
        assertEquals(listOf("CHAIN_EXPIRED"), codes(Options(challenge, notAfter = Instant.now().minusSeconds(3600 * 48))))
    }

    @Test fun wrongChallengeFails() {
        val o = Options(ByteArray(40) { 1 })
        assertEquals(listOf("CHALLENGE_MISMATCH"), codes(o))
    }

    @Test fun softwareKeyFails() {
        assertEquals(listOf("SOFTWARE_KEYSTORE"), codes(Options(challenge, securityLevel = 0)))
    }

    @Test fun missingExtensionFails() {
        assertEquals(listOf("NO_ATTESTATION"), codes(Options(challenge, includeExtension = false)))
    }

    @Test fun missingRootOfTrustFails() {
        assertEquals(listOf("NO_ROOT_OF_TRUST"), codes(Options(challenge, includeRootOfTrust = false)))
    }

    @Test fun unlockedBootloaderFails() {
        val r = codes(Options(challenge, deviceLocked = false, bootState = 2, osPatchLevel = YearMonthNow()))
        assertEquals(listOf("BOOTLOADER_UNLOCKED", "BOOT_NOT_VERIFIED"), r)
    }

    @Test fun customOsWithLockedBootloaderWarns() {
        val o = Options(challenge, bootState = 1, osPatchLevel = YearMonthNow())
        assertEquals(listOf("CUSTOM_OS"), codes(o))
        assertEquals(Outcome.WARN, outcome(o))
    }

    @Test fun otherAppFails() {
        assertEquals(listOf("APP_MISMATCH"), codes(Options(challenge, packageName = "com.evil", osPatchLevel = YearMonthNow())))
        // The app claims to be us, but the key says otherwise, and the reverse.
        assertTrue("APP_MISMATCH" in codes(Options(challenge, osPatchLevel = YearMonthNow()), pkg = "com.evil"))
    }

    @Test fun repackagedAppFails() {
        val r = codes(Options(challenge, signatureDigest = ByteArray(32), osPatchLevel = YearMonthNow()))
        assertEquals(listOf("APP_SIGNATURE_MISMATCH"), r)
    }

    @Test fun unconfiguredSignaturesWarn() {
        val r = codes(Options(challenge, osPatchLevel = YearMonthNow()), v = verifier(p = AppPolicy(setOf(TestChains.PACKAGE))))
        assertEquals(listOf("APP_SIGNATURE_UNCHECKED"), r)
    }

    @Test fun revokedKeyFails() {
        val r = codes(Options(challenge, leafSerial = 0xabcdef), v = verifier(revoked = mapOf("abcdef" to "REVOKED")))
        assertEquals(listOf("REVOKED"), r)
        // Revoked intermediate (serial 2).
        assertEquals(listOf("REVOKED"), codes(v = verifier(revoked = mapOf("2" to "SUSPENDED"))))
    }

    @Test fun unavailableRevocationListWarns() {
        val r = codes(Options(challenge, osPatchLevel = YearMonthNow()), v = verifier(revocationAvailable = false))
        assertEquals(listOf("REVOCATION_UNCHECKED"), r)
    }

    @Test fun oldPatchWarns() {
        val o = Options(challenge, osPatchLevel = 202301)
        assertEquals(listOf("PATCH_OLD"), codes(o))
        assertEquals(Outcome.WARN, outcome(o))
    }

    @Test fun missingPatchIsInfo() {
        assertEquals(listOf("PATCH_UNKNOWN"), codes(Options(challenge, osPatchLevel = null)))
        assertEquals(Outcome.PASS, outcome(Options(challenge, osPatchLevel = null)))
    }

    @Test fun recordNearestTheRootWins() {
        // The real hardware record was made for another challenge; a forged certificate below it, signed
        // with the attested key, claims our challenge. Only the hardware one counts.
        val o = Options(ByteArray(40) { 9 }, forgedBelow = Options(challenge, osPatchLevel = YearMonthNow()))
        assertEquals(listOf("CHALLENGE_MISMATCH"), codes(o))
    }

    @Test fun expiredFactoryCertificateStaysTrusted() {
        val o = Options(challenge, expiredIntermediate = true, osPatchLevel = YearMonthNow())
        assertEquals(listOf("FACTORY_CERT_EXPIRED"), codes(o, v = verifier(roots = TestChains.factoryRoots)))
        assertEquals(Outcome.PASS, outcome(o, verifier(roots = TestChains.factoryRoots)))
    }

    @Test fun expiredCertificateUnderOtherRootsFails() {
        val o = Options(challenge, expiredIntermediate = true)
        assertEquals(listOf("CHAIN_EXPIRED"), codes(o))
    }

    @Test fun rkpChainsMustBeInDateAndRecordRightBelowProvisioningInfo() {
        // RKP intermediate (provisioning info) with the record right below it: fine.
        val ok = Options(challenge, provisioningInfo = true, osPatchLevel = YearMonthNow())
        assertEquals(emptyList(), codes(ok, v = verifier(roots = TestChains.factoryRoots)))
        // The certificate right below the provisioning info has no record, one further down does: refused.
        val forged = Options(challenge, provisioningInfo = true, includeExtension = false, forgedBelow = Options(challenge))
        assertEquals(listOf("ATTESTATION_MISPLACED"), codes(forged, v = verifier(roots = TestChains.factoryRoots)))
    }

    @Test fun googleRootsLoad() {
        val google = TrustedRoots.google()
        assertEquals(2, google.certificates.size)
        assertEquals(listOf("RSA", "EC"), google.certificates.map { it.publicKey.algorithm })
        assertTrue(google.isFactoryRoot(google.certificates[0].publicKey))
        assertTrue(!google.isFactoryRoot(google.certificates[1].publicKey))
        // A chain signed by a test root is not trusted by the production roots.
        assertEquals(listOf("UNTRUSTED_ROOT"), codes(v = verifier(roots = google)))
    }

    @Test fun testRootsAreTrustedButFlagged() {
        val r = codes(Options(challenge, osPatchLevel = YearMonthNow()), v = verifier(roots = TrustedRoots(emptyList()).withTestRoots(listOf(TestChains.root))))
        assertEquals(listOf("TEST_ROOT"), r)
    }

    private fun gen() = java.security.KeyPairGenerator.getInstance("EC")
        .apply { initialize(java.security.spec.ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    @Suppress("FunctionName")
    private fun YearMonthNow() = java.time.YearMonth.now(ZoneOffset.UTC).let { it.year * 100 + it.monthValue }
}
