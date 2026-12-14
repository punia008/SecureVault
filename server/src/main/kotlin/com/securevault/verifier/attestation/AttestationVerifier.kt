package com.securevault.verifier.attestation

import com.securevault.verifier.Reason
import com.securevault.verifier.Severity
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.YearMonth
import java.time.ZoneOffset

/** Which apps may ask, and how strict to be. */
data class AppPolicy(
    val allowedPackages: Set<String>,
    /** SHA-256 digests of the app signing certificates allowed. Empty = not checked (dev only: warns). */
    val allowedSignatureDigests: List<ByteArray> = emptyList(),
    /** A security patch older than this many months is a warning. */
    val maxPatchAgeMonths: Int = 12,
)

class AttestationResult(
    val reasons: List<Reason>,
    val leaf: X509Certificate? = null,
    val record: KeyDescription? = null,
) {
    val rootOfTrust: RootOfTrust? get() = record?.hardwareEnforced?.rootOfTrust
}

/**
 * Checks an Android key attestation chain: it must end in a trusted (Google) root, every link must be
 * signed by the next, nothing may be revoked, the challenge must be ours, the key must live in secure
 * hardware, the bootloader must be locked with verified boot, and the key must belong to our app.
 */
class AttestationVerifier(
    private val roots: TrustedRoots,
    private val revocation: RevocationSource,
    private val policy: AppPolicy,
    private val clock: () -> Instant = Instant::now,
) {
    fun verify(chainDer: List<ByteArray>, challenge: ByteArray, packageName: String): AttestationResult {
        val reasons = mutableListOf<Reason>()
        fun fail(code: String, text: String) = AttestationResult(reasons + Reason(code, Severity.FAIL, text))

        if (chainDer.isEmpty() || chainDer.size > MAX_CHAIN) {
            return fail("CHAIN_MALFORMED", "The key certificate chain has ${chainDer.size} certificates.")
        }
        val cf = CertificateFactory.getInstance("X.509")
        val chain = try {
            chainDer.map { cf.generateCertificate(ByteArrayInputStream(it)) as X509Certificate }
        } catch (e: Exception) {
            return fail("CHAIN_MALFORMED", "The key certificates could not be read.")
        }

        // 1. Every certificate is signed by the next one, and the last one is a trusted root.
        for (i in 0 until chain.size - 1) {
            try {
                chain[i].verify(chain[i + 1].publicKey)
            } catch (e: Exception) {
                return fail("CHAIN_BROKEN", "The key certificate chain is broken (certificate ${i + 1}).")
            }
        }
        val root = chain.last()
        if (!roots.isTrusted(root.publicKey)) {
            return fail(
                "UNTRUSTED_ROOT",
                "The key was not certified by Google's hardware attestation root. Emulators, rooted phones " +
                    "with faked keys and some uncertified phones look like this.",
            )
        }
        if (roots.isTestRoot(root.publicKey)) {
            reasons += Reason(
                "TEST_ROOT", Severity.WARN,
                "Checked against a development test key, not Google's: this result proves nothing about the phone.",
            )
        }
        // 2. Dates. The root is trusted by its key, so its own dates don't matter. Keys put in at the factory
        // stay trusted after their certificates expire (Google's advice); RKP chains (marked by the
        // provisioning-info extension, or ending in a non-factory root) must be in date.
        val now = clock()
        val rkp = chain.any { it.getExtensionValue(PROVISIONING_INFO_OID) != null } || !roots.isFactoryRoot(root.publicKey)
        for (i in 0 until chain.size - 1) {
            val c = chain[i]
            // A certificate made on the phone may start a little ahead of our clock.
            if (c.notBefore.toInstant().isAfter(now.plusSeconds(CLOCK_SKEW_SECONDS))) {
                return fail("CHAIN_NOT_YET_VALID", "A key certificate is not valid yet (certificate ${i + 1}).")
            }
            if (c.notAfter.toInstant().isBefore(now)) {
                if (rkp) return fail("CHAIN_EXPIRED", "A key certificate has expired (certificate ${i + 1}).")
                if (reasons.none { it.code == "FACTORY_CERT_EXPIRED" }) {
                    reasons += Reason(
                        "FACTORY_CERT_EXPIRED", Severity.INFO,
                        "The phone's factory key certificate is past its date; Google says it stays trustworthy.",
                    )
                }
            }
        }
        // 3. Revocation.
        if (revocation.available) {
            chain.firstOrNull { revocation.statusOf(it.serialNumber.toString(16)) != null }?.let { c ->
                return fail(
                    "REVOKED",
                    "Google has revoked this phone's attestation key " +
                        "(${revocation.statusOf(c.serialNumber.toString(16))}): its secure hardware is not trusted.",
                )
            }
        } else {
            reasons += Reason("REVOCATION_UNCHECKED", Severity.WARN, "Google's revocation list could not be loaded.")
        }

        // 4. The attestation record: in the certificate nearest the root that has one (anything below it
        // was signed by the attested key, not by the secure hardware, so it can't be trusted).
        // With RKP, it must be right below the certificate that carries the provisioning info.
        val provisioning = chain.indexOfLast { it.getExtensionValue(PROVISIONING_INFO_OID) != null }
        val at = chain.indexOfLast { it.getExtensionValue(KEY_DESCRIPTION_OID) != null }
        if (at < 0) return fail("NO_ATTESTATION", "The key has no attestation record.")
        if (provisioning >= 0 && at != provisioning - 1) {
            return fail("ATTESTATION_MISPLACED", "The key attestation record is in the wrong place in the chain.")
        }
        val leaf = chain[at]
        val record = try {
            KeyDescriptionParser.fromCertificate(leaf)!!
        } catch (e: AttestationParseException) {
            return fail("ATTESTATION_MALFORMED", "The key attestation record could not be read.")
        }

        if (!MessageDigest.isEqual(record.challenge, challenge)) {
            return fail("CHALLENGE_MISMATCH", "The key was not made for this check (old or copied answer).")
        }
        when (record.attestationSecurityLevel) {
            SecurityLevel.SOFTWARE -> return fail(
                "SOFTWARE_KEYSTORE",
                "The key lives in software, not in secure hardware.",
            )
            SecurityLevel.STRONG_BOX -> reasons += Reason("STRONGBOX", Severity.INFO, "The key lives in a separate security chip (StrongBox).")
            SecurityLevel.TRUSTED_ENVIRONMENT -> Unit
        }

        // 5. Boot state, as seen by the secure hardware.
        val rot = record.hardwareEnforced.rootOfTrust
            ?: return fail("NO_ROOT_OF_TRUST", "The secure hardware did not report the phone's boot state.")
        if (!rot.deviceLocked) {
            reasons += Reason(
                "BOOTLOADER_UNLOCKED", Severity.FAIL,
                "The bootloader is unlocked: the phone's software can be changed, so nothing on it can be trusted.",
            )
        }
        when (rot.verifiedBootState) {
            VerifiedBootState.VERIFIED -> Unit
            VerifiedBootState.SELF_SIGNED -> reasons += Reason(
                "CUSTOM_OS", Severity.WARN,
                "The phone runs a custom operating system with a locked bootloader (for example GrapheneOS).",
            )
            VerifiedBootState.UNVERIFIED, VerifiedBootState.FAILED -> reasons += Reason(
                "BOOT_NOT_VERIFIED", Severity.FAIL,
                "Verified boot is off or failed: the operating system may have been changed.",
            )
        }

        // 6. The key belongs to our app (package name and signing certificate).
        val appId = record.softwareEnforced.applicationId ?: record.hardwareEnforced.applicationId
        if (appId == null) {
            reasons += Reason("NO_APP_ID", Severity.FAIL, "The attestation does not say which app made the key.")
        } else {
            if (packageName !in policy.allowedPackages || appId.packages.none { it.name == packageName }) {
                reasons += Reason("APP_MISMATCH", Severity.FAIL, "The key was made by a different app.")
            }
            if (policy.allowedSignatureDigests.isEmpty()) {
                reasons += Reason(
                    "APP_SIGNATURE_UNCHECKED", Severity.WARN,
                    "The server has no allowed app signatures configured (development setup).",
                )
            } else if (appId.signatureDigests.none { d -> policy.allowedSignatureDigests.any { it.contentEquals(d) } }) {
                reasons += Reason(
                    "APP_SIGNATURE_MISMATCH", Severity.FAIL,
                    "This copy of the app is not signed by its developer (modified or repackaged).",
                )
            }
        }

        // 7. Security patch age.
        val patch = record.hardwareEnforced.osPatchLevel ?: record.softwareEnforced.osPatchLevel
        val month = patch?.let { runCatching { YearMonth.of(it / 100, it % 100) }.getOrNull() }
        if (month == null) {
            reasons += Reason("PATCH_UNKNOWN", Severity.INFO, "The phone did not report its security patch level.")
        } else {
            val age = month.until(YearMonth.from(now.atZone(ZoneOffset.UTC)), java.time.temporal.ChronoUnit.MONTHS)
            if (age > policy.maxPatchAgeMonths) {
                reasons += Reason(
                    "PATCH_OLD", Severity.WARN,
                    "The phone's last security update is from $month, $age months ago.",
                )
            }
        }
        return AttestationResult(reasons, leaf, record)
    }

    companion object {
        const val MAX_CHAIN = 10
        const val CLOCK_SKEW_SECONDS = 24 * 3600L
    }
}
