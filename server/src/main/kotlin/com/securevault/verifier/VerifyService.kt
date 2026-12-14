package com.securevault.verifier

import com.securevault.verifier.attestation.AttestationVerifier
import com.securevault.verifier.playintegrity.IntegrityTokenDecoder
import com.securevault.verifier.playintegrity.PlayIntegrityEvaluator
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.slf4j.LoggerFactory
import java.util.Base64

@Serializable
data class ChallengeResponse(val challenge: String, val expiresAt: Long)

@Serializable
data class VerifyRequest(
    val challenge: String,
    val packageName: String,
    /** The attestation certificate chain, leaf first, each certificate base64 DER. */
    val attestationChain: List<String>,
    /** Play Integrity token, if the app could get one. */
    val playIntegrityToken: String? = null,
    /** Why the app has no token (Play Integrity error code), for the verdict text. */
    val playIntegrityError: String? = null,
    /** "vault" when the check runs inside the vault (work profile), else "personal". */
    val profile: String? = null,
)

/** [payload] is the verdict JSON as base64; [signature] covers exactly those bytes. */
@Serializable
data class VerifyResponse(val payload: String, val signature: String)

class VerifyService(
    private val challenges: Challenges,
    private val attestation: AttestationVerifier,
    private val playDecoder: IntegrityTokenDecoder?,
    private val playEvaluator: PlayIntegrityEvaluator?,
    private val signer: Signer,
    private val verdictTtlMillis: Long = 24 * 3600_000L,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    private val log = LoggerFactory.getLogger(VerifyService::class.java)

    fun newChallenge(): ChallengeResponse = challenges.issue().let { (c, exp) -> ChallengeResponse(c, exp) }

    /** Null if the challenge is unknown, expired or already used: the app should ask for a new one. */
    fun verify(req: VerifyRequest): VerifyResponse? {
        val raw = challenges.consume(req.challenge) ?: return null
        val reasons = mutableListOf<Reason>()

        val chain = try {
            req.attestationChain.map { Base64.getDecoder().decode(it) }
        } catch (e: IllegalArgumentException) {
            emptyList()
        }
        val att = attestation.verify(chain, raw, req.packageName)
        reasons += att.reasons

        var playVerdicts: List<String>? = null
        when {
            playDecoder == null || playEvaluator == null -> Unit // Play Integrity not set up on this server
            req.playIntegrityToken == null -> reasons += Reason(
                "PLAY_UNAVAILABLE", Severity.INFO,
                "Google Play Integrity was not available on this phone" +
                    (req.playIntegrityError?.take(60)?.let { " ($it)" } ?: "") + ".",
            )
            else -> try {
                val decoded = playDecoder.decode(req.packageName, req.playIntegrityToken)
                val play = playEvaluator.evaluate(decoded, raw, req.packageName, inWorkProfile = req.profile == "vault")
                reasons += play.reasons
                playVerdicts = play.deviceVerdicts
            } catch (e: Exception) {
                log.warn("Play Integrity decode failed: {}", e.toString())
                reasons += Reason("PLAY_DECODE_FAILED", Severity.WARN, "The Google Play answer could not be checked.")
            }
        }

        val now = clock()
        val rot = att.rootOfTrust
        val payload = VerdictPayload(
            outcome = outcomeOf(reasons),
            reasons = reasons,
            packageName = req.packageName,
            challenge = req.challenge,
            issuedAt = now,
            expiresAt = now + verdictTtlMillis,
            securityLevel = att.record?.attestationSecurityLevel?.name,
            bootState = rot?.verifiedBootState?.name,
            deviceLocked = rot?.deviceLocked,
            osPatchLevel = att.record?.hardwareEnforced?.osPatchLevel ?: att.record?.softwareEnforced?.osPatchLevel,
            playDeviceVerdicts = playVerdicts,
        )
        val bytes = json.encodeToString(VerdictPayload.serializer(), payload).toByteArray()
        log.info("verdict {} for {}: {}", payload.outcome, req.packageName, reasons.joinToString(",") { it.code })
        return VerifyResponse(Base64.getEncoder().encodeToString(bytes), signer.sign(bytes))
    }

    companion object {
        val json = Json { encodeDefaults = true; explicitNulls = false }
    }
}
