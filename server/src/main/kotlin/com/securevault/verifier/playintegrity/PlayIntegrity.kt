package com.securevault.verifier.playintegrity

import com.google.auth.oauth2.GoogleCredentials
import com.securevault.verifier.Reason
import com.securevault.verifier.Severity
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.MessageDigest
import java.time.Duration
import java.util.Base64

/** Turns an encrypted Play Integrity token into its verdict JSON (the "tokenPayloadExternal" object). */
fun interface IntegrityTokenDecoder {
    fun decode(packageName: String, token: String): JsonObject
}

/** Google's decode endpoint. On Cloud Run the service account's own credentials are used (no key file). */
class GoogleIntegrityDecoder(
    private val credentials: GoogleCredentials =
        GoogleCredentials.getApplicationDefault().createScoped(listOf(SCOPE)),
) : IntegrityTokenDecoder {
    private val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build()

    override fun decode(packageName: String, token: String): JsonObject {
        credentials.refreshIfExpired()
        val pkg = URLEncoder.encode(packageName, Charsets.UTF_8)
        val body = buildJsonObject { put("integrity_token", token) }.toString()
        val req = HttpRequest.newBuilder(URI("https://playintegrity.googleapis.com/v1/$pkg:decodeIntegrityToken"))
            .timeout(Duration.ofSeconds(15))
            .header("Authorization", "Bearer ${checkNotNull(credentials.accessToken) { "no access token" }.tokenValue}")
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(body))
            .build()
        val res = client.send(req, HttpResponse.BodyHandlers.ofString())
        check(res.statusCode() == 200) { "decodeIntegrityToken HTTP ${res.statusCode()}" }
        return Json.parseToJsonElement(res.body()).jsonObject["tokenPayloadExternal"]?.jsonObject
            ?: error("decodeIntegrityToken returned no payload")
    }

    companion object {
        const val SCOPE = "https://www.googleapis.com/auth/playintegrity"
    }
}

data class PlayPolicy(
    /** Packages sold through Google Play: only for these do "recognized by Play" and licensing count. */
    val playPackages: Set<String>,
    /** SHA-256 digests of the Play app signing certificate. Empty = not checked. */
    val certificateDigests: List<ByteArray> = emptyList(),
    val maxTokenAgeMillis: Long = 10 * 60_000,
)

class PlayIntegrityResult(val reasons: List<Reason>, val deviceVerdicts: List<String>)

/**
 * What the app puts in the Play Integrity request ("requestHash"), so a token can't be reused for another
 * check: base64url(SHA-256(raw challenge bytes)), no padding.
 */
fun requestHashFor(rawChallenge: ByteArray): String =
    Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(rawChallenge))

/** Reads a decoded verdict. Field names: https://developer.android.com/google/play/integrity/verdicts */
class PlayIntegrityEvaluator(private val policy: PlayPolicy, private val clock: () -> Long = System::currentTimeMillis) {
    /** [inWorkProfile]: the app asked from inside the vault (a work profile), see the app access check below. */
    fun evaluate(verdict: JsonObject, rawChallenge: ByteArray, packageName: String, inWorkProfile: Boolean = false): PlayIntegrityResult {
        val reasons = mutableListOf<Reason>()
        fun add(code: String, sev: Severity, text: String) { reasons += Reason(code, sev, text) }

        // 1. The token was made for this check, by this app, just now.
        val request = verdict.obj("requestDetails")
        val hash = request?.str("requestHash")
        val nonce = request?.str("nonce")
        val expected = requestHashFor(rawChallenge)
        if (hash != expected && nonce != expected) {
            add("PLAY_HASH_MISMATCH", Severity.FAIL, "The Google Play answer was not made for this check.")
        }
        if (request?.str("requestPackageName") != packageName) {
            add("PLAY_PACKAGE_MISMATCH", Severity.FAIL, "The Google Play answer is for a different app.")
        }
        val made = request?.str("timestampMillis")?.toLongOrNull()
        if (made == null || clock() - made > policy.maxTokenAgeMillis || made - clock() > 60_000) {
            add("PLAY_TOKEN_STALE", Severity.FAIL, "The Google Play answer is too old.")
        }

        if ((verdict.obj("testingDetails")?.get("isTestingResponse") as? JsonPrimitive)?.content == "true") {
            add("PLAY_TEST_RESPONSE", Severity.WARN, "Google Play sent a test answer (set up for testers in Play Console).")
        }

        // 2. The device.
        val device = verdict.obj("deviceIntegrity")?.strings("deviceRecognitionVerdict").orEmpty()
        when {
            "MEETS_STRONG_INTEGRITY" in device -> add(
                "PLAY_STRONG", Severity.INFO,
                "Google Play confirms a genuine, recently updated Android device (strong integrity).",
            )
            "MEETS_DEVICE_INTEGRITY" in device -> Unit
            "MEETS_VIRTUAL_INTEGRITY" in device -> add(
                "PLAY_VIRTUAL", Severity.WARN, "This is Google's official Android emulator (for example Google Play Games on PC).",
            )
            "MEETS_BASIC_INTEGRITY" in device -> add(
                "PLAY_BASIC_ONLY", Severity.WARN,
                "Google Play sees an Android device that isn't certified or has an unlocked bootloader.",
            )
            else -> add(
                "PLAY_DEVICE_FAILS", Severity.FAIL,
                "Google Play can't confirm this is a genuine Android device (rooted, emulator or changed system).",
            )
        }

        // 3. The app copy (only meaningful for the build sold on Google Play).
        val app = verdict.obj("appIntegrity")
        if (packageName in policy.playPackages) {
            when (app?.str("appRecognitionVerdict")) {
                "PLAY_RECOGNIZED" -> Unit
                "UNRECOGNIZED_VERSION" -> add(
                    "PLAY_APP_UNRECOGNIZED", Severity.FAIL,
                    "Google Play doesn't know this copy of the app: it may be modified or from another source.",
                )
                else -> add("PLAY_APP_UNEVALUATED", Severity.WARN, "Google Play could not check this copy of the app.")
            }
            if (policy.certificateDigests.isNotEmpty()) {
                val digests = app?.strings("certificateSha256Digest").orEmpty()
                    .mapNotNull { runCatching { Base64.getUrlDecoder().decode(it.trimEnd('=')) }.getOrNull() }
                if (digests.isNotEmpty() && digests.none { d -> policy.certificateDigests.any { it.contentEquals(d) } }) {
                    add("PLAY_APP_SIGNATURE_MISMATCH", Severity.FAIL, "This copy of the app is not signed by its developer.")
                }
            }
            if (verdict.obj("accountDetails")?.str("appLicensingVerdict") == "UNLICENSED") {
                add("PLAY_UNLICENSED", Severity.WARN, "This copy of the app was not installed from Google Play.")
            }
        }

        // 4. Other apps on the phone (optional parts of the verdict, present only if enabled in Play Console).
        val env = verdict.obj("environmentDetails")
        when (env?.str("playProtectVerdict")) {
            "POSSIBLE_RISK" -> add("PLAY_PROTECT_OFF", Severity.WARN, "Google Play Protect is turned off on this phone.")
            "MEDIUM_RISK", "HIGH_RISK" -> add(
                "PLAY_PROTECT_RISK", Severity.WARN, "Google Play Protect found harmful apps on this phone.",
            )
        }
        val risky = env?.obj("appAccessRiskVerdict")?.strings("appsDetected").orEmpty()
        if (risky.any { it.startsWith("UNKNOWN_") && it != "UNKNOWN_INSTALLED" }) {
            // Seen from a work profile, every app in the personal profile counts as UNKNOWN_, even Play apps.
            add(
                "PLAY_SCREEN_RISK", Severity.WARN,
                if (inWorkProfile) {
                    "An app outside the vault (or from outside Google Play) can see or control the screen, " +
                        "or draw over other apps."
                } else {
                    "An app from outside Google Play can see or control the screen, or draw over other apps."
                },
            )
        }
        return PlayIntegrityResult(reasons, device)
    }

    private fun JsonObject.obj(name: String) = this[name] as? JsonObject
    private fun JsonObject.str(name: String) = (this[name] as? JsonPrimitive)?.content
    private fun JsonObject.strings(name: String) =
        (this[name] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.content }
}
