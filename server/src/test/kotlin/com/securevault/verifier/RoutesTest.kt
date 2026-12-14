package com.securevault.verifier

import com.securevault.verifier.attestation.AppPolicy
import com.securevault.verifier.attestation.AttestationVerifier
import com.securevault.verifier.attestation.StaticRevocationList
import com.securevault.verifier.playintegrity.IntegrityTokenDecoder
import com.securevault.verifier.playintegrity.PlayIntegrityEvaluator
import com.securevault.verifier.playintegrity.PlayPolicy
import com.securevault.verifier.playintegrity.requestHashFor
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class RoutesTest {
    private val signer = Signer.generate()
    private val challenges = Challenges(ByteArray(32) { 8 })
    private val json = Json { ignoreUnknownKeys = true }

    /** Fake Play: answers with a verdict bound to whatever challenge the token names. */
    private val playDecoder = IntegrityTokenDecoder { pkg, token ->
        buildJsonObject {
            put("requestDetails", buildJsonObject {
                put("requestPackageName", pkg)
                put("timestampMillis", System.currentTimeMillis().toString())
                put("requestHash", token.removePrefix("token-for:"))
            })
            put("appIntegrity", buildJsonObject { put("appRecognitionVerdict", "PLAY_RECOGNIZED") })
            put("deviceIntegrity", buildJsonObject {
                put("deviceRecognitionVerdict", buildJsonArray { add(kotlinx.serialization.json.JsonPrimitive("MEETS_DEVICE_INTEGRITY")) })
            })
        }
    }

    private fun service() = VerifyService(
        challenges,
        AttestationVerifier(
            TestChains.roots, StaticRevocationList(emptyMap()),
            AppPolicy(setOf(TestChains.PACKAGE), listOf(TestChains.APP_CERT_DIGEST)),
        ),
        playDecoder,
        PlayIntegrityEvaluator(PlayPolicy(setOf(TestChains.PACKAGE))),
        signer,
    )

    private fun app(limit: Int = 30, block: suspend ApplicationTestBuilder.() -> Unit) = testApplication {
        application { verifierModule(service(), requestsPerMinute = limit) }
        block()
    }

    private suspend fun ApplicationTestBuilder.challenge(): String =
        json.decodeFromString(ChallengeResponse.serializer(), client.post("/v1/challenge").bodyAsText()).challenge

    private suspend fun ApplicationTestBuilder.verify(body: String) = client.post("/v1/verify") {
        contentType(ContentType.Application.Json)
        setBody(body)
    }

    private fun request(ch: String, chain: List<ByteArray>, token: String? = null) = Json.encodeToString(
        VerifyRequest.serializer(),
        VerifyRequest(ch, TestChains.PACKAGE, chain.map { Base64.getEncoder().encodeToString(it) }, token),
    )

    private fun rawOf(ch: String) = Base64.getUrlDecoder().decode(ch)

    @Test fun fullRoundTripGivesASignedPass() = app {
        val ch = challenge()
        val patch = java.time.YearMonth.now().let { it.year * 100 + it.monthValue }
        val chain = TestChains.chain(TestChains.Options(rawOf(ch), osPatchLevel = patch))
        val res = verify(request(ch, chain, "token-for:" + requestHashFor(rawOf(ch))))
        assertEquals(HttpStatusCode.OK, res.status)
        val body = json.decodeFromString(VerifyResponse.serializer(), res.bodyAsText())
        val bytes = Base64.getDecoder().decode(body.payload)
        assertTrue(Signer.verify(signer.publicKeyBase64, bytes, body.signature), "signature must verify")
        val verdict = json.decodeFromString(VerdictPayload.serializer(), bytes.decodeToString())
        assertEquals(Outcome.PASS, verdict.outcome, verdict.reasons.toString())
        assertEquals(ch, verdict.challenge)
        assertEquals("VERIFIED", verdict.bootState)
        assertEquals(true, verdict.deviceLocked)
        assertEquals(listOf("MEETS_DEVICE_INTEGRITY"), verdict.playDeviceVerdicts)
    }

    @Test fun replayedChallengeIsRefused() = app {
        val ch = challenge()
        val body = request(ch, TestChains.chain(TestChains.Options(rawOf(ch))))
        assertEquals(HttpStatusCode.OK, verify(body).status)
        assertEquals(HttpStatusCode.Conflict, verify(body).status)
    }

    @Test fun emulatorStyleAnswerFailsAndNoPlayTokenIsNoted() = app {
        val ch = challenge()
        val res = verify(request(ch, TestChains.chain(TestChains.Options(rawOf(ch), securityLevel = 0))))
        val body = json.decodeFromString(VerifyResponse.serializer(), res.bodyAsText())
        val verdict = json.decodeFromString(VerdictPayload.serializer(), Base64.getDecoder().decode(body.payload).decodeToString())
        assertEquals(Outcome.FAIL, verdict.outcome)
        assertEquals(listOf("SOFTWARE_KEYSTORE", "PLAY_UNAVAILABLE"), verdict.reasons.map { it.code })
    }

    @Test fun badInputIsRejected() = app {
        assertEquals(HttpStatusCode.BadRequest, verify("{not json").status)
        assertEquals(HttpStatusCode.BadRequest, verify("""{"challenge": 5}""").status)
        assertEquals(HttpStatusCode.PayloadTooLarge, verify("x".repeat(MAX_BODY + 10)).status)
        assertEquals(HttpStatusCode.Conflict, verify(request("bogus", emptyList())).status)
    }

    @Test fun tooManyRequestsAreLimited() = app(limit = 3) {
        repeat(3) { assertEquals(HttpStatusCode.OK, client.post("/v1/challenge").status) }
        assertEquals(HttpStatusCode.TooManyRequests, client.post("/v1/challenge").status)
    }
}
