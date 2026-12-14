package com.securevault.verifier

import com.securevault.verifier.playintegrity.PlayIntegrityEvaluator
import com.securevault.verifier.playintegrity.PlayPolicy
import com.securevault.verifier.playintegrity.requestHashFor
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PlayIntegrityTest {
    private val raw = ByteArray(40) { 5 }
    private val now = 1_800_000_000_000L
    private val pkg = "com.securevault.app"
    private val digest = ByteArray(32) { 1 }
    private val evaluator = PlayIntegrityEvaluator(PlayPolicy(setOf(pkg), listOf(digest))) { now }

    private fun verdict(
        hash: String = requestHashFor(raw),
        packageName: String = pkg,
        time: Long = now - 2_000,
        device: String = "\"MEETS_DEVICE_INTEGRITY\"",
        app: String = "PLAY_RECOGNIZED",
        cert: ByteArray = digest,
        licensing: String = "LICENSED",
        env: String = "",
    ): JsonObject = Json.parseToJsonElement(
        """
        {
          "requestDetails": {"requestPackageName": "$packageName", "timestampMillis": "$time", "requestHash": "$hash"},
          "appIntegrity": {"appRecognitionVerdict": "$app", "packageName": "$packageName",
            "certificateSha256Digest": ["${Base64.getUrlEncoder().withoutPadding().encodeToString(cert)}"], "versionCode": "2"},
          "deviceIntegrity": {"deviceRecognitionVerdict": [$device]},
          "accountDetails": {"appLicensingVerdict": "$licensing"}
          $env
        }
        """.trimIndent(),
    ).jsonObject

    private fun codes(v: JsonObject, p: String = pkg) = evaluator.evaluate(v, raw, p).reasons.map { it.code }

    @Test fun genuineDeviceAndAppPass() {
        assertEquals(emptyList(), codes(verdict()))
        assertEquals(listOf("PLAY_STRONG"), codes(verdict(device = "\"MEETS_BASIC_INTEGRITY\",\"MEETS_DEVICE_INTEGRITY\",\"MEETS_STRONG_INTEGRITY\"")))
    }

    @Test fun tokenForAnotherCheckFails() {
        assertEquals(listOf("PLAY_HASH_MISMATCH"), codes(verdict(hash = requestHashFor(ByteArray(40)))))
    }

    @Test fun oldTokenFails() {
        assertEquals(listOf("PLAY_TOKEN_STALE"), codes(verdict(time = now - 11 * 60_000)))
    }

    @Test fun deviceLevels() {
        assertEquals(listOf("PLAY_BASIC_ONLY"), codes(verdict(device = "\"MEETS_BASIC_INTEGRITY\"")))
        assertEquals(listOf("PLAY_DEVICE_FAILS"), codes(verdict(device = "")))
        assertEquals(Outcome.FAIL, outcomeOf(evaluator.evaluate(verdict(device = ""), raw, pkg).reasons))
    }

    @Test fun modifiedAppFails() {
        assertEquals(listOf("PLAY_APP_UNRECOGNIZED"), codes(verdict(app = "UNRECOGNIZED_VERSION")))
        assertEquals(listOf("PLAY_APP_SIGNATURE_MISMATCH"), codes(verdict(cert = ByteArray(32))))
        assertEquals(listOf("PLAY_UNLICENSED"), codes(verdict(licensing = "UNLICENSED")))
    }

    @Test fun websiteBuildSkipsPlayAppChecks() {
        val full = "com.securevault.app.full"
        val v = verdict(packageName = full, app = "UNEVALUATED", licensing = "UNEVALUATED")
        assertEquals(emptyList(), codes(v, full))
    }

    @Test fun testResponsesAreFlagged() {
        assertEquals(listOf("PLAY_TEST_RESPONSE"), codes(verdict(env = ""","testingDetails": {"isTestingResponse": true}""")))
    }

    @Test fun screenRiskWordingInsideTheVault() {
        val env = """, "environmentDetails": {"appAccessRiskVerdict": {"appsDetected": ["UNKNOWN_CAPTURING"]}}"""
        val text = evaluator.evaluate(verdict(env = env), raw, pkg, inWorkProfile = true).reasons.single().text
        assertTrue(text.contains("outside the vault"), text)
    }

    @Test fun riskyEnvironmentWarns() {
        val env = """, "environmentDetails": {"playProtectVerdict": "HIGH_RISK",
            "appAccessRiskVerdict": {"appsDetected": ["KNOWN_INSTALLED", "UNKNOWN_INSTALLED", "UNKNOWN_CAPTURING"]}}"""
        val r = codes(verdict(env = env))
        assertEquals(listOf("PLAY_PROTECT_RISK", "PLAY_SCREEN_RISK"), r)
        assertTrue(codes(verdict(env = """, "environmentDetails": {"appAccessRiskVerdict": {"appsDetected": ["UNKNOWN_INSTALLED"]}}""")).isEmpty())
    }
}

class RequestHashContractTest {
    @Test fun sameValueAsTheApp() {
        // The app's VerdictTest checks the same constant.
        assertEquals("X6pO7DYRVWgSwtdLQ3yMSa3T-RDxAGPYAUQffXXNXjs", requestHashFor(ByteArray(40) { it.toByte() }))
    }
}
