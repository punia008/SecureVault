package com.securevault.verifier

import kotlinx.serialization.Serializable

/** How bad one finding is. The verdict is the worst severity found. */
@Serializable
enum class Severity { INFO, WARN, FAIL }

@Serializable
enum class Outcome { PASS, WARN, FAIL }

/** One finding, with a stable [code] for the app and a plain-language [text] for people. */
@Serializable
data class Reason(val code: String, val severity: Severity, val text: String)

fun outcomeOf(reasons: List<Reason>): Outcome = when {
    reasons.any { it.severity == Severity.FAIL } -> Outcome.FAIL
    reasons.any { it.severity == Severity.WARN } -> Outcome.WARN
    else -> Outcome.PASS
}

/** What the server signs and the app stores. Field names are part of the app contract: only add, never rename. */
@Serializable
data class VerdictPayload(
    val v: Int = 1,
    val outcome: Outcome,
    val reasons: List<Reason>,
    val packageName: String,
    val challenge: String,
    val issuedAt: Long,
    val expiresAt: Long,
    val securityLevel: String? = null,
    val bootState: String? = null,
    val deviceLocked: Boolean? = null,
    val osPatchLevel: Int? = null,
    val playDeviceVerdicts: List<String>? = null,
)
