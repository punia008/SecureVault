package com.securevault.app.integrity

import okhttp3.CertificatePinner

/**
 * Certificate pinning for the device check server: only Google's own certificate authorities may vouch
 * for it, so a certificate from any other authority (a hacked one, or one a network installed) is refused.
 * The verdict is also signed by the server's own key; pinning is a second lock on the connection.
 *
 * Cloud Run ("*.run.app") pins are built in. For your own domain, set the hashes with the build flag
 * verifierPins (comma-separated "sha256/..." values) or leave it empty (then only system CAs are checked).
 */
object VerifierPins {
    /** Key hashes of Google Trust Services roots (GTS Root R1-R4) and the GlobalSign root that signs R1. */
    val GOOGLE = listOf(
        "sha256/hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=", // GTS Root R1
        "sha256/Vfd95BwDeSQo+NUYxVEEIlvkOlWY2SalKK1lPhzOx78=", // GTS Root R2
        "sha256/QXnt2YHvdHR3tJYmQIr0Paosp6t/nggsEGD4QJZ3Q0g=", // GTS Root R3
        "sha256/mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=", // GTS Root R4
        "sha256/K87oWBWM9UZfyddvDfoxL+8lpNyoUB2ptGtn0fv6G2Q=", // GlobalSign Root CA
    )

    /** The pins for [url]'s host: the build flag's, or Google's for Cloud Run, or none. */
    fun pinsFor(url: String, configured: String): Pair<String, List<String>>? {
        val host = runCatching { java.net.URI(url).host }.getOrNull()?.lowercase() ?: return null
        val own = configured.split(',').map { it.trim() }.filter { it.startsWith("sha256/") }
        return when {
            own.isNotEmpty() -> host to own
            host.endsWith(".run.app") -> host to GOOGLE
            else -> null
        }
    }

    fun pinner(url: String, configured: String): CertificatePinner? {
        val (host, pins) = pinsFor(url, configured) ?: return null
        return CertificatePinner.Builder().add(host, *pins.toTypedArray()).build()
    }
}
