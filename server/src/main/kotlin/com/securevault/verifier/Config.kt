package com.securevault.verifier

import java.util.Base64
import java.util.HexFormat

/**
 * Settings from environment variables (Cloud Run: set them on the service, keys in Secret Manager).
 *
 * | Variable | Meaning |
 * |---|---|
 * | CHALLENGE_KEY | base64, 32+ random bytes; the same on every instance |
 * | SIGNING_KEY / SIGNING_PUBLIC_KEY | EC P-256 key pair (PKCS#8 / X.509, base64). Missing = a temporary key (dev only) |
 * | ALLOWED_PACKAGES | comma list, default the two Secure Vault builds |
 * | ALLOWED_SIGNATURES | comma list of SHA-256 hex digests of the app signing certificates (attestation + Play) |
 * | PLAY_PACKAGES | packages sold on Google Play; default com.securevault.app |
 * | PLAY_INTEGRITY | "on" to decode Play Integrity tokens (needs the Play Integrity API on the Cloud project) |
 * | EXTRA_ROOTS_PEM | extra trusted roots, PEM (tests only: makes the verdict say so) |
 * | PORT | HTTP port, default 8080 (Cloud Run sets it) |
 */
data class Config(
    val challengeKey: ByteArray,
    val signer: Signer,
    val signerIsTemporary: Boolean,
    val allowedPackages: Set<String>,
    val allowedSignatures: List<ByteArray>,
    val playPackages: Set<String>,
    val playIntegrity: Boolean,
    val extraRootsPem: String?,
    val port: Int,
) {
    companion object {
        fun fromEnv(env: Map<String, String> = System.getenv()): Config {
            fun list(name: String, default: String = "") =
                (env[name] ?: default).split(',').map { it.trim() }.filter { it.isNotEmpty() }
            val signingKey = env["SIGNING_KEY"]
            val publicKey = env["SIGNING_PUBLIC_KEY"]
            val signer = if (signingKey != null && publicKey != null) Signer.fromBase64(signingKey, publicKey) else Signer.generate()
            val challengeKey = env["CHALLENGE_KEY"]?.let { Base64.getDecoder().decode(it.trim()) }
                ?: ByteArray(32).also(java.security.SecureRandom()::nextBytes)
            return Config(
                challengeKey = challengeKey,
                signer = signer,
                signerIsTemporary = signingKey == null || publicKey == null,
                allowedPackages = list("ALLOWED_PACKAGES", "com.securevault.app,com.securevault.app.full").toSet(),
                allowedSignatures = list("ALLOWED_SIGNATURES").map { HexFormat.of().parseHex(it.replace(":", "").lowercase()) },
                playPackages = list("PLAY_PACKAGES", "com.securevault.app").toSet(),
                playIntegrity = env["PLAY_INTEGRITY"].equals("on", ignoreCase = true),
                extraRootsPem = env["EXTRA_ROOTS_PEM"]?.takeIf { it.isNotBlank() },
                port = env["PORT"]?.toIntOrNull() ?: 8080,
            )
        }
    }
}
