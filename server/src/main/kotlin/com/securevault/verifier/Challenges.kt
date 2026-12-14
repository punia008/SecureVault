package com.securevault.verifier

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * One-time challenges with no database: 16 random bytes + expiry time + an HMAC over both. Any server
 * instance with the same [key] can check one. Each is accepted once per instance (replays within its few
 * minutes of life are also useless to an attacker: the attestation key and Play token are bound to it).
 */
class Challenges(
    private val key: ByteArray,
    private val ttlMillis: Long = 5 * 60_000,
    private val clock: () -> Long = System::currentTimeMillis,
) {
    init { require(key.size >= 32) { "challenge key must be at least 32 bytes" } }

    private val random = SecureRandom()
    private val used = ConcurrentHashMap<String, Long>()

    /** A new challenge (URL-safe base64) and when it expires. */
    fun issue(): Pair<String, Long> {
        val expires = clock() + ttlMillis
        val body = ByteBuffer.allocate(BODY).put(ByteArray(16).also(random::nextBytes)).putLong(expires).array()
        return encoder.encodeToString(body + mac(body)) to expires
    }

    /** The challenge's raw bytes if it is ours, unexpired and not used before; null otherwise. Marks it used. */
    fun consume(challenge: String): ByteArray? {
        val raw = try {
            decoder.decode(challenge)
        } catch (e: IllegalArgumentException) {
            return null
        }
        if (raw.size != BODY + MAC) return null
        val body = raw.copyOf(BODY)
        if (!MessageDigest.isEqual(mac(body), raw.copyOfRange(BODY, BODY + MAC))) return null
        val expires = ByteBuffer.wrap(body, 16, 8).long
        val now = clock()
        if (now > expires) return null
        used.entries.removeIf { it.value < now }
        if (used.putIfAbsent(challenge, expires) != null) return null
        return raw
    }

    private fun mac(body: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(body).copyOf(MAC)

    companion object {
        private const val BODY = 24
        private const val MAC = 16
        private val encoder = Base64.getUrlEncoder().withoutPadding()
        private val decoder = Base64.getUrlDecoder()
    }
}
