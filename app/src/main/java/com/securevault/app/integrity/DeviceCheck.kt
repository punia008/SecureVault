package com.securevault.app.integrity

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import com.securevault.app.BuildConfig
import com.securevault.app.vault.Vault
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.UUID
import java.util.concurrent.TimeUnit

/**
 * Asks the vault verifier server whether this phone and this copy of the app can be trusted.
 *
 * 1. The server gives a one-time challenge.
 * 2. The phone's secure hardware makes a key bound to that challenge and signs a certificate chain that
 *    says what the hardware sees: bootloader locked?, verified boot?, which app?, security patch.
 * 3. On the Play build, Google Play Integrity adds its own verdict, also bound to the challenge.
 * 4. The server checks it all against Google's roots and returns a signed verdict.
 *
 * The phone can't fake step 2 without breaking its secure hardware, and the answer is checked off the
 * phone, so root hiders that fool on-phone checks don't fool this.
 */
object DeviceCheck {
    private const val TAG = "DeviceCheck"

    /** Server address and verdict key, set at build time (see app/build.gradle.kts). Empty = off. */
    val serverUrl: String get() = BuildConfig.VERIFIER_URL.trimEnd('/')
    val publicKey: String get() = BuildConfig.VERIFIER_PUBLIC_KEY

    val configured: Boolean get() = serverUrl.isNotEmpty() && publicKey.isNotEmpty()

    private val json = "application/json".toMediaType()
    private val http by lazy {
        OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .callTimeout(60, TimeUnit.SECONDS)
            .apply { VerifierPins.pinner(serverUrl, BuildConfig.VERIFIER_PINS)?.let { certificatePinner(it) } }
            .build()
    }

    sealed interface Result {
        data class Done(val verdict: Verdict) : Result
        data class Failed(val message: String) : Result
    }

    suspend fun run(ctx: Context): Result = withContext(Dispatchers.IO) {
        if (!configured) return@withContext Result.Failed("The device check is not set up in this build.")
        val store = VerdictStore(ctx)
        store.lastAttempt = System.currentTimeMillis()
        try {
            val t0 = System.currentTimeMillis()
            val challenge = JSONObject(post("/v1/challenge", "{}")).getString("challenge")
            val raw = Base64.getUrlDecoder().decode(challenge)
            Log.i(TAG, "challenge received")

            // On phones with Remote Key Provisioning, the first attestation key can wait for the phone to
            // fetch keys from Google; that wait can be very long. Stop waiting after a while (the key
            // request itself can't be cancelled; it finishes, and cleans up, on its own).
            val chain = blockingWithin(KEYGEN_TIMEOUT_MS) { attestationChain(raw) }
                ?: return@withContext fail(
                    store,
                    "The phone's secure hardware didn't answer in time. It may still be getting its keys " +
                        "from Google: try again in a few minutes.",
                )
            Log.i(TAG, "attestation chain ready (${chain.size} certificates, ${System.currentTimeMillis() - t0} ms)")
            val (token, playError) = PlayIntegrityClient.token(ctx, requestHashFor(raw))
            Log.i(TAG, "Play Integrity: " + if (token != null) "token" else "none ($playError)")

            val body = JSONObject()
                .put("challenge", challenge)
                .put("packageName", ctx.packageName)
                .put("attestationChain", JSONArray(chain))
                .put("profile", if (Vault.isVaultCopy(ctx)) "vault" else "personal")
                .apply {
                    token?.let { put("playIntegrityToken", it) }
                    playError?.let { put("playIntegrityError", it) }
                }
            val res = JSONObject(post("/v1/verify", body.toString()))
            val payload = res.getString("payload")
            val signature = res.getString("signature")
            val verdict = Verdict.open(payload, signature, publicKey)
                ?: return@withContext Result.Failed("The server's answer has a wrong signature. Someone may be tampering with the connection.")
            if (verdict.challenge != challenge || verdict.packageName != ctx.packageName) {
                return@withContext Result.Failed("The server's answer was for a different check.")
            }
            store.save(payload, signature)
            store.lastError = null
            Log.i(TAG, "Device check: ${verdict.outcome} ${verdict.reasons.joinToString(",") { it.code }}")
            Result.Done(verdict)
        } catch (e: Exception) {
            Log.w(TAG, "Device check failed", e)
            val msg = when (e) {
                is java.net.UnknownHostException, is java.net.ConnectException, is java.net.SocketTimeoutException ->
                    "Could not reach the check server. Check your internet connection."
                is IllegalStateException -> "The check could not finish: ${e.message}."
                else -> "The check could not finish (${e.javaClass.simpleName})."
            }
            store.lastError = msg
            Result.Failed(msg)
        }
    }

    private const val KEYGEN_TIMEOUT_MS = 45_000L

    /**
     * Runs a blocking call that can't be cancelled (Android's keystore) and stops waiting after [ms]:
     * null means "no answer in time". The call itself keeps running on its own thread and finishes,
     * or fails, by itself. Errors thrown in time are passed on.
     */
    internal suspend fun <T> blockingWithin(ms: Long, call: () -> T): T? {
        val pending = CoroutineScope(Dispatchers.IO).async { call() }
        return withTimeoutOrNull(ms) { pending.await() }
    }

    private fun fail(store: VerdictStore, msg: String): Result {
        Log.w(TAG, "Device check failed: $msg")
        store.lastError = msg
        return Result.Failed(msg)
    }

    /** Automatic checks (when the vault opens without a fresh verdict) at most once an hour. */
    fun shouldAutoRun(ctx: Context): Boolean =
        configured && System.currentTimeMillis() - VerdictStore(ctx).lastAttempt > 3600_000L

    /** The Play Integrity request hash the server expects: base64url(SHA-256(challenge)), no padding. */
    fun requestHashFor(raw: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(raw))

    /** A fresh hardware key bound to [challenge]; returns its certificate chain (leaf first, base64 DER). */
    private fun attestationChain(challenge: ByteArray): List<String> {
        val alias = "device_check_" + UUID.randomUUID()
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge)
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply { initialize(spec) }
                .generateKeyPair()
            val chain = ks.getCertificateChain(alias) ?: error("no attestation chain")
            return chain.map { Base64.getEncoder().encodeToString(it.encoded) }
        } finally {
            runCatching { ks.deleteEntry(alias) }
        }
    }

    private fun post(path: String, body: String): String {
        val req = Request.Builder().url(serverUrl + path).post(body.toRequestBody(json)).build()
        http.newCall(req).execute().use { res ->
            val text = res.body.string()
            when (res.code) {
                200 -> return text
                409 -> error("challenge expired")
                429 -> error("too many checks, try again in a minute")
                else -> error("server answered HTTP ${res.code}")
            }
        }
    }
}
