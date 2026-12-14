package com.securevault.app.integrity

import android.content.Context
import androidx.core.content.edit
import org.json.JSONObject
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * The device check result, as signed by the vault verifier server (server/ in this repo). The app only
 * trusts a verdict whose signature matches the server key built into the app, so nothing between the
 * phone and the server, and no other app, can fake a "passed".
 */
data class Verdict(
    val outcome: Outcome,
    val reasons: List<Reason>,
    val packageName: String,
    val challenge: String,
    val issuedAt: Long,
    val expiresAt: Long,
    val bootState: String?,
    val deviceLocked: Boolean?,
    val securityLevel: String?,
    val osPatchLevel: Int?,
    val playDeviceVerdicts: List<String>,
) {
    enum class Outcome { PASS, WARN, FAIL }

    data class Reason(val code: String, val severity: String, val text: String)

    /** The findings worth showing: warnings and failures first, then notes. */
    val shown: List<Reason>
        get() = reasons.sortedBy { listOf("FAIL", "WARN", "INFO").indexOf(it.severity).let { i -> if (i < 0) 3 else i } }

    fun expired(now: Long = System.currentTimeMillis()) = now > expiresAt

    companion object {
        /**
         * Checks [signatureB64] over the payload bytes with [publicKeyB64] (X.509, EC P-256) and parses it.
         * Null if the signature, the encoding or the JSON is wrong.
         */
        fun open(payloadB64: String, signatureB64: String, publicKeyB64: String): Verdict? = runCatching {
            val bytes = Base64.getDecoder().decode(payloadB64)
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(publicKeyB64)))
            val ok = Signature.getInstance("SHA256withECDSA").run {
                initVerify(key)
                update(bytes)
                verify(Base64.getDecoder().decode(signatureB64))
            }
            if (ok) parse(String(bytes, Charsets.UTF_8)) else null
        }.getOrNull()

        fun parse(json: String): Verdict {
            val o = JSONObject(json)
            val reasons = o.optJSONArray("reasons")
            val play = o.optJSONArray("playDeviceVerdicts")
            return Verdict(
                outcome = Outcome.valueOf(o.getString("outcome")),
                reasons = (0 until (reasons?.length() ?: 0)).map {
                    val r = reasons!!.getJSONObject(it)
                    Reason(r.getString("code"), r.getString("severity"), r.getString("text"))
                },
                packageName = o.getString("packageName"),
                challenge = o.getString("challenge"),
                issuedAt = o.getLong("issuedAt"),
                expiresAt = o.getLong("expiresAt"),
                bootState = o.optString("bootState").ifEmpty { null },
                deviceLocked = if (o.has("deviceLocked")) o.getBoolean("deviceLocked") else null,
                securityLevel = o.optString("securityLevel").ifEmpty { null },
                osPatchLevel = if (o.has("osPatchLevel")) o.getInt("osPatchLevel") else null,
                playDeviceVerdicts = (0 until (play?.length() ?: 0)).map { play!!.getString(it) },
            )
        }
    }
}

/** The last verdict, kept signed: it is re-checked every time it is read. */
class VerdictStore(ctx: Context, private val publicKey: String = DeviceCheck.publicKey) {
    private val prefs = ctx.getSharedPreferences("device_check", Context.MODE_PRIVATE)

    fun save(payload: String, signature: String) = prefs.edit { putString("payload", payload).putString("signature", signature) }

    fun load(): Verdict? {
        val p = prefs.getString("payload", null) ?: return null
        val s = prefs.getString("signature", null) ?: return null
        return Verdict.open(p, s, publicKey)
    }

    var lastAttempt: Long
        get() = prefs.getLong("attempt", 0)
        set(v) = prefs.edit { putLong("attempt", v) }

    var lastError: String?
        get() = prefs.getString("error", null)
        set(v) = prefs.edit { putString("error", v) }
}
