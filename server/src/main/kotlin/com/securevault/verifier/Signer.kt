package com.securevault.verifier

import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * Signs verdicts with ECDSA P-256 (SHA256withECDSA). The app has the public key built in, so a verdict
 * can't be faked on the phone or by anyone between the phone and the server.
 */
class Signer(private val privateKey: PrivateKey, val publicKey: PublicKey) {
    fun sign(data: ByteArray): String =
        Base64.getEncoder().encodeToString(Signature.getInstance(ALG).run { initSign(privateKey); update(data); sign() })

    /** The private key as PKCS#8, base64 (for `keygen` only). */
    val privateKeyBase64: String get() = Base64.getEncoder().encodeToString(privateKey.encoded)

    /** The public key for the app: X.509 SubjectPublicKeyInfo, base64. */
    val publicKeyBase64: String get() = Base64.getEncoder().encodeToString(publicKey.encoded)

    companion object {
        const val ALG = "SHA256withECDSA"

        fun generate(): Signer {
            val kp: KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
            return Signer(kp.private, kp.public)
        }

        /** From a PKCS#8 private key (base64) and its X.509 public key (base64). */
        fun fromBase64(pkcs8: String, spki: String): Signer {
            val kf = KeyFactory.getInstance("EC")
            val priv = kf.generatePrivate(PKCS8EncodedKeySpec(Base64.getDecoder().decode(pkcs8.trim())))
            val pub = kf.generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(spki.trim())))
            require(priv is ECPrivateKey) { "signing key must be an EC key" }
            val test = "check".toByteArray()
            val sig = Signature.getInstance(ALG).run { initSign(priv); update(test); sign() }
            require(Signature.getInstance(ALG).run { initVerify(pub); update(test); verify(sig) }) {
                "the signing key and public key don't match"
            }
            return Signer(priv, pub)
        }

        fun verify(publicKeyBase64: String, data: ByteArray, signatureBase64: String): Boolean = try {
            val pub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(publicKeyBase64)))
            Signature.getInstance(ALG).run { initVerify(pub); update(data); verify(Base64.getDecoder().decode(signatureBase64)) }
        } catch (e: Exception) {
            false
        }
    }
}
