package com.securevault.verifier

import com.securevault.verifier.attestation.KEY_DESCRIPTION_OID
import com.securevault.verifier.attestation.PROVISIONING_INFO_OID
import com.securevault.verifier.attestation.TrustedRoots
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Date
import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

/** Builds attestation chains like a phone would, signed by a test root instead of Google's. */
object TestChains {
    val PACKAGE = "com.securevault.app"
    val APP_CERT_DIGEST: ByteArray = MessageDigest.getInstance("SHA-256").digest("developer cert".toByteArray())

    private fun ecKeys(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    val rootKeys = ecKeys()
    val root: X509Certificate = cert("CN=Test Root", rootKeys, "CN=Test Root", rootKeys, serial = 1, ca = true)
    val roots = TrustedRoots(listOf(root))
    /** The same root, treated like Google's RSA root (factory keys stay trusted after expiry). */
    val factoryRoots = TrustedRoots(listOf(root), factoryRoots = listOf(root))
    private val intermediateKeys = ecKeys()
    val intermediate: X509Certificate =
        cert("CN=Test Intermediate", intermediateKeys, "CN=Test Root", rootKeys, serial = 2, ca = true)
    val expiredIntermediate: X509Certificate = cert(
        "CN=Test Intermediate", intermediateKeys, "CN=Test Root", rootKeys, serial = 3, ca = true,
        notBefore = Instant.now().minusSeconds(3600 * 24 * 800), notAfter = Instant.now().minusSeconds(3600 * 24 * 30),
    )

    data class Options(
        val challenge: ByteArray,
        val securityLevel: Int = 1, // TrustedEnvironment
        val deviceLocked: Boolean = true,
        val bootState: Int = 0, // Verified
        val packageName: String = PACKAGE,
        val signatureDigest: ByteArray = APP_CERT_DIGEST,
        val osPatchLevel: Int? = 202611,
        val includeExtension: Boolean = true,
        val includeRootOfTrust: Boolean = true,
        val notAfter: Instant = Instant.now().plusSeconds(3600 * 24 * 365),
        val leafSerial: Long = 100,
        val expiredIntermediate: Boolean = false,
        /** Mark the intermediate as RKP-issued (provisioning-info extension). */
        val provisioningInfo: Boolean = false,
        /** An extra certificate below the real one, signed with the attested key, with its own record. */
        val forgedBelow: Options? = null,
    )

    /** leaf, intermediate, root, all DER (plus a forged certificate first if asked). */
    fun chain(o: Options): List<ByteArray> {
        val leafKeys = ecKeys()
        val ext = if (o.includeExtension) keyDescription(o) else null
        val leaf = cert(
            "CN=Android Keystore Key", leafKeys, "CN=Test Intermediate", intermediateKeys,
            serial = o.leafSerial, ext = ext, notAfter = o.notAfter,
        )
        val mid = when {
            o.provisioningInfo -> cert(
                "CN=Test Intermediate", intermediateKeys, "CN=Test Root", rootKeys, serial = 4, ca = true,
                provisioningInfo = true,
            )
            o.expiredIntermediate -> expiredIntermediate
            else -> intermediate
        }
        val out = listOf(leaf.encoded, mid.encoded, root.encoded)
        val forged = o.forgedBelow ?: return out
        val fake = cert("CN=Forged", ecKeys(), "CN=Android Keystore Key", leafKeys, serial = 101, ext = keyDescription(forged))
        return listOf(fake.encoded) + out
    }

    fun keyDescription(o: Options): ByteArray {
        fun tagged(tag: Int, v: ASN1Encodable) = DERTaggedObject(true, tag, v)
        val appId = DERSequence(
            arrayOf(
                DERSet(DERSequence(arrayOf(DEROctetString(o.packageName.toByteArray()), ASN1Integer(2L)))),
                DERSet(DEROctetString(o.signatureDigest)),
            ),
        )
        val software = ASN1EncodableVector().apply {
            add(tagged(709, DEROctetString(appId.encoded)))
        }
        val hardware = ASN1EncodableVector().apply {
            if (o.includeRootOfTrust) {
                add(
                    tagged(
                        704,
                        DERSequence(
                            arrayOf(
                                DEROctetString(ByteArray(32) { 7 }),
                                ASN1Boolean.getInstance(o.deviceLocked),
                                ASN1Enumerated(o.bootState),
                                DEROctetString(ByteArray(32) { 9 }),
                            ),
                        ),
                    ),
                )
            }
            add(tagged(705, ASN1Integer(160000L)))
            o.osPatchLevel?.let { add(tagged(706, ASN1Integer(it.toLong()))) }
            add(tagged(718, ASN1Integer(20261105L)))
        }
        return DERSequence(
            arrayOf(
                ASN1Integer(400L), ASN1Enumerated(o.securityLevel), ASN1Integer(400L), ASN1Enumerated(o.securityLevel),
                DEROctetString(o.challenge), DEROctetString(ByteArray(0)), DERSequence(software), DERSequence(hardware),
            ),
        ).encoded
    }

    fun cert(
        subject: String, subjectKeys: KeyPair, issuer: String, issuerKeys: KeyPair, serial: Long,
        ca: Boolean = false, ext: ByteArray? = null, notAfter: Instant = Instant.now().plusSeconds(3600 * 24 * 3650),
        notBefore: Instant = Instant.now().minusSeconds(3600), provisioningInfo: Boolean = false,
    ): X509Certificate {
        val b = JcaX509v3CertificateBuilder(
            X500Name(issuer), BigInteger.valueOf(serial), Date.from(notBefore),
            Date.from(notAfter), X500Name(subject), subjectKeys.public,
        )
        if (provisioningInfo) {
            b.addExtension(ASN1ObjectIdentifier(PROVISIONING_INFO_OID), false, DEROctetString(byteArrayOf(0xA0.toByte())))
        }
        if (ca) b.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true, org.bouncycastle.asn1.x509.BasicConstraints(true))
        if (ext != null) b.addExtension(ASN1ObjectIdentifier(KEY_DESCRIPTION_OID), false, ext)
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(issuerKeys.private)
        return JcaX509CertificateConverter().getCertificate(b.build(signer))
    }
}