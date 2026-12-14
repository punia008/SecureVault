package com.securevault.verifier.attestation

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import java.io.ByteArrayInputStream
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Root keys an attestation chain must end in. In production: only Google's hardware attestation roots.
 * [factoryRoots] are roots under which keys were put into phones at the factory: Google says to keep
 * trusting those chains even after their certificates expire (short-lived RKP certificates still expire).
 */
class TrustedRoots(
    val certificates: List<X509Certificate>,
    private val factoryRoots: List<X509Certificate> = emptyList(),
    /** Development-only roots (for example an emulator's): trusted, but the verdict says so. */
    private val testRoots: List<X509Certificate> = emptyList(),
) {
    private val keys = certificates.map { it.publicKey.encoded }
    private val factoryKeys = factoryRoots.map { it.publicKey.encoded }
    private val testKeys = testRoots.map { it.publicKey.encoded }

    fun isTrusted(key: PublicKey) = keys.any { it.contentEquals(key.encoded) }

    fun isFactoryRoot(key: PublicKey) = factoryKeys.any { it.contentEquals(key.encoded) }

    fun isTestRoot(key: PublicKey) = testKeys.any { it.contentEquals(key.encoded) }

    /** These roots plus [extra] as test roots. */
    fun withTestRoots(extra: List<X509Certificate>) = TrustedRoots(certificates + extra, factoryRoots, testRoots + extra)

    companion object {
        /** The Google roots shipped in resources/roots (listed in index.txt). */
        fun google(): TrustedRoots {
            val loader = TrustedRoots::class.java.classLoader
            val names = loader.getResource("roots/index.txt")!!.readText().lines()
                .map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
            val certs = names.flatMap { fromPem(loader.getResource("roots/$it")!!.readText()).certificates }
            return TrustedRoots(certs, factoryRoots = certs.filter { subjectSerial(it) == FACTORY_ROOT_SERIAL })
        }

        /** Subject SERIALNUMBER of Google's RSA root, the one factory-provisioned keys chain to. */
        const val FACTORY_ROOT_SERIAL = "f92009e853b6b045"

        /** The SERIALNUMBER part of the subject name (Java's own name formats print it as hex). */
        fun subjectSerial(cert: X509Certificate): String? =
            X500Name.getInstance(cert.subjectX500Principal.encoded).getRDNs(BCStyle.SERIALNUMBER)
                .firstOrNull()?.first?.value?.toString()

        fun fromPem(pem: String): TrustedRoots {
            val cf = CertificateFactory.getInstance("X.509")
            @Suppress("UNCHECKED_CAST")
            val certs = cf.generateCertificates(ByteArrayInputStream(pem.toByteArray())) as Collection<X509Certificate>
            return TrustedRoots(certs.toList())
        }
    }
}
