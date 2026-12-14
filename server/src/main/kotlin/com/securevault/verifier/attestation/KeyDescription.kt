package com.securevault.verifier.attestation

import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set
import org.bouncycastle.asn1.ASN1TaggedObject
import java.security.cert.X509Certificate

/**
 * Android key attestation record: the KeyDescription extension in the leaf certificate of an attestation
 * chain. Only the fields the verifier uses are parsed; everything else is skipped.
 * Schema: https://source.android.com/docs/security/features/keystore/attestation
 */
const val KEY_DESCRIPTION_OID = "1.3.6.1.4.1.11129.2.1.17"

/** Remote Key Provisioning info (CBOR). If present, the attestation record is in the next certificate down. */
const val PROVISIONING_INFO_OID = "1.3.6.1.4.1.11129.2.1.30"

enum class SecurityLevel { SOFTWARE, TRUSTED_ENVIRONMENT, STRONG_BOX }

enum class VerifiedBootState { VERIFIED, SELF_SIGNED, UNVERIFIED, FAILED }

class RootOfTrust(
    val verifiedBootKey: ByteArray,
    val deviceLocked: Boolean,
    val verifiedBootState: VerifiedBootState,
    val verifiedBootHash: ByteArray?,
)

data class PackageInfo(val name: String, val version: Long)

class AttestationApplicationId(val packages: List<PackageInfo>, val signatureDigests: List<ByteArray>)

class AuthorizationList(
    val rootOfTrust: RootOfTrust? = null,
    val osVersion: Int? = null,
    /** YYYYMM, for example 202611. */
    val osPatchLevel: Int? = null,
    /** YYYYMMDD. */
    val vendorPatchLevel: Int? = null,
    /** YYYYMMDD. */
    val bootPatchLevel: Int? = null,
    val applicationId: AttestationApplicationId? = null,
)

class KeyDescription(
    val attestationVersion: Int,
    val attestationSecurityLevel: SecurityLevel,
    val keyMintVersion: Int,
    val keyMintSecurityLevel: SecurityLevel,
    val challenge: ByteArray,
    val softwareEnforced: AuthorizationList,
    val hardwareEnforced: AuthorizationList,
)

class AttestationParseException(message: String, cause: Throwable? = null) : Exception(message, cause)

object KeyDescriptionParser {
    const val TAG_ROOT_OF_TRUST = 704
    const val TAG_OS_VERSION = 705
    const val TAG_OS_PATCH_LEVEL = 706
    const val TAG_ATTESTATION_APPLICATION_ID = 709
    const val TAG_VENDOR_PATCH_LEVEL = 718
    const val TAG_BOOT_PATCH_LEVEL = 719

    /** The record in [cert], or null if the certificate has no attestation extension. */
    fun fromCertificate(cert: X509Certificate): KeyDescription? {
        val ext = cert.getExtensionValue(KEY_DESCRIPTION_OID) ?: return null
        val inner = try {
            ASN1OctetString.getInstance(ext).octets
        } catch (e: Exception) {
            throw AttestationParseException("attestation extension is not an OCTET STRING", e)
        }
        return parse(inner)
    }

    fun parse(der: ByteArray): KeyDescription = try {
        val seq = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(der))
        if (seq.size() < 8) throw AttestationParseException("KeyDescription has ${seq.size()} fields, expected 8")
        KeyDescription(
            attestationVersion = int(seq.getObjectAt(0)),
            attestationSecurityLevel = securityLevel(seq.getObjectAt(1)),
            keyMintVersion = int(seq.getObjectAt(2)),
            keyMintSecurityLevel = securityLevel(seq.getObjectAt(3)),
            challenge = ASN1OctetString.getInstance(seq.getObjectAt(4)).octets,
            // index 5 = uniqueId, not used
            softwareEnforced = authorizationList(seq.getObjectAt(6)),
            hardwareEnforced = authorizationList(seq.getObjectAt(7)),
        )
    } catch (e: AttestationParseException) {
        throw e
    } catch (e: Exception) {
        throw AttestationParseException("malformed KeyDescription: ${e.message}", e)
    }

    private fun authorizationList(obj: ASN1Encodable): AuthorizationList {
        var rootOfTrust: RootOfTrust? = null
        var osVersion: Int? = null
        var osPatch: Int? = null
        var vendorPatch: Int? = null
        var bootPatch: Int? = null
        var appId: AttestationApplicationId? = null
        var lastTag = -1
        for (el in ASN1Sequence.getInstance(obj)) {
            val tagged = el as? ASN1TaggedObject ?: throw AttestationParseException("untagged authorization entry")
            // The schema requires ascending tags; anything else is a hand-made or broken record.
            if (tagged.tagNo <= lastTag) throw AttestationParseException("authorization tags out of order")
            lastTag = tagged.tagNo
            val value = tagged.explicitBaseObject
            when (tagged.tagNo) {
                TAG_ROOT_OF_TRUST -> rootOfTrust = rootOfTrust(value)
                TAG_OS_VERSION -> osVersion = int(value)
                TAG_OS_PATCH_LEVEL -> osPatch = int(value)
                TAG_VENDOR_PATCH_LEVEL -> vendorPatch = int(value)
                TAG_BOOT_PATCH_LEVEL -> bootPatch = int(value)
                TAG_ATTESTATION_APPLICATION_ID -> appId = applicationId(ASN1OctetString.getInstance(value).octets)
            }
        }
        return AuthorizationList(rootOfTrust, osVersion, osPatch, vendorPatch, bootPatch, appId)
    }

    private fun rootOfTrust(obj: ASN1Encodable): RootOfTrust {
        val seq = ASN1Sequence.getInstance(obj)
        if (seq.size() < 3) throw AttestationParseException("RootOfTrust has ${seq.size()} fields")
        val state = ASN1Enumerated.getInstance(seq.getObjectAt(2)).value.toInt()
        return RootOfTrust(
            verifiedBootKey = ASN1OctetString.getInstance(seq.getObjectAt(0)).octets,
            deviceLocked = derBoolean(seq.getObjectAt(1)),
            verifiedBootState = VerifiedBootState.entries.getOrNull(state)
                ?: throw AttestationParseException("unknown verified boot state $state"),
            verifiedBootHash = if (seq.size() > 3) ASN1OctetString.getInstance(seq.getObjectAt(3)).octets else null,
        )
    }

    private fun applicationId(der: ByteArray): AttestationApplicationId {
        val seq = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(der))
        val packages = ASN1Set.getInstance(seq.getObjectAt(0)).map { p ->
            val info = ASN1Sequence.getInstance(p)
            PackageInfo(
                name = String(ASN1OctetString.getInstance(info.getObjectAt(0)).octets, Charsets.UTF_8),
                version = ASN1Integer.getInstance(info.getObjectAt(1)).value.toLong(),
            )
        }
        val digests = ASN1Set.getInstance(seq.getObjectAt(1)).map { ASN1OctetString.getInstance(it).octets }
        return AttestationApplicationId(packages, digests)
    }

    /** DER allows only 0x00 and 0xFF; Google's verifier rejects anything else, and so do we. */
    private fun derBoolean(obj: ASN1Encodable): Boolean {
        val b = ASN1Boolean.getInstance(obj)
        val raw = b.encoded.last().toInt() and 0xFF
        if (raw != 0x00 && raw != 0xFF) throw AttestationParseException("BOOLEAN is not DER-encoded")
        return b.isTrue
    }

    private fun securityLevel(obj: ASN1Encodable): SecurityLevel {
        val v = ASN1Enumerated.getInstance(obj).value.toInt()
        return SecurityLevel.entries.getOrNull(v) ?: throw AttestationParseException("unknown security level $v")
    }

    private fun int(obj: ASN1Encodable): Int = ASN1Integer.getInstance(obj).value.toInt()
}
