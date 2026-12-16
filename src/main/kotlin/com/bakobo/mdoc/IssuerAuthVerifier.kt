package com.bakobo.mdoc

import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcSignature
import org.multipaz.crypto.X509Cert
import kotlinx.io.bytestring.ByteString

/**
 * M2: was this signed by whoever holds the key in the certificate the response supplied?
 *
 * That is a smaller claim than it sounds, and the code is careful never to overstate it. It says
 * the response is internally consistent. It does not say the signer is anyone we trust, because
 * the certificate came from the same party as the signature (`this.i` @omrpvk). Chaining that
 * certificate to an anchor we chose is M4's job, and until then the two must not be confused.
 */
object IssuerAuthVerifier {

    /** COSE_Sign1's context string, from RFC 9052 section 4.4. */
    private const val SIGNATURE1 = "Signature1"

    private const val CBOR_TAG_ENCODED = 24L

    /**
     * Algorithms we verify, by their COSE identifier. ES256 is what the ARF's own cryptographic
     * catalogue and every deployed mDL use; the other two are here because refusing a credential
     * for being *stronger* than expected would be an odd verdict to defend.
     */
    private val ALGORITHMS = mapOf(
        -7L to Algorithm.ES256,
        -35L to Algorithm.ES384,
        -36L to Algorithm.ES512,
    )

    /**
     * Verifies `issuerAuth` and returns what it protects.
     *
     * @param document the decoded document, whose `docType` is checked against the MSO's.
     * @return the MSO, which is safe to read only because the signature over it verified first.
     */
    suspend fun verify(document: DecodedDocument): VerifiedIssuerAuth {
        val auth = document.issuerSigned.issuerAuth

        val algorithm = ALGORITHMS[auth.algorithm]
            ?: throw MdocCodes.ALGORITHM_UNSUPPORTED("alg" to (auth.algorithm ?: "none"))
        val certificate = signerCertificate(auth)

        // The bytes COSE_Sign1 actually signs, which are not the payload alone. Getting this
        // structure wrong produces a verifier that rejects every real credential, or -- far worse,
        // if external_aad were ever filled from the input -- one that accepts forgeries.
        val signed = Cbor.encode(
            CborArray(
                mutableListOf(
                    Tstr(SIGNATURE1),
                    Bstr(auth.protectedHeader),
                    Bstr(ByteArray(0)),
                    Bstr(auth.payload),
                ),
                false,
            ),
        )

        val signature = try {
            EcSignature.fromCoseEncoded(auth.signature)
        } catch (e: IllegalArgumentException) {
            throw MdocCodes.ISSUER_SIGNATURE_INVALID("subject" to certificate.subject.name)
        }
        try {
            Crypto.checkSignature(certificate.ecPublicKey, signed, algorithm, signature)
        } catch (e: Throwable) {
            // Multipaz reports a bad signature by throwing, and the exception type is not part of
            // its published contract. Catching broadly here is deliberate: any outcome other than
            // a clean return means the signature did not verify, and a verifier that let an
            // unexpected exception escape as something else would fail open.
            throw MdocCodes.ISSUER_SIGNATURE_INVALID("subject" to certificate.subject.name)
        }

        // Only now is the payload something an attacker could not have chosen freely.
        val mso = readMso(auth.payload)
        if (mso.docType != document.docType) {
            throw MdocCodes.DOCTYPE_MISMATCH(
                "claimed" to document.docType,
                "attested" to mso.docType,
            )
        }
        return VerifiedIssuerAuth(mso, certificate)
    }

    private fun signerCertificate(auth: IssuerAuth): X509Cert {
        val leaf = auth.x5Chain.firstOrNull() ?: throw MdocCodes.SIGNER_MISSING()
        return try {
            val certificate = X509Cert(ByteString(leaf))
            // X509Cert parses lazily, so constructing it proves nothing. Touching the two members
            // the verification actually needs is what forces the DER to be read here, inside the
            // catch, rather than escaping as an IndexOutOfBoundsException from somewhere downstream.
            certificate.ecPublicKey
            certificate.subject
            certificate
        } catch (e: Throwable) {
            throw MdocCodes.SIGNER_UNREADABLE()
        }
    }

    private fun readMso(payload: ByteArray): Mso {
        val outer = CborScan.decodeNested(payload)
            ?: malformed("the signed payload is not CBOR I will decode")
        if (outer !is Tagged) malformed("the signed payload is not a tagged value")
        if (outer.tagNumber != CBOR_TAG_ENCODED) {
            malformed("the signed payload carries tag ${outer.tagNumber} rather than 24")
        }
        val inner = outer.taggedItem
        if (inner !is Bstr) malformed("the signed payload's tagged content is not a byte string")
        val decoded = CborScan.decodeNested(inner.value)
            ?: malformed("the security object is not CBOR I will decode")
        if (decoded !is CborMap) malformed("the security object is not a map")
        val declared = CborScan.scan(inner.value, CborScan.NESTED_MAX_DEPTH).declaredMapEntries
        val actual = CborScan.countMapEntries(decoded)
        if (declared != actual) {
            throw MdocCodes.MSO_DUPLICATE_KEY("declared" to declared, "actual" to actual)
        }

        return Mso(
            version = decoded.tstr("version"),
            digestAlgorithm = decoded.tstr("digestAlgorithm"),
            valueDigests = readValueDigests(decoded.getOrNull("valueDigests")),
            deviceKey = (decoded.getOrNull("deviceKeyInfo") as? CborMap)?.getOrNull("deviceKey"),
            keyAuthorizations = readKeyAuthorizations(
                (decoded.getOrNull("deviceKeyInfo") as? CborMap)?.getOrNull("keyAuthorizations"),
            ),
            docType = decoded.tstr("docType"),
            validity = readValidity(decoded.getOrNull("validityInfo")),
            statusMechanisms = readStatusMechanisms(decoded.getOrNull("status")),
        )
    }

    /** `keyAuthorizations = {? "nameSpaces": [+ NameSpace], ? "dataElements": {...}}`. */
    private fun readKeyAuthorizations(item: DataItem?): KeyAuthorizations? {
        if (item == null) return null
        if (item !is CborMap) malformed("keyAuthorizations is not a map")
        val namespaces = (item.getOrNull("nameSpaces"))?.let { list ->
            if (list !is CborArray) malformed("keyAuthorizations nameSpaces is not an array")
            list.items.map {
                if (it !is Tstr) malformed("a keyAuthorizations namespace is not a text string")
                it.value
            }.toSet()
        }.orEmpty()
        val elements = (item.getOrNull("dataElements"))?.let { map ->
            if (map !is CborMap) malformed("keyAuthorizations dataElements is not a map")
            map.items.entries.associate { (namespace, identifiers) ->
                if (namespace !is Tstr) malformed("a keyAuthorizations dataElements key is not a namespace")
                if (identifiers !is CborArray) {
                    malformed("keyAuthorizations dataElements for ${namespace.value} is not an array")
                }
                namespace.value to identifiers.items.map {
                    if (it !is Tstr) malformed("a keyAuthorizations element identifier is not text")
                    it.value
                }.toSet()
            }
        }.orEmpty()
        return KeyAuthorizations(namespaces, elements)
    }

    private fun readValueDigests(item: DataItem?): Map<String, Map<Long, ByteArray>> {
        if (item !is CborMap) malformed("the security object has no valueDigests map")
        return item.items.entries.associate { (namespace, digests) ->
            if (namespace !is Tstr) malformed("a valueDigests namespace is not a text string")
            if (digests !is CborMap) malformed("valueDigests for ${namespace.value} is not a map")
            namespace.value to digests.items.entries.associate { (id, digest) ->
                val digestId = id.asNumberOrNull()
                    ?: malformed("a digest identifier in ${namespace.value} is not a number")
                if (digest !is Bstr) malformed("a digest in ${namespace.value} is not a byte string")
                digestId to digest.value
            }
        }
    }

    /**
     * Which revocation mechanisms the security object names, without touching any of them.
     *
     * Deliberately tolerant (@mra4yp): `status` arrived with the second edition, so a first-edition
     * verifier that refused a credential for carrying an unfamiliar shape here would be refusing
     * the future. An unreadable one is recorded as unreadable.
     */
    private fun readStatusMechanisms(item: DataItem?): Set<String> {
        if (item == null) return emptySet()
        if (item !is CborMap) return setOf("unreadable")
        return item.items.keys.map { key -> if (key is Tstr) key.value else "unreadable" }.toSet()
    }

    private fun readValidity(item: DataItem?): ValidityInfo {
        if (item !is CborMap) malformed("the security object has no validityInfo")
        return ValidityInfo(
            signed = item.instant("signed"),
            validFrom = item.instant("validFrom"),
            validUntil = item.instant("validUntil"),
            expectedUpdate = item.getOrNull("expectedUpdate")?.let { instantOf(it, "expectedUpdate") },
        )
    }

    private fun malformed(reason: String): Nothing = throw MdocCodes.MSO_MALFORMED("reason" to reason)

    private fun CborMap.tstr(key: String): String {
        val item = getOrNull(key)
        if (item !is Tstr) malformed("the security object's $key is missing or is not text")
        return item.value
    }

    private fun CborMap.instant(key: String): kotlin.time.Instant =
        instantOf(getOrNull(key) ?: malformed("validityInfo has no $key"), key)

    private fun instantOf(item: DataItem, key: String): kotlin.time.Instant = try {
        item.asDateTimeString
    } catch (e: Throwable) {
        malformed("validityInfo's $key is not a date-time string")
    }

    private fun DataItem.asNumberOrNull(): Long? =
        if (this is org.multipaz.cbor.CborInt) asNumber else null
}

/** What M2 establishes: a security object, and the certificate its signature verified under. */
class VerifiedIssuerAuth internal constructor(
    val mso: Mso,
    /**
     * The leaf of the response's own `x5chain`. Named `supplied` rather than `trusted` on purpose:
     * nothing has yet chained it to an anchor of ours (`this.i` @omrpvk).
     */
    val suppliedSignerCertificate: X509Cert,
)
