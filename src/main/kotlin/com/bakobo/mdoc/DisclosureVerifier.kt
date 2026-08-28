package com.bakobo.mdoc

import org.multipaz.cbor.Cbor
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto

/**
 * M3: does every element the holder disclosed match what the issuer committed to, and can we say
 * what we were not shown?
 *
 * This is the heart of selective disclosure, and the mistake it exists to prevent is arithmetic
 * rather than cryptographic. Checking that six disclosed elements have six matching digests is
 * easy and insufficient: a relying party told "six elements verified" will hear "this is the whole
 * credential", and the Annex D mDL attests seventeen. So the result accounts for every element the
 * issuer attested, not only for the ones that arrived (`this.i` @r2p4g3).
 */
object DisclosureVerifier {

    /** The digest algorithms ISO 18013-5 admits for `valueDigests`. */
    private val ALGORITHMS = mapOf(
        "SHA-256" to Algorithm.SHA256,
        "SHA-384" to Algorithm.SHA384,
        "SHA-512" to Algorithm.SHA512,
    )

    suspend fun verify(document: DecodedDocument, mso: Mso): Disclosures {
        val algorithm = ALGORITHMS[mso.digestAlgorithm]
            ?: throw MdocCodes.DIGEST_ALGORITHM_UNSUPPORTED(
                "algorithm" to mso.digestAlgorithm,
                "supported" to ALGORITHMS.keys.joinToString(", "),
            )

        val verified = mutableListOf<VerifiedElement>()
        val disclosedPerNamespace = mutableMapOf<String, Int>()

        for ((namespace, items) in document.issuerSigned.nameSpaces) {
            val commitments = mso.valueDigests[namespace]
                ?: throw MdocCodes.NAMESPACE_UNCOMMITTED("namespace" to namespace)

            val seen = mutableSetOf<Long>()
            for (item in items) {
                // Two disclosed elements claiming one digest identifier is not a parsing curiosity:
                // it is an attempt to have the verifier match one of them and report the other.
                if (!seen.add(item.digestId)) {
                    throw MdocCodes.DUPLICATE_DIGEST_ID(
                        "namespace" to namespace,
                        "digest_id" to item.digestId,
                    )
                }
                val committed = commitments[item.digestId]
                    ?: throw MdocCodes.ELEMENT_UNCOMMITTED(
                        "element" to item.elementIdentifier,
                        "namespace" to namespace,
                    )
                // Over the wrapper, not its content, and over the bytes that arrived rather than a
                // re-encoding of them (@hqkuhi, @zx4iht).
                val actual = Crypto.digest(algorithm, item.encodedBytes)
                if (!actual.contentEquals(committed)) {
                    throw MdocCodes.ELEMENT_DIGEST_MISMATCH(
                        "element" to item.elementIdentifier,
                        "namespace" to namespace,
                    )
                }
                verified += VerifiedElement(
                    namespace,
                    item.digestId,
                    item.elementIdentifier,
                    MdocValue(item.elementValue, Cbor.encode(item.elementValue)),
                )
            }
            disclosedPerNamespace[namespace] = seen.size
        }

        val withheld = mso.valueDigests.mapValues { (namespace, commitments) ->
            commitments.size - (disclosedPerNamespace[namespace] ?: 0)
        }
        return Disclosures(verified, withheld, mso.attestedElementCount)
    }
}

/**
 * What was shown, what was held back, and what the issuer attested — the three numbers that have to
 * agree before anyone quotes one of them.
 */
class Disclosures internal constructor(
    val verified: List<VerifiedElement>,
    /** Per namespace, how many attested elements the holder chose not to reveal. */
    val withheld: Map<String, Int>,
    /** Everything the issuer committed to, disclosed or not. */
    val attestedCount: Int,
) {
    val verifiedCount: Int get() = verified.size
    val withheldCount: Int get() = withheld.values.sum()

    /**
     * Elements the issuer attested that are neither verified nor accounted for as withheld.
     *
     * Zero by construction — a disclosed element with no commitment behind it is refused rather
     * than counted — and reported anyway, because an evidence record that only ever prints a zero
     * is how a reader learns the number is being watched.
     */
    val unaccountedCount: Int get() = attestedCount - verifiedCount - withheldCount

    /** The elements themselves, by namespace and identifier, for a caller that wants the values. */
    fun value(namespace: String, elementIdentifier: String): MdocValue? =
        verified.firstOrNull { it.namespace == namespace && it.identifier == elementIdentifier }?.value
}

class VerifiedElement internal constructor(
    val namespace: String,
    val digestId: Long,
    val identifier: String,
    val value: MdocValue,
)
