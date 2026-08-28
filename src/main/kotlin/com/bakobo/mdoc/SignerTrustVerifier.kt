package com.bakobo.mdoc

import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1ObjectIdentifier
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509CertChainValidationException

/**
 * M4: does the certificate that signature verified under chain to an anchor *we* chose, and is it
 * a document signer at all?
 *
 * This is where M2's careful understatement is finally discharged (`this.i` @omrpvk). Two separate
 * questions are answered, and the codes keep them apart because the remedies differ: path
 * validation asks whether the chain holds together and reaches something we trust, and the
 * certificate profile asks whether the leaf is the kind of certificate ISO says may sign an mdoc.
 * A certificate can pass either and fail the other.
 *
 * The profile constraints come from walt.id's `IsoConstants.kt`, checked 2026-08-28, which enforces
 * them where Multipaz carries them only as comments — the concrete evidence behind @lggyhp's line
 * about where a wallet SDK's obligations end and a relying party's begin.
 */
object SignerTrustVerifier {

    /** ISO 18013-5's extended key usage for a document signer. */
    const val DOCUMENT_SIGNER_EKU = "1.0.18013.5.1.2"

    private const val EKU_EXTENSION_OID = "2.5.29.37"

    /**
     * The critical extensions this repo reads, and therefore the only ones it may accept as
     * critical (@a2se7y, RFC 5280 §4.2).
     *
     * Measured against real material before the rule was written: 21 AAMVA IACAs, the three
     * certificates of that VICAL's own signing chain, and ISO's Annex D document signer between
     * them mark critical nothing outside this set.
     */
    private val UNDERSTOOD_CRITICAL_EXTENSIONS = setOf(
        "2.5.29.15", // keyUsage -- read by the chain validator
        "2.5.29.19", // basicConstraints -- read by the chain validator
        EKU_EXTENSION_OID, // extendedKeyUsage -- read by checkDocumentSignerProfile
    )

    /** Annex B's ceiling on a document signer's lifetime. */
    private val DS_MAX_VALIDITY = kotlin.time.Duration.parse("457d")

    /**
     * Annex B's ceiling on an IACA's lifetime. walt.id quotes the specification's own reason: an
     * IACA may also issue under ISO 18013-3, which allows document signers valid for fifteen years,
     * so nine would be enough for an mDL-only root and twenty is what the text allows.
     *
     * **7305 days, and not `20 * 365`.** Twenty calendar years contains five leap days, so a
     * certificate issued for a genuine twenty years measures 7305 days from any start date. This
     * was 7300 until 2026-08-28, when the real AAMVA trust list was run through these rules and the
     * AAMVA DTS Root CA — the root of the entire US mDL trust service, 2023-03-31 to
     * 2043-03-31 — measured 7305 days and would have been refused. No IACA *in* that list was
     * affected, so the defect would have waited for the first jurisdiction to issue a
     * calendar-twenty-year root and then refused it: the over-strictness @26tgnu says you only ever
     * discover in production. Every fixture we mint ourselves adds a round number of days, so no
     * test we could have written from our own materials would have found it.
     */
    private val IACA_MAX_VALIDITY = kotlin.time.Duration.parse("7305d")

    suspend fun verify(
        auth: IssuerAuth,
        anchors: TrustAnchors,
        at: Instant,
    ): TrustedSigner {
        val supplied = auth.x5Chain.mapIndexed { index, der ->
            try {
                val certificate = X509Cert(ByteString(der))
                certificate.subject
                certificate.ecPublicKey
                certificate
            } catch (e: Throwable) {
                throw if (index == 0) MdocCodes.SIGNER_UNREADABLE() else MdocCodes.CHAIN_UNREADABLE()
            }
        }
        if (supplied.isEmpty()) throw MdocCodes.SIGNER_MISSING()
        val leaf = supplied.first()

        supplied.forEach { checkCriticalExtensions(it) }
        checkDocumentSignerProfile(leaf)

        val top = supplied.last()
        // A chain that already ends at a self-signed certificate reaches an anchor only if that
        // certificate *is* one, byte for byte (@s34u7x). Matching by name alone would let a
        // response supply its own root bearing a trusted authority's distinguished name.
        val selfSigned = top.subject.name == top.issuer.name
        val candidates = if (selfSigned) {
            anchors.certificates.filter { it.encoded == top.encoded }
        } else {
            // Key identifier first, name only as a fallback (@7hthtc). The identifier is what the
            // issuer actually pointed at; the name is what anyone may write down.
            val byIdentifier = top.authorityKeyIdentifier
                ?.let { aki -> anchors.certificates.filter { it.subjectKeyIdentifier.contentEquals(aki) } }
                .orEmpty()
            byIdentifier.ifEmpty {
                anchors.certificates.filter { it.subject.name == top.issuer.name }
            }
        }
        if (candidates.isEmpty()) throw MdocCodes.SIGNER_UNTRUSTED("issuer" to top.issuer.name)

        // Every candidate is tried, not just the first. Distinguished names are not unique -- an
        // authority that rotates its root has two anchors with one name, and picking whichever came
        // first in the list would refuse a valid credential roughly half the time, reporting it as
        // a signature failure.
        var firstFailure: Refusal? = null
        for (anchor in candidates) {
            val path = if (anchor.encoded == top.encoded) supplied else supplied + anchor
            try {
                checkAnchorProfile(anchor)
                X509CertChain(path).validate(at)
                return TrustedSigner(leaf, anchor, path)
            } catch (e: X509CertChainValidationException) {
                if (firstFailure == null) firstFailure = refusalFor(e, at)
            } catch (e: Refusal) {
                if (firstFailure == null) firstFailure = e
            }
        }
        throw firstFailure!!
    }

    /**
     * The two things ISO says about a document signer's certificate that a general X.509 validator
     * has no reason to check.
     *
     * The extension must also be marked **critical** (@zgoa4i). That was deliberately not required
     * until 2026-08-28, when ISO WG10's freely-published second-edition working draft turned out to
     * say so in Annex B's own words — presence M, criticality C — and every real document signer
     * available turned out to agree: ISO's Annex D certificate, OpenWallet Foundation Multipaz's,
     * and AAMVA's VICAL signer all mark it critical.
     */
    private fun checkDocumentSignerProfile(leaf: X509Cert) {
        val ekus = extendedKeyUsages(leaf)
        if (DOCUMENT_SIGNER_EKU !in ekus) {
            throw MdocCodes.SIGNER_NOT_A_DOCUMENT_SIGNER("subject" to leaf.subject.name)
        }
        if (EKU_EXTENSION_OID !in leaf.criticalExtensionOIDs) {
            throw MdocCodes.SIGNER_EKU_NOT_CRITICAL("subject" to leaf.subject.name)
        }
        val lifetime = leaf.validityNotAfter - leaf.validityNotBefore
        if (lifetime > DS_MAX_VALIDITY) {
            throw MdocCodes.SIGNER_LIFETIME_TOO_LONG(
                "subject" to leaf.subject.name,
                "days" to lifetime.inWholeDays,
                "limit" to DS_MAX_VALIDITY.inWholeDays,
            )
        }
    }

    /**
     * RFC 5280 §4.2: a certificate carrying a critical extension the relying party does not
     * understand must be rejected. Applied to every certificate in the path, including the anchor,
     * because an anchor is a certificate we rely on like any other.
     */
    private fun checkCriticalExtensions(certificate: X509Cert) {
        val unknown = certificate.criticalExtensionOIDs - UNDERSTOOD_CRITICAL_EXTENSIONS
        if (unknown.isNotEmpty()) {
            throw MdocCodes.CRITICAL_EXTENSION_UNKNOWN(
                "subject" to certificate.subject.name,
                "oid" to unknown.sorted().joinToString(", "),
            )
        }
    }

    private fun checkAnchorProfile(anchor: X509Cert) {
        checkCriticalExtensions(anchor)
        val lifetime = anchor.validityNotAfter - anchor.validityNotBefore
        if (lifetime > IACA_MAX_VALIDITY) {
            throw MdocCodes.ANCHOR_LIFETIME_TOO_LONG(
                "subject" to anchor.subject.name,
                "days" to lifetime.inWholeDays,
                "limit" to IACA_MAX_VALIDITY.inWholeDays,
            )
        }
    }

    /** Reads `ExtKeyUsageSyntax ::= SEQUENCE OF OBJECT IDENTIFIER` out of the certificate. */
    private fun extendedKeyUsages(certificate: X509Cert): Set<String> {
        val encoded = certificate.getExtensionValue(EKU_EXTENSION_OID) ?: return emptySet()
        val decoded = try {
            ASN1.decode(encoded)
        } catch (e: IllegalArgumentException) {
            return emptySet()
        }
        if (decoded !is ASN1Sequence) return emptySet()
        return decoded.elements.filterIsInstance<ASN1ObjectIdentifier>().map { it.oid }.toSet()
    }

    /**
     * Maps each way a chain can fail to its own code.
     *
     * Multipaz distinguishes eight, and collapsing them into one "the chain is not valid" would
     * throw away exactly the information @evqikj exists to preserve: an expired certificate and a
     * forged signature are not the same news, and only one of them means someone tried something.
     */
    internal fun refusalFor(e: X509CertChainValidationException, at: Instant): Refusal = when (e) {
        is X509CertChainValidationException.Expired ->
            MdocCodes.CHAIN_EXPIRED("at" to at)
        is X509CertChainValidationException.NotYetValid ->
            MdocCodes.CHAIN_NOT_YET_VALID("at" to at)
        is X509CertChainValidationException.Signature ->
            MdocCodes.CHAIN_SIGNATURE_INVALID()
        is X509CertChainValidationException.SubjectIssuerMismatch ->
            MdocCodes.CHAIN_BROKEN()
        is X509CertChainValidationException.KeyUsageMissing ->
            MdocCodes.CHAIN_KEY_USAGE("reason" to "a certificate in the path may not sign certificates")
        is X509CertChainValidationException.BasicConstraintsMissing ->
            MdocCodes.CHAIN_KEY_USAGE("reason" to "a certificate in the path carries no basic constraints")
        is X509CertChainValidationException.BasicConstraintsNotCA ->
            MdocCodes.CHAIN_KEY_USAGE("reason" to "a certificate in the path is not a certificate authority")
        is X509CertChainValidationException.BasicConstraintsPathLength ->
            MdocCodes.CHAIN_KEY_USAGE("reason" to "the path is longer than a certificate in it permits")
    }
}

/**
 * What M4 establishes, and the name says the whole of it: this signer is trusted, by us, because
 * its chain reaches [anchor] — a certificate the caller supplied rather than one the response did.
 */
class TrustedSigner internal constructor(
    val certificate: X509Cert,
    val anchor: X509Cert,
    val path: List<X509Cert>,
)
