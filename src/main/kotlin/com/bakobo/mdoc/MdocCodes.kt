package com.bakobo.mdoc

/**
 * Every refusal this library can produce, declared as literals so a catalog can be extracted by
 * reading the source rather than by running it.
 *
 * One code per check, never a shared "verification failed": `this.i` @evqikj. A relying party that
 * receives a refusal is owed the difference between an expired credential, an untrusted anchor and
 * a tampered digest, because those are three different things to do next.
 */
object MdocCodes {

    // ---------- the door (M1) ----------

    val RESPONSE_MISSING = ErrorCode(
        "e.input.missing.mdoc.response.f",
        title = "You asked me to verify nothing at all.",
        detail = "The response is empty, so there is nothing here to verify.",
        hint = "Send the DeviceResponse bytes the wallet returned.",
    )

    val RESPONSE_TOO_LARGE = ErrorCode(
        "e.input.range.mdoc.size.f",
        title = "The response is larger than I will read.",
        detail = "The response is {actual} bytes and I stop at {limit}.",
        args = listOf("actual", "limit"),
        hint = "A real mdoc is a few tens of kilobytes; a response near this bound is not one.",
    )

    val RESPONSE_TOO_DEEP = ErrorCode(
        "e.input.range.mdoc.depth.f",
        title = "The response nests deeper than I will decode.",
        detail = "The response nests past {limit} levels, and I stop there.",
        args = listOf("limit"),
        hint = "A DeviceResponse nests about ten levels; deeper than this is not a credential.",
    )

    val RESPONSE_NOT_CBOR = ErrorCode(
        "e.input.format.mdoc.cbor.f",
        title = "The response is not well-formed CBOR.",
        detail = "The response could not be read as CBOR at byte {offset}.",
        args = listOf("offset"),
        hint = "Send the raw DeviceResponse bytes, not a base64 or hex rendering of them.",
    )

    val RESPONSE_TRAILING_BYTES = ErrorCode(
        "e.input.format.mdoc.trailing.f",
        title = "The response carries bytes after the document ends.",
        detail = "The document ends at byte {offset}, and {extra} bytes follow it.",
        args = listOf("offset", "extra"),
        hint = "Send exactly one DeviceResponse; trailing bytes are never ignored here.",
    )

    val RESPONSE_DUPLICATE_KEY = ErrorCode(
        "e.input.format.mdoc.dup-key.f",
        title = "A map in the response uses one key twice.",
        detail = "The response declares {declared} map entries but holds {actual} distinct keys.",
        args = listOf("declared", "actual"),
        hint = "A duplicated key means two readers can disagree about what the document says.",
    )

    val RESPONSE_MALFORMED = ErrorCode(
        "e.input.format.mdoc.shape.f",
        title = "The response is CBOR, but it is not a DeviceResponse.",
        detail = "The response is not shaped like a DeviceResponse: {reason}.",
        args = listOf("reason"),
        hint = "Check that what you captured is the DeviceResponse and not the session envelope.",
    )

    val VERSION_UNSUPPORTED = ErrorCode(
        "e.feature.unsupported.mdoc.version.f",
        title = "The response announces a version I don't decode.",
        detail = "The response announces version {version}, and I decode {supported}.",
        args = listOf("version", "supported"),
        hint = "Nothing about the response is wrong; this build simply does not implement it.",
    )

    val NO_DOCUMENTS = ErrorCode(
        "e.input.missing.mdoc.documents.f",
        title = "The response carries no documents.",
        detail = "The response reports success and carries no documents, so nothing was presented.",
        hint = "Check that the request asked for a document the wallet actually holds.",
    )

    val DEVICE_REPORTED_FAILURE = ErrorCode(
        "e.party.mdoc.device-status.f",
        title = "The wallet reported that it could not answer.",
        detail = "The wallet returned status {status} rather than success.",
        args = listOf("status"),
        hint = "This is the wallet's account of the exchange, not a problem with what it sent.",
    )

    val ITEM_ENCODING_UNREPRODUCIBLE = ErrorCode(
        "e.input.format.mdoc.item-encoding.f",
        title = "An element is encoded in a way I cannot reproduce, so I cannot check its digest.",
        detail = "The wrapper around {element} does not re-encode to the bytes in the response.",
        args = listOf("element"),
        hint = "This is a non-preferred CBOR length encoding; the digest is over bytes, so guessing is not available.",
    )

    // ---------- the issuer's signature (M2) ----------

    val SIGNER_MISSING = ErrorCode(
        "e.input.missing.mdoc.signer.f",
        title = "The response carries no certificate to check the issuer's signature against.",
        detail = "The issuerAuth header has no x5chain, so there is no key to verify under.",
        hint = "An mdoc without a document signer certificate cannot be verified by anyone.",
    )

    val SIGNER_UNREADABLE = ErrorCode(
        "e.input.format.mdoc.signer.f",
        title = "The document signer certificate cannot be read.",
        detail = "The first entry of x5chain is not a certificate I can parse.",
        hint = "x5chain carries DER, not PEM, and one certificate per entry.",
    )

    /**
     * Deliberately a level below heti's `e.feature.unsupported.alg.f`, so a handler matching
     * `e.feature.unsupported.alg.` catches both. Not a reuse of that code: its detail template is
     * written for Ed25519 and a code's meaning never changes once shipped. ~3dls
     */
    val ALGORITHM_UNSUPPORTED = ErrorCode(
        "e.feature.unsupported.alg.cose.f",
        title = "The issuer signed with an algorithm I don't verify.",
        detail = "The signature declares COSE algorithm {alg}, and I verify ES256, ES384 and ES512.",
        args = listOf("alg"),
        hint = "Nothing about the credential is wrong; this build does not implement that curve.",
    )

    val ISSUER_SIGNATURE_INVALID = ErrorCode(
        "e.proof.issuer-auth.sig.f",
        title = "The issuer's signature does not verify.",
        detail = "The signature over the security object does not verify under the key in {subject}.",
        args = listOf("subject"),
        hint = "Either the response was altered in transit, or it was not signed by that key.",
    )

    val MSO_MALFORMED = ErrorCode(
        "e.input.format.mdoc.mso.f",
        title = "The signed security object is not shaped like one.",
        detail = "The security object could not be read: {reason}.",
        args = listOf("reason"),
        hint = "The signature verified, so this is the issuer's own output and worth reporting.",
    )

    val DOCTYPE_MISMATCH = ErrorCode(
        "e.proof.issuer-auth.doctype.f",
        title = "The document claims to be a kind the issuer did not attest.",
        detail = "The document says it is {claimed}, and the signed security object attests {attested}.",
        args = listOf("claimed", "attested"),
        hint = "A security object for one document type attached to another proves nothing about it.",
    )

    // ---------- the disclosed elements (M3) ----------

    /**
     * A level below a sibling repo's `e.feature.unsupported.digest.f`, so `e.feature.unsupported.digest.`
     * gathers both. Same reasoning as the algorithm code above: a shipped code's detail template
     * belongs to the condition it was written for. ~3dls
     */
    val DIGEST_ALGORITHM_UNSUPPORTED = ErrorCode(
        "e.feature.unsupported.digest.mdoc.f",
        title = "The issuer committed to its elements with a digest I cannot compute.",
        detail = "The security object names {algorithm}, and I compute {supported}.",
        args = listOf("algorithm", "supported"),
        hint = "Nothing about the credential is wrong; this build does not implement that digest.",
    )

    val DUPLICATE_DIGEST_ID = ErrorCode(
        "e.input.format.mdoc.dup-digest-id.f",
        title = "Two disclosed elements claim the same digest identifier.",
        detail = "Namespace {namespace} discloses digest identifier {digest_id} more than once.",
        args = listOf("namespace", "digest_id"),
        hint = "One commitment cannot stand behind two values, whichever of them a verifier checks.",
    )

    val NAMESPACE_UNCOMMITTED = ErrorCode(
        "e.proof.element.namespace.f",
        title = "The response discloses a namespace the issuer never attested.",
        detail = "The response carries elements in {namespace}, which the security object does not cover.",
        args = listOf("namespace"),
        hint = "Content under an issuer's signature that the issuer did not commit to proves nothing.",
    )

    val ELEMENT_UNCOMMITTED = ErrorCode(
        "e.proof.element.uncommitted.f",
        title = "A disclosed element has no commitment behind it.",
        detail = "The element {element} in {namespace} has no digest in the security object.",
        args = listOf("element", "namespace"),
        hint = "An element the issuer did not commit to is not attested, however it arrived.",
    )

    val ELEMENT_DIGEST_MISMATCH = ErrorCode(
        "e.proof.element.digest.f",
        title = "A disclosed element does not match what the issuer committed to.",
        detail = "The element {element} in {namespace} does not digest to the value the issuer signed.",
        args = listOf("element", "namespace"),
        hint = "Either the value or its salt was altered after the issuer signed the credential.",
    )

    /** Every code above. The suite asserts this is complete, legal, and collision-free. */
    val all: List<ErrorCode> = listOf(
        RESPONSE_MISSING,
        RESPONSE_TOO_LARGE,
        RESPONSE_TOO_DEEP,
        RESPONSE_NOT_CBOR,
        RESPONSE_TRAILING_BYTES,
        RESPONSE_DUPLICATE_KEY,
        RESPONSE_MALFORMED,
        VERSION_UNSUPPORTED,
        NO_DOCUMENTS,
        DEVICE_REPORTED_FAILURE,
        ITEM_ENCODING_UNREPRODUCIBLE,
        SIGNER_MISSING,
        SIGNER_UNREADABLE,
        ALGORITHM_UNSUPPORTED,
        ISSUER_SIGNATURE_INVALID,
        MSO_MALFORMED,
        DOCTYPE_MISMATCH,
        DIGEST_ALGORITHM_UNSUPPORTED,
        DUPLICATE_DIGEST_ID,
        NAMESPACE_UNCOMMITTED,
        ELEMENT_UNCOMMITTED,
        ELEMENT_DIGEST_MISMATCH,
    )
}
