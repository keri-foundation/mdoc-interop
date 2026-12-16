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
     * written for Ed25519 and a code's meaning never changes once shipped. See bakobo/errors tick 5pyt.
     */
    val ALGORITHM_UNSUPPORTED = ErrorCode(
        "e.feature.unsupported.alg.cose.f",
        title = "The issuer signed with an algorithm I don't verify.",
        detail = "The signature declares COSE algorithm {alg}, and I verify ES256, ES384 and ES512.",
        args = listOf("alg"),
        hint = "Nothing about the credential is wrong; this build does not implement that curve.",
    )

    val UNPROTECTED_ALGORITHM = ErrorCode(
        "e.input.format.mdoc.cose-unprotected-alg.f",
        title = "The issuer put an algorithm in a COSE header that is not signed.",
        detail = "The unprotected header declares an algorithm, so the signature's algorithm is ambiguous.",
        hint = "Declare the algorithm only in the protected header.",
    )

    val CONFLICTING_CHAIN = ErrorCode(
        "e.input.format.mdoc.cose-conflicting-chain.f",
        title = "The COSE headers disagree about the issuer's certificate chain.",
        detail = "The protected and unprotected headers carry different x5chain certificates.",
        hint = "Supply one chain, or identical chains in both locations.",
    )

    val COSE_HEADER_DUPLICATE_KEY = ErrorCode(
        "e.input.format.mdoc.cose-dup-key.f",
        title = "The protected COSE header repeats a map key.",
        detail = "The protected header declares {declared} map entries but decodes to {actual} distinct entries.",
        args = listOf("declared", "actual"),
        hint = "A repeated algorithm or certificate-chain label can make two verifiers choose different inputs.",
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

    val MSO_DUPLICATE_KEY = ErrorCode(
        "e.input.format.mdoc.mso.dup-key.f",
        title = "The signed security object repeats a map key.",
        detail = "The security object declares {declared} map entries but decodes to {actual} distinct entries.",
        args = listOf("declared", "actual"),
        hint = "A duplicate digest identifier could make two readers disagree about what the issuer attested.",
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
     * belongs to the condition it was written for. See bakobo/errors tick 5pyt.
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

    // ---------- the trust anchors, and the chain to them (M4) ----------

    val NO_TRUST_ANCHORS = ErrorCode(
        "e.self.config.anchors.f",
        title = "I was given no trust anchors, so I could not have trusted anything.",
        detail = "No IACA certificates were supplied, so every signer would be refused.",
        hint = "An empty anchor set and a deliberate refusal are the same verdict for opposite reasons.",
    )

    val TOO_MANY_TRUST_ANCHORS = ErrorCode(
        "e.input.range.mdoc.anchors.f",
        title = "More trust anchors were supplied than I will read.",
        detail = "The anchor set holds {actual} certificates and I stop at {limit}.",
        args = listOf("actual", "limit"),
        hint = "A real jurisdiction list is dozens of certificates, not thousands.",
    )

    val TRUST_ANCHOR_TOO_LARGE = ErrorCode(
        "e.input.range.mdoc.anchor-size.f",
        title = "A trust anchor is larger than a certificate should be.",
        detail = "The anchor at position {index} is longer than {limit} bytes.",
        args = listOf("index", "limit"),
        hint = "A DER certificate is one to two kilobytes.",
    )

    val TRUST_ANCHOR_UNREADABLE = ErrorCode(
        "e.input.format.mdoc.anchor.f",
        title = "A trust anchor cannot be read as a certificate.",
        detail = "The anchor at position {index} is not DER I can parse.",
        args = listOf("index"),
        hint = "Anchors are DER, not PEM; strip the armour before supplying them.",
    )

    val CHAIN_UNREADABLE = ErrorCode(
        "e.input.format.mdoc.chain.f",
        title = "A certificate above the document signer cannot be read.",
        detail = "An entry in x5chain past the first is not a certificate I can parse.",
        hint = "Every entry in x5chain is one DER certificate.",
    )

    val SIGNER_UNTRUSTED = ErrorCode(
        "e.party.signer.untrusted.f",
        title = "The signer's chain does not reach any anchor I was given.",
        detail = "The chain ends at a certificate issued by {issuer}, which is not among my anchors.",
        args = listOf("issuer"),
        hint = "The signature is fine; this is a decision about whose signatures count.",
    )

    val SIGNER_NOT_A_DOCUMENT_SIGNER = ErrorCode(
        "e.rule.mdoc.signer.eku.f",
        title = "The signing certificate is not marked as a document signer.",
        detail = "The certificate {subject} does not carry the extended key usage 1.0.18013.5.1.2.",
        args = listOf("subject"),
        hint = "A certificate that may sign anything is not a certificate that may sign an mdoc.",
    )

    val SIGNER_EKU_NOT_CRITICAL = ErrorCode(
        "e.rule.mdoc.signer.eku-critical.f",
        title = "The signing certificate does not mark its document-signer marking as critical.",
        detail = "The certificate {subject} carries the document-signer extended key usage without marking it critical.",
        args = listOf("subject"),
        hint = "A marking a relying party may ignore is not a marking that constrains what the key may sign.",
    )

    val SIGNER_LIFETIME_TOO_LONG = ErrorCode(
        "e.rule.mdoc.signer.validity.f",
        title = "The signing certificate is valid for longer than a document signer may be.",
        detail = "The certificate {subject} is valid for {days} days, and the ceiling is {limit}.",
        args = listOf("subject", "days", "limit"),
        hint = "A short-lived signer is how a compromise stops mattering; this one is not short-lived.",
    )

    val ANCHOR_LIFETIME_TOO_LONG = ErrorCode(
        "e.rule.mdoc.anchor.validity.f",
        title = "A trust anchor is valid for longer than an issuing authority may be.",
        detail = "The anchor {subject} is valid for {days} days, and the ceiling is {limit}.",
        args = listOf("subject", "days", "limit"),
        hint = "This is a property of the anchor you supplied, not of the credential.",
    )

    val CRITICAL_EXTENSION_UNKNOWN = ErrorCode(
        "e.rule.mdoc.cert.critical-ext.f",
        title = "A certificate marks critical an extension I do not understand.",
        detail = "The certificate {subject} marks {oid} critical, and I do not read it.",
        args = listOf("subject", "oid"),
        hint = "A critical extension is one its issuer says you must understand to use the certificate.",
    )

    val CHAIN_EXPIRED = ErrorCode(
        "e.proof.chain.expired.f",
        title = "A certificate in the signer's chain had expired.",
        detail = "At {at}, a certificate in the path was past its validity window.",
        args = listOf("at"),
        hint = "If you meant to judge this against a different moment, say which.",
    )

    val CHAIN_NOT_YET_VALID = ErrorCode(
        "e.proof.chain.not-yet-valid.f",
        title = "A certificate in the signer's chain was not yet valid.",
        detail = "At {at}, a certificate in the path had not begun its validity window.",
        args = listOf("at"),
        hint = "If you meant to judge this against a different moment, say which.",
    )

    val CHAIN_SIGNATURE_INVALID = ErrorCode(
        "e.proof.chain.sig.f",
        title = "A certificate in the signer's chain was not signed by the one above it.",
        detail = "A signature in the certificate path does not verify.",
        hint = "This is not a configuration problem; something in the path was forged or corrupted.",
    )

    val CHAIN_BROKEN = ErrorCode(
        "e.proof.chain.name.f",
        title = "The signer's chain does not link up.",
        detail = "A certificate in the path names an issuer that the next certificate is not.",
        hint = "The certificates supplied may be in the wrong order, or one may be missing.",
    )

    val CHAIN_KEY_USAGE = ErrorCode(
        "e.proof.chain.authority.f",
        title = "A certificate in the signer's chain was not entitled to issue the one below it.",
        detail = "The path is not valid: {reason}.",
        args = listOf("reason"),
        hint = "A certificate that is not a certificate authority cannot vouch for another.",
    )

    // ---------- the moment it was judged against (M5) ----------

    /**
     * Expiry is the artifact's condition rather than a verification failure -- the signature still
     * verifies, the digests still match, and nothing was forged. Same reasoning `error-codes.md`
     * gives for putting registry revocation under `state` rather than `proof`.
     */
    val CREDENTIAL_EXPIRED = ErrorCode(
        "e.state.expired.mdoc.f",
        title = "The credential had expired at the moment you asked about.",
        detail = "The credential was valid until {until}, and you asked about {at}.",
        args = listOf("until", "at"),
        hint = "Nothing is wrong with the credential; it is simply no longer in force.",
    )

    val CREDENTIAL_NOT_YET_VALID = ErrorCode(
        "e.state.not-yet-valid.mdoc.f",
        title = "The credential was not yet in force at the moment you asked about.",
        detail = "The credential is valid from {from}, and you asked about {at}.",
        args = listOf("from", "at"),
        hint = "Check the moment you asked about before checking the credential.",
    )

    val SIGNED_OUTSIDE_CERTIFICATE = ErrorCode(
        "e.proof.mso.signed-at.f",
        title = "The issuer signed at a moment its certificate did not cover.",
        detail = "The security object says it was signed at {signed}, outside the window of {subject}.",
        args = listOf("signed", "subject"),
        hint = "Either the signing time was back-dated, or the key signed after its certificate lapsed.",
    )

    // ---------- the device that presented it (M6) ----------

    val DEVICE_AUTH_MISSING = ErrorCode(
        "e.input.missing.mdoc.device-auth.f",
        title = "The response carries no device authentication.",
        detail = "The document has no deviceSigned structure, so nothing binds it to a holder.",
        hint = "Without this the response is an issuer-signed blob anyone holding a copy could replay.",
    )

    val DEVICE_AUTH_MALFORMED = ErrorCode(
        "e.input.format.mdoc.device-auth.f",
        title = "The device authentication structure is not shaped like one.",
        detail = "The device authentication could not be read: {reason}.",
        args = listOf("reason"),
        hint = "Both deviceMac and deviceSignature are four-element COSE structures.",
    )

    val DEVICE_KEY_MISSING = ErrorCode(
        "e.input.missing.mdoc.device-key.f",
        title = "The issuer did not commit to a device key.",
        detail = "The security object carries no deviceKey, so device authentication cannot be checked.",
        hint = "The device key is the issuer's statement about which device may present this.",
    )

    val DEVICE_KEY_UNREADABLE = ErrorCode(
        "e.input.format.mdoc.device-key.f",
        title = "The device key in the security object cannot be read.",
        detail = "The deviceKey is not a COSE key I can parse.",
        hint = "The signature over the security object verified, so this is the issuer's own output.",
    )

    val READER_KEY_MISSING = ErrorCode(
        "e.input.missing.mdoc.reader-key.f",
        title = "This response uses the MAC path, and I was given no reader key.",
        detail = "The device authenticated with a MAC, whose key only the reader's ephemeral key can derive.",
        hint = "Supply the ephemeral private key from the session this response was captured in.",
    )

    val DEVICE_MAC_INVALID = ErrorCode(
        "e.proof.device-auth.mac.f",
        title = "The device's MAC does not verify.",
        detail = "The device authentication MAC does not match this document in this session.",
        hint = "A response captured from one session cannot be replayed into another; this is that check.",
    )

    val DEVICE_SIGNATURE_INVALID = ErrorCode(
        "e.proof.device-auth.sig.f",
        title = "The device's signature does not verify.",
        detail = "The device authentication signature does not verify under the key the issuer committed to.",
        hint = "Either the response was altered, or it was not signed by the device the issuer named.",
    )

    val DEVICE_NAMESPACES_MALFORMED = ErrorCode(
        "e.input.format.mdoc.device-namespaces.f",
        title = "The device-signed elements are not shaped like elements.",
        detail = "The device-signed namespaces could not be read: {reason}.",
        args = listOf("reason"),
        hint = "These are covered by the device's signature, so this is the device's own output.",
    )

    val DEVICE_UNSCOPED = ErrorCode(
        "e.proof.device-signed.unscoped.f",
        title = "The device asserted elements its issuer never authorized it to assert.",
        detail = "The device signed {count} elements, and the security object sets no key authorizations at all.",
        args = listOf("count"),
        hint = "A scope the issuer never set is not a permissive scope.",
    )

    val DEVICE_UNAUTHORIZED = ErrorCode(
        "e.proof.device-signed.unauthorized.f",
        title = "The device asserted an element outside what its key was scoped to.",
        detail = "The device signed {element} in {namespace}, which its key authorizations do not cover.",
        args = listOf("element", "namespace"),
        hint = "The device is who it says; the issuer did not let that key speak for this.",
    )

    val TRANSCRIPT_MISSING = ErrorCode(
        "e.input.missing.mdoc.transcript.f",
        title = "I was given no session transcript.",
        detail = "Device authentication is a statement about a session, and no session was supplied.",
        hint = "The transcript is what stops a captured response being replayed elsewhere.",
    )

    val TRANSCRIPT_TOO_LARGE = ErrorCode(
        "e.input.range.mdoc.transcript.f",
        title = "The session transcript is larger than I will read.",
        detail = "The transcript is {actual} bytes and I stop at {limit}.",
        args = listOf("actual", "limit"),
        hint = "A real session transcript is a few hundred bytes.",
    )

    val TRANSCRIPT_MALFORMED = ErrorCode(
        "e.input.format.mdoc.transcript.f",
        title = "The session transcript is not shaped like one.",
        detail = "The transcript could not be read: {reason}.",
        args = listOf("reason"),
        hint = "Supply SessionTranscriptBytes, the tagged form, not the bare SessionTranscript.",
    )

    // ---------- the whole sequence (M7) ----------

    val MULTIPLE_DOCUMENTS = ErrorCode(
        "e.feature.unsupported.mdoc.multi-doc.f",
        title = "The response carries more than one document, and I verify one at a time.",
        detail = "The response carries {count} documents.",
        args = listOf("count"),
        hint = "Verifying the first and reporting on 'the credential' would pick a document for you.",
    )

    // ---------- the command line (M7) ----------

    val ARGUMENT_UNKNOWN = ErrorCode(
        "e.input.format.cli.flag.f",
        title = "I do not know that option.",
        detail = "The option {flag} is not one I take.",
        args = listOf("flag"),
        hint = "Run with no arguments to see the ones I do take.",
    )

    val ARGUMENT_MISSING_VALUE = ErrorCode(
        "e.input.missing.cli.value.f",
        title = "An option was given with nothing after it.",
        detail = "The option {flag} needs a value and was the last thing on the command line.",
        args = listOf("flag"),
        hint = "Every option here takes exactly one value.",
    )

    val ARGUMENT_REQUIRED = ErrorCode(
        "e.input.missing.cli.flag.f",
        title = "A required option is missing.",
        detail = "The option {flag} is required and was not given.",
        args = listOf("flag"),
        hint = "There is no default for it, deliberately.",
    )

    val ARGUMENT_NOT_AN_INSTANT = ErrorCode(
        "e.input.format.cli.instant.f",
        title = "The moment to judge against is not a moment I can read.",
        detail = "The value {value} is not an RFC 3339 timestamp.",
        args = listOf("value"),
        hint = "For example 2021-01-01T00:00:00Z.",
    )

    val READER_KEY_MALFORMED = ErrorCode(
        "e.input.format.cli.reader-key.f",
        title = "The reader key is not the length a P-256 key is.",
        detail = "The reader key file holds {actual} bytes, and a P-256 d||x||y is 96.",
        args = listOf("actual"),
        hint = "Supply the raw coordinates, not a PEM or JWK encoding of them.",
    )

    val READER_KEY_UNUSABLE = ErrorCode(
        "e.input.format.cli.reader-key-value.f",
        title = "The reader key is the right length but is not a usable P-256 key.",
        detail = "The 96 bytes supplied are not a valid private scalar and public point on P-256.",
        hint = "Check that the file holds d, then x, then y, each 32 raw bytes and not an encoding.",
    )

    val FILE_MISSING = ErrorCode(
        "e.input.missing.cli.file.f",
        title = "A file I was told to read is not there.",
        detail = "The {what} at {path} is not a file I can read.",
        args = listOf("what", "path"),
        hint = "Check the path, and that it names a file rather than a directory.",
    )

    val FILE_TOO_LARGE = ErrorCode(
        "e.input.range.cli.file.f",
        title = "A file I was told to read is larger than I will read.",
        detail = "The {what} is longer than {limit} bytes.",
        args = listOf("what", "limit"),
        hint = "A bound that only ran after the file was in memory would not be a bound.",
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
        UNPROTECTED_ALGORITHM,
        CONFLICTING_CHAIN,
        COSE_HEADER_DUPLICATE_KEY,
        ISSUER_SIGNATURE_INVALID,
        MSO_MALFORMED,
        MSO_DUPLICATE_KEY,
        DOCTYPE_MISMATCH,
        DIGEST_ALGORITHM_UNSUPPORTED,
        DUPLICATE_DIGEST_ID,
        NAMESPACE_UNCOMMITTED,
        ELEMENT_UNCOMMITTED,
        ELEMENT_DIGEST_MISMATCH,
        NO_TRUST_ANCHORS,
        TOO_MANY_TRUST_ANCHORS,
        TRUST_ANCHOR_TOO_LARGE,
        TRUST_ANCHOR_UNREADABLE,
        CHAIN_UNREADABLE,
        SIGNER_UNTRUSTED,
        SIGNER_NOT_A_DOCUMENT_SIGNER,
        SIGNER_EKU_NOT_CRITICAL,
        SIGNER_LIFETIME_TOO_LONG,
        ANCHOR_LIFETIME_TOO_LONG,
        CRITICAL_EXTENSION_UNKNOWN,
        CHAIN_EXPIRED,
        CHAIN_NOT_YET_VALID,
        CHAIN_SIGNATURE_INVALID,
        CHAIN_BROKEN,
        CHAIN_KEY_USAGE,
        CREDENTIAL_EXPIRED,
        CREDENTIAL_NOT_YET_VALID,
        SIGNED_OUTSIDE_CERTIFICATE,
        DEVICE_AUTH_MISSING,
        DEVICE_AUTH_MALFORMED,
        DEVICE_KEY_MISSING,
        DEVICE_KEY_UNREADABLE,
        READER_KEY_MISSING,
        DEVICE_MAC_INVALID,
        DEVICE_SIGNATURE_INVALID,
        DEVICE_NAMESPACES_MALFORMED,
        DEVICE_UNSCOPED,
        DEVICE_UNAUTHORIZED,
        TRANSCRIPT_MISSING,
        TRANSCRIPT_TOO_LARGE,
        TRANSCRIPT_MALFORMED,
        MULTIPLE_DOCUMENTS,
        ARGUMENT_UNKNOWN,
        ARGUMENT_MISSING_VALUE,
        ARGUMENT_REQUIRED,
        ARGUMENT_NOT_AN_INSTANT,
        READER_KEY_MALFORMED,
        READER_KEY_UNUSABLE,
        FILE_MISSING,
        FILE_TOO_LARGE,
    )
}
