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
    )
}
