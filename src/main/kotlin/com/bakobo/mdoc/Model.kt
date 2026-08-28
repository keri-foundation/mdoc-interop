package com.bakobo.mdoc

import org.multipaz.cbor.DataItem

/**
 * The decoded shape of an ISO 18013-5 `DeviceResponse`.
 *
 * These are plain classes rather than data classes on purpose. Several of them hold `ByteArray`,
 * and a data class over a `ByteArray` generates `equals`/`hashCode` with reference semantics — a
 * trap that reads as value semantics at every call site. Nothing here needs equality, so nothing
 * here declares it.
 *
 * Every structure whose digest is recomputed later retains the bytes it arrived in. That is
 * `this.i` @zx4iht, and it is the invariant most easily broken by a well-meaning refactor toward
 * "just re-encode it".
 */
class DecodedResponse internal constructor(
    val version: String,
    val status: Long,
    val documents: List<DecodedDocument>,
    /**
     * Document types the wallet says it could not return at all, each with the error code it gave.
     *
     * The wallet's own account, not the issuer's: unsigned and outside everything anyone committed
     * to. Reported, never acted on (`this.i` @gysltj).
     */
    val documentErrors: List<Map<String, Long>> = emptyList(),
)

class DecodedDocument internal constructor(
    val docType: String,
    val issuerSigned: IssuerSigned,
    val deviceSigned: DeviceSigned?,
    /**
     * Elements the wallet says it could not provide, by namespace, each with its error code.
     *
     * The same testimony as [DecodedResponse.documentErrors] at element granularity, and the only
     * thing that distinguishes an element a holder declined to reveal from one the wallet could not
     * produce. Reported, never acted on (@gysltj).
     */
    val errors: Map<String, Map<String, Long>> = emptyMap(),
)

class IssuerSigned internal constructor(
    val nameSpaces: Map<String, List<IssuerSignedItem>>,
    val issuerAuth: IssuerAuth,
)

/**
 * One disclosed element.
 *
 * [encodedBytes] is the **whole** `#6.24(bstr .cbor …)` wrapper — tag, length header and content.
 * That is what the issuer digested, established by measurement against the Annex D vector rather
 * than assumed (`this.i` @hqkuhi); a digest over the content alone matches nothing.
 *
 * The decoder has already required these bytes to appear verbatim in the response, so they are the
 * issuer's encoding and not our serializer's opinion of it (@zx4iht).
 */
class IssuerSignedItem internal constructor(
    val digestId: Long,
    val random: ByteArray,
    val elementIdentifier: String,
    val elementValue: DataItem,
    val encodedBytes: ByteArray,
)

/**
 * The issuer's `COSE_Sign1` over the Mobile Security Object, taken apart but not yet judged.
 *
 * [payload] is the MSO as it arrived, for the same reason: what gets verified is what was signed.
 */
class IssuerAuth internal constructor(
    val algorithm: Long?,
    val x5Chain: List<ByteArray>,
    val protectedHeader: ByteArray,
    val payload: ByteArray,
    val signature: ByteArray,
)

class DeviceSigned internal constructor(
    val nameSpacesBytes: ByteArray,
    val deviceSignature: DataItem?,
    val deviceMac: DataItem?,
)
