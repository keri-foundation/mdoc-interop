package com.bakobo.mdoc

import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.toDataItem

/**
 * Builders for *negative* fixtures, and only negative ones.
 *
 * The positive case is the Annex D vector and may never be anything else (`this.i` @a7dett): a
 * verifier that accepts what our own builder produced has proved that two halves of this repo
 * agree. But a refusal is a claim about *our* behaviour rather than about the standard's, so
 * constructing the input that provokes it is legitimate — and hand-encoding sixteen mutations in
 * hex would be its own source of bugs.
 *
 * Every builder here starts from a well-formed shape and breaks exactly one thing, so a test that
 * expects a particular code cannot pass for the wrong reason.
 */
internal object Build {

    fun encode(item: DataItem): ByteArray = Cbor.encode(item)

    fun map(vararg entries: Pair<String, DataItem>): DataItem =
        CborMap(entries.associate { (k, v) -> k.toDataItem() as DataItem to v }.toMutableMap(), false)

    fun array(vararg items: DataItem): DataItem = CborArray(items.toMutableList(), false)

    fun tagged(tag: Long, item: DataItem): DataItem = Tagged(tag, item)

    /** A DeviceResponse whose every part is replaceable, defaulting to a well-formed one. */
    fun response(
        version: DataItem = "1.0".toDataItem(),
        status: DataItem = 0L.toDataItem(),
        documents: DataItem = array(document()),
        documentErrors: DataItem? = null,
    ): ByteArray {
        val entries = mutableListOf("version" to version, "documents" to documents)
        if (documentErrors != null) entries += "documentErrors" to documentErrors
        entries += "status" to status
        return encode(map(*entries.toTypedArray()))
    }

    fun document(
        docType: DataItem = "org.iso.18013.5.1.mDL".toDataItem(),
        issuerSigned: DataItem = issuerSigned(),
        deviceSigned: DataItem? = deviceSigned(),
        errors: DataItem? = null,
    ): DataItem {
        val entries = mutableListOf("docType" to docType, "issuerSigned" to issuerSigned)
        if (deviceSigned != null) entries += "deviceSigned" to deviceSigned
        if (errors != null) entries += "errors" to errors
        return map(*entries.toTypedArray())
    }

    fun issuerSigned(
        nameSpaces: DataItem = map("org.iso.18013.5.1" to array(signedItem())),
        issuerAuth: DataItem = issuerAuth(),
    ): DataItem = map("nameSpaces" to nameSpaces, "issuerAuth" to issuerAuth)

    /** An `IssuerSignedItemBytes`: `#6.24(bstr .cbor IssuerSignedItem)`. */
    fun signedItem(
        digestId: DataItem = 1L.toDataItem(),
        random: DataItem = ByteArray(16).toDataItem(),
        elementIdentifier: DataItem = "family_name".toDataItem(),
        elementValue: DataItem? = "Doe".toDataItem(),
    ): DataItem {
        val entries = mutableListOf(
            "digestID" to digestId,
            "random" to random,
            "elementIdentifier" to elementIdentifier,
        )
        if (elementValue != null) entries += "elementValue" to elementValue
        return tagged(24, encode(map(*entries.toTypedArray())).toDataItem())
    }

    fun issuerAuth(
        protectedHeader: DataItem = encode(mapOfLong(1L to (-7L))).toDataItem(),
        unprotected: DataItem = mapOfLong(33L to ByteArray(4).toDataItem()),
        payload: DataItem? = ByteArray(8).toDataItem(),
        signature: DataItem? = ByteArray(64).toDataItem(),
        arity: Int = 4,
    ): DataItem {
        val items = listOfNotNull(protectedHeader, unprotected, payload, signature).take(arity)
        return array(*items.toTypedArray())
    }

    fun deviceSigned(
        nameSpaces: DataItem = tagged(24, encode(map()).toDataItem()),
        deviceAuth: DataItem = mapOfString("deviceMac" to array()),
    ): DataItem = map("nameSpaces" to nameSpaces, "deviceAuth" to deviceAuth)

    fun mapOfLong(vararg entries: Pair<Long, Any>): DataItem =
        CborMap(
            entries.associate { (k, v) ->
                k.toDataItem() as DataItem to (if (v is DataItem) v else (v as Long).toDataItem())
            }.toMutableMap(),
            false,
        )

    fun mapOfString(vararg entries: Pair<String, DataItem>): DataItem = map(*entries)
}
