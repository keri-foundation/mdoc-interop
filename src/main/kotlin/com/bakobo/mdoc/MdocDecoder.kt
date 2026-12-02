package com.bakobo.mdoc

import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborInt
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr

/**
 * The door. Every byte of a `DeviceResponse` enters here and nowhere else (`this.i` @kx57aw).
 *
 * The order is the standard's and it is load-bearing: size, then structure, then meaning. Each
 * stage is only trustworthy because the one before it ran — the depth guard protects a decoder that
 * would otherwise overflow its stack, and the decode protects everything that reads a field.
 */
object MdocDecoder {

    /** The only `DeviceResponse` version ISO 18013-5 has defined. */
    private const val SUPPORTED_VERSION = "1.0"

    private const val COSE_LABEL_ALG = 1L
    private const val COSE_LABEL_X5CHAIN = 33L
    private const val CBOR_TAG_ENCODED = 24L

    fun decode(bytes: ByteArray, limits: DecodeLimits = DecodeLimits.DEFAULT): DecodedResponse {
        // 1. Quantity, before anything looks at what the bytes say.
        if (bytes.isEmpty()) throw MdocCodes.RESPONSE_MISSING()
        if (bytes.size > limits.maxBytes) {
            throw MdocCodes.RESPONSE_TOO_LARGE("actual" to bytes.size, "limit" to limits.maxBytes)
        }

        // 2. Structure, by a pass that cannot recurse and cannot be made to allocate.
        val scan = try {
            CborScan.scan(bytes, limits.maxDepth, collectTaggedBstrRanges = true)
        } catch (failure: CborScan.Failed) {
            if (failure.tooDeep) throw MdocCodes.RESPONSE_TOO_DEEP("limit" to limits.maxDepth)
            throw MdocCodes.RESPONSE_NOT_CBOR("offset" to failure.offset)
        }
        if (scan.end != bytes.size) {
            throw MdocCodes.RESPONSE_TRAILING_BYTES(
                "offset" to scan.end,
                "extra" to bytes.size - scan.end,
            )
        }

        // 3. Decode, then confirm the decoder did not quietly lose an entry to a duplicate key.
        val root = try {
            Cbor.decode(bytes)
        } catch (e: IllegalArgumentException) {
            throw MdocCodes.RESPONSE_NOT_CBOR("offset" to 0)
        }
        val actualEntries = CborScan.countMapEntries(root)
        if (actualEntries != scan.declaredMapEntries) {
            throw MdocCodes.RESPONSE_DUPLICATE_KEY(
                "declared" to scan.declaredMapEntries,
                "actual" to actualEntries,
            )
        }

        // 4. Meaning.
        val response = readResponse(root)

        // 5. Prove the wrapper bytes we will digest occur as complete tag-24 byte strings in the
        //    input (@hqkuhi). The structural pass recorded their ranges once. ISO-8859-1 maps
        //    every byte to one character, so set membership is exact byte equality, and building
        //    the set plus checking all items is linear in the bounded response size.
        val wrappers = scan.taggedBstrRanges.mapTo(HashSet()) { range ->
            String(bytes, range.start, range.end - range.start, Charsets.ISO_8859_1)
        }
        for (document in response.documents) {
            for (items in document.issuerSigned.nameSpaces.values) {
                for (item in items) {
                    if (String(item.encodedBytes, Charsets.ISO_8859_1) !in wrappers) {
                        throw MdocCodes.ITEM_ENCODING_UNREPRODUCIBLE(
                            "element" to item.elementIdentifier,
                        )
                    }
                }
            }
        }
        return response
    }

    private fun readResponse(root: DataItem): DecodedResponse {
        if (root !is CborMap) malformed("the response is not a map")
        val version = root.tstr("version")
        val status = root.uint("status")

        // Order matters and is asserted by the suite. A version we do not implement is reported
        // before anything else is read, because every field below is read on that version's terms.
        if (version != SUPPORTED_VERSION) {
            throw MdocCodes.VERSION_UNSUPPORTED(
                "version" to version,
                "supported" to SUPPORTED_VERSION,
            )
        }
        // The wallet's own account of the exchange outranks our reading of it: if it says it could
        // not answer, the absence of documents is its explanation, not a second finding.
        if (status != 0L) throw MdocCodes.DEVICE_REPORTED_FAILURE("status" to status)

        val documents = (root.getOrNull("documents") as? CborArray)?.items.orEmpty()
        if (documents.isEmpty()) throw MdocCodes.NO_DOCUMENTS()

        return DecodedResponse(
            version,
            status,
            documents.map { readDocument(it) },
            readDocumentErrors(root.getOrNull("documentErrors")),
        )
    }

    private fun readDocument(item: DataItem): DecodedDocument {
        if (item !is CborMap) malformed("a document is not a map")
        val issuerSignedItem = item.getOrNull("issuerSigned")
            ?: malformed("a document has no issuerSigned")
        return DecodedDocument(
            docType = item.tstr("docType"),
            issuerSigned = readIssuerSigned(issuerSignedItem),
            deviceSigned = item.getOrNull("deviceSigned")?.let { readDeviceSigned(it) },
            errors = readElementErrors(item.getOrNull("errors")),
        )
    }

    /** `documentErrors: [+ {DocType => ErrorCode}]`, refused rather than skipped when misshapen. */
    private fun readDocumentErrors(item: DataItem?): List<Map<String, Long>> {
        if (item == null) return emptyList()
        if (item !is CborArray) malformed("documentErrors is not an array")
        return item.items.map { entry ->
            if (entry !is CborMap) malformed("a documentErrors entry is not a map")
            entry.items.entries.associate { (docType, code) ->
                if (docType !is Tstr) malformed("a documentErrors key is not a document type")
                val value = code.asNumberOrNull()
                    ?: malformed("the documentErrors code for ${docType.value} is not a number")
                docType.value to value
            }
        }
    }

    /** `errors: {+ NameSpace => {+ DataElementIdentifier => ErrorCode}}`. */
    private fun readElementErrors(item: DataItem?): Map<String, Map<String, Long>> {
        if (item == null) return emptyMap()
        if (item !is CborMap) malformed("a document's errors is not a map")
        return item.items.entries.associate { (namespace, elements) ->
            if (namespace !is Tstr) malformed("an errors namespace is not a text string")
            if (elements !is CborMap) malformed("errors for ${namespace.value} is not a map")
            namespace.value to elements.items.entries.associate { (element, code) ->
                if (element !is Tstr) malformed("an errors key in ${namespace.value} is not an element")
                val value = code.asNumberOrNull()
                    ?: malformed("the errors code for ${element.value} is not a number")
                element.value to value
            }
        }
    }

    private fun readIssuerSigned(item: DataItem): IssuerSigned {
        if (item !is CborMap) malformed("issuerSigned is not a map")
        val auth = item.getOrNull("issuerAuth") ?: malformed("issuerSigned has no issuerAuth")
        val nameSpaces = (item.getOrNull("nameSpaces") as? CborMap)?.items.orEmpty()
        return IssuerSigned(
            nameSpaces = nameSpaces.entries.associate { (key, value) ->
                if (key !is Tstr) malformed("a namespace is not a text string")
                if (value !is CborArray) malformed("namespace ${key.value} does not hold an array")
                key.value to value.items.map { readIssuerSignedItem(it) }
            },
            issuerAuth = readIssuerAuth(auth),
        )
    }

    private fun readIssuerSignedItem(item: DataItem): IssuerSignedItem {
        // IssuerSignedItemBytes is #6.24(bstr .cbor IssuerSignedItem). The bstr's content is what
        // the issuer digested, so it is kept exactly as it arrived (@zx4iht) and the parse below is
        // only for reading, never for reconstructing.
        if (item !is Tagged) malformed("an element is not a tagged value")
        if (item.tagNumber != CBOR_TAG_ENCODED) {
            malformed("an element carries tag ${item.tagNumber} rather than 24")
        }
        val content = item.taggedItem.asBstrOrNull()
            ?: malformed("an element's tagged content is not a byte string")
        // The digest covers the wrapper, so the wrapper is what is retained (@hqkuhi).
        val encoded = Cbor.encode(Tagged(CBOR_TAG_ENCODED, Bstr(content)))
        // Scanned before it is decoded: this is a second door, and the content came from a stranger
        // (@kx57aw). Until 2026-08-28 it was not, and nested CBOR hidden here crashed the process
        // before any signature had been checked.
        val inner = CborScan.decodeNested(content)
            ?: malformed("an element's content is not CBOR I will decode")
        if (inner !is CborMap) malformed("an element's content is not a map")
        return IssuerSignedItem(
            digestId = inner.uint("digestID"),
            random = inner.bstr("random"),
            elementIdentifier = inner.tstr("elementIdentifier"),
            elementValue = inner.getOrNull("elementValue") ?: malformed("an element has no value"),
            encodedBytes = encoded,
        )
    }

    private fun readIssuerAuth(item: DataItem): IssuerAuth {
        if (item !is CborArray) malformed("issuerAuth is not an array")
        val array = item.items
        if (array.size != 4) malformed("issuerAuth is not a four-element COSE_Sign1")
        val protectedBytes = array[0].asBstrOrNull() ?: malformed("issuerAuth has no protected header")
        val unprotectedHeader = array[1] as? CborMap
            ?: malformed("issuerAuth's unprotected header is not a map")
        val unprotected = unprotectedHeader.items
        val payload = array[2].asBstrOrNull() ?: malformed("issuerAuth carries no payload")
        val signature = array[3].asBstrOrNull() ?: malformed("issuerAuth carries no signature")

        val protected = if (protectedBytes.isEmpty()) null else {
            val header = CborScan.decodeNested(protectedBytes)
                ?: malformed("issuerAuth's protected header is not CBOR I will decode")
            if (header !is CborMap) malformed("issuerAuth's protected header is not a map")
            val declared = CborScan.scan(protectedBytes, CborScan.NESTED_MAX_DEPTH).declaredMapEntries
            val actual = CborScan.countMapEntries(header)
            if (declared != actual) {
                throw MdocCodes.COSE_HEADER_DUPLICATE_KEY("declared" to declared, "actual" to actual)
            }
            header
        }
        val algorithm = protected?.getOrNull(COSE_LABEL_ALG)?.let {
            it.asNumberOrNull() ?: malformed("issuerAuth declares a non-numeric algorithm")
        }

        if (unprotected.keys.any { it is CborInt && it.asNumber == COSE_LABEL_ALG }) {
            throw MdocCodes.UNPROTECTED_ALGORITHM()
        }

        val unprotectedChainItem = unprotected.entries
            .firstOrNull { val label = it.key; label is CborInt && label.asNumber == COSE_LABEL_X5CHAIN }
            ?.value
        val protectedChain = protected?.getOrNull(COSE_LABEL_X5CHAIN)?.let { readChain(it) }
        val unprotectedChain = unprotectedChainItem?.let { readChain(it) }
        if (protectedChain != null && unprotectedChain != null &&
            (protectedChain.size != unprotectedChain.size ||
                protectedChain.indices.any { !protectedChain[it].contentEquals(unprotectedChain[it]) })
        ) {
            throw MdocCodes.CONFLICTING_CHAIN()
        }
        val chain = protectedChain ?: unprotectedChain ?: emptyList()

        return IssuerAuth(algorithm, chain, protectedBytes, payload, signature)
    }

    private fun readChain(chainItem: DataItem): List<ByteArray> = when (chainItem) {
        // RFC 9360: one certificate may appear bare rather than wrapped in an array.
        is CborArray -> chainItem.items.map {
            it.asBstrOrNull() ?: malformed("a certificate in x5chain is not a byte string")
        }
        else -> listOf(chainItem.asBstrOrNull() ?: malformed("x5chain is not a byte string"))
    }

    private fun readDeviceSigned(item: DataItem): DeviceSigned {
        if (item !is CborMap) malformed("deviceSigned is not a map")
        val nameSpaces = item.getOrNull("nameSpaces") ?: malformed("deviceSigned has no nameSpaces")
        val bytes = if (nameSpaces is Tagged) {
            nameSpaces.taggedItem.asBstrOrNull() ?: malformed("deviceSigned nameSpaces is not tagged bytes")
        } else {
            malformed("deviceSigned nameSpaces is not a tagged byte string")
        }
        val auth = (item.getOrNull("deviceAuth") as? CborMap) ?: malformed("deviceSigned has no deviceAuth")
        return DeviceSigned(
            nameSpacesBytes = bytes,
            deviceSignature = auth.getOrNull("deviceSignature"),
            deviceMac = auth.getOrNull("deviceMac"),
        )
    }

    // ---------- small readers that turn a missing or mistyped member into one refusal ----------

    private fun malformed(reason: String): Nothing = throw MdocCodes.RESPONSE_MALFORMED("reason" to reason)

    private fun CborMap.tstr(key: String): String {
        val item = getOrNull(key)
        if (item !is Tstr) malformed("$key is missing or is not text")
        return item.value
    }

    private fun CborMap.uint(key: String): Long =
        getOrNull(key)?.asNumberOrNull() ?: malformed("$key is missing or is not a number")

    private fun CborMap.bstr(key: String): ByteArray {
        val item = getOrNull(key)
        if (item !is Bstr) malformed("$key is missing or is not a byte string")
        return item.value
    }

    private fun DataItem.asBstrOrNull(): ByteArray? = if (this is Bstr) value else null

    private fun DataItem.asNumberOrNull(): Long? = if (this is CborInt) asNumber else null
}
