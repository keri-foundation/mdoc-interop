package com.bakobo.mdoc

import com.bakobo.mdoc.vectors.AnnexD
import org.multipaz.cbor.toDataItem
import org.multipaz.cbor.Bstr
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.system.measureTimeMillis

/**
 * M1: the door. Size, then shape, then meaning -- and nothing past the door until each has run.
 *
 * The happy-path assertions below are a known-answer test in the strict sense: every number was
 * read off the ISO 18013-5 Annex D `DeviceResponse` on 2026-08-28 before any of this code existed,
 * so the test says what the standard's own vector contains rather than what our decoder produced.
 * That is `this.i` @a7dett. It doubles as a tamper-detector on the vendored vectors: edit a hex
 * digit in `AnnexD.kt` and these fail.
 */
class MdocDecoderTest {

    private fun annexD() = MdocDecoder.decode(hex(AnnexD.ISO_18013_5_ANNEX_D_DEVICE_RESPONSE))

    // ---------- the known answer ----------

    @Test
    fun `the Annex D response decodes to the shape ISO published`() {
        val r = annexD()
        assertEquals("1.0", r.version)
        assertEquals(0L, r.status)
        assertEquals(1, r.documents.size)

        val doc = r.documents.single()
        assertEquals("org.iso.18013.5.1.mDL", doc.docType)

        // Six elements disclosed, all in the base namespace. The MSO attests seventeen across two
        // namespaces -- that gap is the selective-disclosure case, and M3 is where it is judged.
        assertEquals(setOf("org.iso.18013.5.1"), doc.issuerSigned.nameSpaces.keys)
        assertEquals(6, doc.issuerSigned.nameSpaces.getValue("org.iso.18013.5.1").size)

        val first = doc.issuerSigned.nameSpaces.getValue("org.iso.18013.5.1").first()
        assertEquals("family_name", first.elementIdentifier)
        assertTrue(first.digestId >= 0)
        assertTrue(first.random.size >= 16, "the salt is what makes a digest unguessable")
    }

    @Test
    fun `issuerAuth decodes as a four-element COSE_Sign1 announcing ES256 with a cert chain`() {
        val auth = annexD().documents.single().issuerSigned.issuerAuth
        assertEquals(-7L, auth.algorithm, "ES256, from the protected header")
        assertEquals(1, auth.x5Chain.size, "Annex D ships the document signer and no root above it")
        assertTrue(auth.payload.isNotEmpty())
        assertEquals(64, auth.signature.size, "a raw P-256 signature is r||s")
    }

    @Test
    fun `device authentication is present and uses the MAC path`() {
        val signed = assertNotNull(annexD().documents.single().deviceSigned)
        assertTrue(signed.deviceMac != null, "Annex D exercises deviceMac")
        assertTrue(signed.deviceSignature == null, "so the signature path has no ISO known answer")
    }

    // ---------- @zx4iht: the bytes the issuer signed, not a re-encoding ----------

    @Test
    fun `each disclosed element keeps the exact bytes it arrived in`() {
        val doc = annexD().documents.single()
        val raw = hex(AnnexD.ISO_18013_5_ANNEX_D_DEVICE_RESPONSE)
        for (item in doc.issuerSigned.nameSpaces.getValue("org.iso.18013.5.1")) {
            assertTrue(
                indexOfSub(raw, item.encodedBytes) >= 0,
                "${item.elementIdentifier}: retained bytes do not appear verbatim in the response",
            )
        }
    }

    @Test
    fun `the MSO payload is retained verbatim rather than rebuilt`() {
        val auth = annexD().documents.single().issuerSigned.issuerAuth
        val raw = hex(AnnexD.ISO_18013_5_ANNEX_D_DEVICE_RESPONSE)
        assertTrue(indexOfSub(raw, auth.payload) >= 0)
    }

    // ---------- the refusals, each by its own code ----------

    @Test
    fun `a response past the size bound is refused before it is parsed`() {
        val tooBig = ByteArray(DecodeLimits.DEFAULT.maxBytes + 1)
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(tooBig) }
        assertEquals("e.input.range.mdoc.size.f", e.error.code)
    }

    @Test
    fun `an empty response is refused as absent rather than as malformed`() {
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(ByteArray(0)) }
        assertEquals("e.input.missing.mdoc.response.f", e.error.code)
    }

    @Test
    fun `input that is not well-formed CBOR is refused`() {
        // Major type 7, additional info 28 -- a reserved value no CBOR encoder emits.
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(byteArrayOf(0xFC.toByte())) }
        assertEquals("e.input.format.mdoc.cbor.f", e.error.code)
    }

    @Test
    fun `a truncated response is refused`() {
        val full = hex(AnnexD.ISO_18013_5_ANNEX_D_DEVICE_RESPONSE)
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(full.copyOf(full.size / 2)) }
        assertEquals("e.input.format.mdoc.cbor.f", e.error.code)
    }

    @Test
    fun `trailing bytes after a complete item are refused rather than ignored`() {
        val full = hex(AnnexD.ISO_18013_5_ANNEX_D_DEVICE_RESPONSE)
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(full + byteArrayOf(0x00)) }
        assertEquals("e.input.format.mdoc.trailing.f", e.error.code)
    }

    @Test
    fun `nesting past the depth bound is refused before the decoder can overflow its stack`() {
        // Multipaz's decoder is recursive: measured 2026-08-28, it throws StackOverflowError at
        // 10,000 levels. A StackOverflowError is an Error rather than an Exception, so it is not
        // something a caller can be asked to handle -- which is why this guard runs first.
        val deep = ByteArray(2_000) { 0x81.toByte() } + byteArrayOf(0x00)
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(deep) }
        assertEquals("e.input.range.mdoc.depth.f", e.error.code)
    }

    @Test
    fun `a duplicate map key is refused, because the decoder would silently keep only the last`() {
        // Measured 2026-08-28: Cbor.decode({"a":1,"a":2}) yields a one-entry map and no signal.
        // Two parsers reading one document differently is the whole hazard here.
        val dup = byteArrayOf(0xA2.toByte(), 0x61, 0x61, 0x01, 0x61, 0x61, 0x02)
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(dup) }
        assertEquals("e.input.format.mdoc.dup-key.f", e.error.code)
    }

    @Test
    fun `a well-formed CBOR document that is not a DeviceResponse is refused`() {
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(byteArrayOf(0x01)) }
        assertEquals("e.input.format.mdoc.shape.f", e.error.code)
    }

    @Test
    fun `a DeviceResponse missing a member every response carries is refused`() {
        // {"version": "1.0"} -- no status.
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(hex("a16776657273696f6e63312e30")) }
        assertEquals("e.input.format.mdoc.shape.f", e.error.code)
    }

    @Test
    fun `a version this build does not implement is refused as unsupported, not as malformed`() {
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(mutateVersion("9.9")) }
        assertEquals("e.feature.unsupported.mdoc.version.f", e.error.code)
    }

    @Test
    fun `a response carrying no documents is refused as having nothing to verify`() {
        // {"version": "1.0", "documents": [], "status": 0}
        val e = assertFailsWith<Refusal> {
            MdocDecoder.decode(hex("a36776657273696f6e63312e3069646f63756d656e747380667374617475730"
                    + "0").let { it })
        }
        assertEquals("e.input.missing.mdoc.documents.f", e.error.code)
    }

    @Test
    fun `a device-reported status is relayed as that party's conduct, not as our parse failure`() {
        // status 10 -- "general error" in the DeviceResponse status codes.
        val e = assertFailsWith<Refusal> {
            MdocDecoder.decode(hex("a36776657273696f6e63312e3069646f63756d656e7473806673746174757"
                    + "30a"))
        }
        assertEquals("e.party.mdoc.device-status.f", e.error.code)
    }

    @Test
    fun `an element encoded non-preferably is refused, because its digest could not be checked`() {
        // The digest is over the wrapper's bytes (@hqkuhi), and Multipaz hands back a parsed item
        // rather than the range it came from, so the wrapper is re-encoded and then required to
        // appear verbatim in the input (@zx4iht). This response widens one element's byte-string
        // length header from one byte to two -- still valid CBOR, no longer the preferred encoding,
        // and no longer something we can reproduce. Refusing is the fail-closed answer: the issuer
        // signed those bytes, and we cannot digest bytes we cannot reconstruct.
        val original = Build.response()
        val widened = widenFirstElementLength(original)
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(widened) }
        assertEquals("e.input.format.mdoc.item-encoding.f", e.error.code)
        assertTrue(e.message!!.contains("family_name"))
    }

    @Test
    fun `periodic near-limit response with many elements decodes within one second`(): Unit {
        // Annex D does not exercise the byte ceiling. An opaque 1.8 MB periodic field precedes
        // 3,000 distinct IssuerSignedItems. The old step 5 searched that field once per item,
        // before signature verification; the new scan records the item ranges only once. Measured
        // on JDK 25, 2026-11-04: 5,695 ms before the change and 128 ms after it.
        val items = Array(3_000) { Build.signedItem(digestId = it.toLong().toDataItem()) }
        val bytes = Build.encode(Build.map(
            "padding" to Bstr(ByteArray(1_800_000) { 'a'.code.toByte() }),
            "version" to "1.0".toDataItem(),
            "documents" to Build.array(Build.document(issuerSigned = Build.issuerSigned(
                nameSpaces = Build.map("org.iso.18013.5.1" to Build.array(*items)),
            ))),
            "status" to 0L.toDataItem(),
        ))
        assertTrue(bytes.size <= DecodeLimits.DEFAULT.maxBytes)
        val elapsed = measureTimeMillis { MdocDecoder.decode(bytes) }
        println("periodic element decode: ${elapsed}ms")
        assertTrue(elapsed < 1_000, "decoding took ${elapsed}ms, before signature verification")
    }

    /** Rewrites the first `#6.24(bstr)` header from `58 LL` to `59 00 LL`. */
    private fun widenFirstElementLength(bytes: ByteArray): ByteArray {
        for (i in 0 until bytes.size - 3) {
            val isTag24 = bytes[i] == 0xD8.toByte() && bytes[i + 1] == 0x18.toByte()
            if (isTag24 && bytes[i + 2] == 0x58.toByte()) {
                return bytes.copyOfRange(0, i + 2) +
                    byteArrayOf(0x59, 0x00, bytes[i + 3]) +
                    bytes.copyOfRange(i + 4, bytes.size)
            }
        }
        throw AssertionError("the fixture holds no one-byte-length tagged element to widen")
    }

    @Test
    fun `nesting hidden inside an element's byte string is refused before anything is authenticated`() {
        // Found by the review panel, 2026-08-28. CborScan skips a byte string's content by length,
        // because at that level it is bytes and not structure -- so ~10 KB of nested arrays tucked
        // inside an IssuerSignedItemBytes used to reach Cbor.decode during decode(), before any
        // signature or digest check, and take the process down with a StackOverflowError that no
        // catch on the path handles. The outer door held; the attacker walked in through the side.
        val nested = ByteArray(20_000) { 0x81.toByte() } + byteArrayOf(0x00)
        val item = Build.tagged(24, nested.toDataItem())
        val ns = Build.map("org.iso.18013.5.1" to Build.array(item))
        val bytes = Build.response(
            documents = Build.array(Build.document(issuerSigned = Build.issuerSigned(nameSpaces = ns))),
        )
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(bytes) }
        assertEquals("e.input.format.mdoc.shape.f", e.error.code)
        assertTrue(e.message!!.contains("not CBOR I will decode"))
    }

    @Test
    fun `nesting hidden inside a COSE protected header is refused too`() {
        val nested = ByteArray(20_000) { 0x81.toByte() } + byteArrayOf(0x00)
        val auth = Build.issuerAuth(protectedHeader = nested.toDataItem())
        val bytes = Build.response(
            documents = Build.array(Build.document(issuerSigned = Build.issuerSigned(issuerAuth = auth))),
        )
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(bytes) }
        assertEquals("e.input.format.mdoc.shape.f", e.error.code)
    }

    @Test
    fun `a duplicate key nested inside the response is caught, not only one at the top`() {
        // The declared-versus-decoded count accumulates over every map in the tree; before this
        // test only a top-level duplicate was exercised, so an error in the nested accumulation
        // would have gone unnoticed while the guarantee was advertised for the whole document.
        val dup = byteArrayOf(
            0xA1.toByte(), 0x61, 0x78,                      // {"x":
            0xA2.toByte(), 0x61, 0x61, 0x01, 0x61, 0x61, 0x02, // {"a":1,"a":2}
        )
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(dup) }
        assertEquals("e.input.format.mdoc.dup-key.f", e.error.code)
        assertTrue(e.message!!.contains("3"), "three entries declared across the two maps")
    }

    // ---------- the bounds are the caller's to tighten, not to remove ----------

    @Test
    fun `a caller may tighten a bound`() {
        val tight = DecodeLimits(maxBytes = 16, maxDepth = 4)
        val e = assertFailsWith<Refusal> {
            MdocDecoder.decode(hex(AnnexD.ISO_18013_5_ANNEX_D_DEVICE_RESPONSE), tight)
        }
        assertEquals("e.input.range.mdoc.size.f", e.error.code)
    }

    @Test
    fun `a bound may not be widened past the flood guard, or it would not be one`() {
        assertFailsWith<IllegalArgumentException> {
            DecodeLimits(maxBytes = DecodeLimits.DEFAULT.maxBytes + 1, maxDepth = 4)
        }
        assertFailsWith<IllegalArgumentException> {
            DecodeLimits(maxBytes = 16, maxDepth = DecodeLimits.DEFAULT.maxDepth + 1)
        }
    }

    @Test
    fun `a bound of zero or less is not a bound`() {
        assertFailsWith<IllegalArgumentException> { DecodeLimits(maxBytes = 0, maxDepth = 4) }
        assertFailsWith<IllegalArgumentException> { DecodeLimits(maxBytes = 16, maxDepth = 0) }
    }

    // ---------- the refusal itself must be safe to read ----------

    @Test
    fun `a refusal names the bound without echoing the input back at the reader`() {
        val tooBig = ByteArray(DecodeLimits.DEFAULT.maxBytes + 1) { 0x41 }
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(tooBig) }
        assertTrue(e.message!!.length < 300, "a refusal that quotes the input shifts our cost onto the reader")
        assertTrue(e.message!!.contains(DecodeLimits.DEFAULT.maxBytes.toString()))
    }

    // ---------- helpers ----------

    private fun mutateVersion(v: String): ByteArray {
        // Rebuild a minimal DeviceResponse announcing a different version. Hand-encoded rather
        // than produced by our own encoder, because there isn't one and there should not be.
        val vb = v.encodeToByteArray()
        return byteArrayOf(0xA3.toByte()) +
            byteArrayOf(0x67, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6F, 0x6E) + // "version"
            byteArrayOf((0x60 or vb.size).toByte()) + vb +
            byteArrayOf(0x69, 0x64, 0x6F, 0x63, 0x75, 0x6D, 0x65, 0x6E, 0x74, 0x73, 0x80.toByte()) +
            byteArrayOf(0x66, 0x73, 0x74, 0x61, 0x74, 0x75, 0x73, 0x00)
    }

    private fun indexOfSub(haystack: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }

    companion object {
        fun hex(s: String): ByteArray {
            val clean = s.filterNot { it.isWhitespace() }
            return ByteArray(clean.length / 2) {
                ((Character.digit(clean[it * 2], 16) shl 4) or Character.digit(clean[it * 2 + 1], 16)).toByte()
            }
        }
    }
}

private fun hex(s: String) = MdocDecoderTest.hex(s)
