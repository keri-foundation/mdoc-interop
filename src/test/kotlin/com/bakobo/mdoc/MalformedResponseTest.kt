package com.bakobo.mdoc

import org.multipaz.cbor.toDataItem
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Every way a well-formed CBOR document can fail to be a DeviceResponse.
 *
 * One test per refusal, and each asserts the *reason* rather than only the code, because
 * `e.input.format.mdoc.shape.f` covers all of them and a test that checks only the code would pass
 * whichever member was actually wrong. That is the trap `AGENTS.md` names: a negative test that
 * asserts "it failed" is not evidence that the right check fired.
 */
class MalformedResponseTest {

    private fun shapeFailure(bytes: ByteArray): String {
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(bytes) }
        assertEquals("e.input.format.mdoc.shape.f", e.error.code)
        return e.args.getValue("reason") as String
    }

    // ---------- the response ----------

    @Test
    fun `the response must be a map`() {
        assertTrue(shapeFailure(Build.encode(Build.array())).contains("not a map"))
    }

    @Test
    fun `version must be text`() {
        assertTrue(shapeFailure(Build.response(version = 1L.toDataItem())).contains("version"))
    }

    @Test
    fun `status must be a number`() {
        assertTrue(shapeFailure(Build.response(status = "0".toDataItem())).contains("status"))
    }

    @Test
    fun `a documents member that is not an array is treated as no documents at all`() {
        // Fail closed: something we cannot read is not something we quietly accept.
        val e = assertFailsWith<Refusal> {
            MdocDecoder.decode(Build.response(documents = "not an array".toDataItem()))
        }
        assertEquals("e.input.missing.mdoc.documents.f", e.error.code)
    }

    // ---------- the document ----------

    @Test
    fun `a document must be a map`() {
        assertTrue(
            shapeFailure(Build.response(documents = Build.array("x".toDataItem())))
                .contains("document is not a map"),
        )
    }

    @Test
    fun `a document must carry issuerSigned`() {
        val doc = Build.map("docType" to "org.iso.18013.5.1.mDL".toDataItem())
        assertTrue(shapeFailure(Build.response(documents = Build.array(doc))).contains("issuerSigned"))
    }

    @Test
    fun `docType must be text`() {
        val bytes = Build.response(documents = Build.array(Build.document(docType = 1L.toDataItem())))
        assertTrue(shapeFailure(bytes).contains("docType"))
    }

    @Test
    fun `a document without deviceSigned decodes, and reports the absence rather than inventing one`() {
        val bytes = Build.response(documents = Build.array(Build.document(deviceSigned = null)))
        assertEquals(null, MdocDecoder.decode(bytes).documents.single().deviceSigned)
    }

    // ---------- issuerSigned ----------

    @Test
    fun `issuerSigned must be a map`() {
        val doc = Build.document(issuerSigned = Build.array())
        assertTrue(shapeFailure(Build.response(documents = Build.array(doc))).contains("issuerSigned is not a map"))
    }

    @Test
    fun `issuerSigned must carry issuerAuth`() {
        val doc = Build.document(issuerSigned = Build.map("nameSpaces" to Build.map()))
        assertTrue(shapeFailure(Build.response(documents = Build.array(doc))).contains("no issuerAuth"))
    }

    @Test
    fun `a namespace name must be text`() {
        val ns = Build.mapOfLong(1L to Build.array(Build.signedItem()))
        val doc = Build.document(issuerSigned = Build.issuerSigned(nameSpaces = ns))
        assertTrue(shapeFailure(Build.response(documents = Build.array(doc))).contains("namespace is not a text string"))
    }

    @Test
    fun `a namespace must hold an array`() {
        val ns = Build.map("org.iso.18013.5.1" to "nope".toDataItem())
        val doc = Build.document(issuerSigned = Build.issuerSigned(nameSpaces = ns))
        assertTrue(shapeFailure(Build.response(documents = Build.array(doc))).contains("does not hold an array"))
    }

    @Test
    fun `issuerSigned with no nameSpaces decodes to no disclosed elements`() {
        val doc = Build.document(issuerSigned = Build.map("issuerAuth" to Build.issuerAuth()))
        val decoded = MdocDecoder.decode(Build.response(documents = Build.array(doc)))
        assertTrue(decoded.documents.single().issuerSigned.nameSpaces.isEmpty())
    }

    // ---------- the disclosed elements ----------

    private fun withItem(item: org.multipaz.cbor.DataItem): ByteArray {
        val ns = Build.map("org.iso.18013.5.1" to Build.array(item))
        return Build.response(documents = Build.array(Build.document(issuerSigned = Build.issuerSigned(nameSpaces = ns))))
    }

    @Test
    fun `an element must be a tagged value`() {
        assertTrue(shapeFailure(withItem("bare".toDataItem())).contains("not a tagged value"))
    }

    @Test
    fun `an element must carry tag 24, the encoded-CBOR tag`() {
        val wrong = Build.tagged(25, ByteArray(1).toDataItem())
        assertTrue(shapeFailure(withItem(wrong)).contains("tag 25"))
    }

    @Test
    fun `an element's tagged content must be a byte string`() {
        assertTrue(shapeFailure(withItem(Build.tagged(24, 1L.toDataItem()))).contains("not a byte string"))
    }

    @Test
    fun `an element's content must itself be CBOR`() {
        // A reserved head: well-formed as a byte string, not well-formed as CBOR inside it.
        val notCbor = Build.tagged(24, byteArrayOf(0x1C).toDataItem())
        assertTrue(shapeFailure(withItem(notCbor)).contains("not CBOR"))
    }

    @Test
    fun `an element's content must be a map`() {
        val notAMap = Build.tagged(24, Build.encode(Build.array()).toDataItem())
        assertTrue(shapeFailure(withItem(notAMap)).contains("content is not a map"))
    }

    @Test
    fun `an element must carry digestID, random, elementIdentifier and elementValue`() {
        assertTrue(shapeFailure(withItem(Build.signedItem(digestId = "1".toDataItem()))).contains("digestID"))
        assertTrue(shapeFailure(withItem(Build.signedItem(random = 1L.toDataItem()))).contains("random"))
        assertTrue(
            shapeFailure(withItem(Build.signedItem(elementIdentifier = 1L.toDataItem())))
                .contains("elementIdentifier"),
        )
        assertTrue(shapeFailure(withItem(Build.signedItem(elementValue = null))).contains("no value"))
    }

    // ---------- issuerAuth ----------

    private fun withAuth(auth: org.multipaz.cbor.DataItem): ByteArray {
        val doc = Build.document(issuerSigned = Build.issuerSigned(issuerAuth = auth))
        return Build.response(documents = Build.array(doc))
    }

    @Test
    fun `issuerAuth must be an array`() {
        assertTrue(shapeFailure(withAuth(Build.map())).contains("issuerAuth is not an array"))
    }

    @Test
    fun `issuerAuth must have exactly four elements`() {
        assertTrue(shapeFailure(withAuth(Build.issuerAuth(arity = 3))).contains("four-element"))
    }

    @Test
    fun `issuerAuth's protected header, payload and signature must be byte strings`() {
        assertTrue(
            shapeFailure(withAuth(Build.issuerAuth(protectedHeader = 1L.toDataItem())))
                .contains("no protected header"),
        )
        assertTrue(
            shapeFailure(withAuth(Build.issuerAuth(payload = 1L.toDataItem()))).contains("no payload"),
        )
        assertTrue(
            shapeFailure(withAuth(Build.issuerAuth(signature = 1L.toDataItem()))).contains("no signature"),
        )
    }

    @Test
    fun `an unprotected header that is not a map is refused even with a protected chain`() {
        val header = Build.mapOfLong(1L to (-7L), 33L to byteArrayOf(1).toDataItem())
        val auth = Build.issuerAuth(
            protectedHeader = Build.encode(header).toDataItem(),
            unprotected = Build.array(),
        )
        assertTrue(shapeFailure(withAuth(auth)).contains("unprotected header is not a map"))
    }

    @Test
    fun `a protected header with duplicate x5chain labels is refused before key selection`(): Unit {
        // {1: -7, 33: h'01', 33: h'02'}; Multipaz otherwise retains only the last chain.
        val duplicate = byteArrayOf(0xA3.toByte(), 0x01, 0x26, 0x18, 0x21, 0x41, 0x01,
            0x18, 0x21, 0x41, 0x02)
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(withAuth(Build.issuerAuth(
            protectedHeader = duplicate.toDataItem(),
            unprotected = Build.mapOfLong(33L to byteArrayOf(2).toDataItem()),
        ))) }
        assertEquals("e.input.format.mdoc.cose-dup-key.f", e.error.code)
    }

    @Test
    fun `an empty protected header means no declared algorithm, which is not by itself malformed`() {
        val auth = Build.issuerAuth(protectedHeader = ByteArray(0).toDataItem())
        assertEquals(null, MdocDecoder.decode(withAuth(auth)).documents.single().issuerSigned.issuerAuth.algorithm)
    }

    @Test
    fun `a protected header that is not CBOR is malformed`() {
        val auth = Build.issuerAuth(protectedHeader = byteArrayOf(0x1C).toDataItem())
        assertTrue(shapeFailure(withAuth(auth)).contains("protected header is not CBOR"))
    }

    @Test
    fun `a protected header that is not a map is refused`() {
        val auth = Build.issuerAuth(protectedHeader = Build.encode(Build.array()).toDataItem())
        assertTrue(shapeFailure(withAuth(auth)).contains("protected header is not a map"))
    }

    @Test
    fun `an algorithm only in the unprotected header is refused`(): Unit {
        val auth = Build.issuerAuth(
            protectedHeader = Build.encode(Build.map()).toDataItem(),
            unprotected = Build.mapOfLong(1L to (-7L), 33L to ByteArray(4).toDataItem()),
        )
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(withAuth(auth)) }
        assertEquals("e.input.format.mdoc.cose-unprotected-alg.f", e.error.code)
    }

    @Test
    fun `conflicting protected and unprotected algorithms are refused`(): Unit {
        val auth = Build.issuerAuth(
            unprotected = Build.mapOfLong(1L to (-35L), 33L to ByteArray(4).toDataItem()),
        )
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(withAuth(auth)) }
        assertEquals("e.input.format.mdoc.cose-unprotected-alg.f", e.error.code)
    }

    @Test
    fun `a protected x5chain cannot be paired with a different unprotected certificate`(): Unit {
        val header = Build.mapOfLong(1L to (-7L), 33L to byteArrayOf(1).toDataItem())
        val auth = Build.issuerAuth(
            protectedHeader = Build.encode(header).toDataItem(),
            unprotected = Build.mapOfLong(33L to byteArrayOf(2).toDataItem()),
        )
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(withAuth(auth)) }
        assertEquals("e.input.format.mdoc.cose-conflicting-chain.f", e.error.code)
    }

    @Test
    fun `a protected-only x5chain is read as the signer certificate`(): Unit {
        // Annex D has no protected-chain vector. RFC 9360 permits the placement; this row checks
        // the parser's choice using distinct bytes, while Annex D checks the unprotected path.
        val certificate = byteArrayOf(1, 2, 3)
        val auth = Build.issuerAuth(
            protectedHeader = Build.encode(Build.mapOfLong(1L to (-7L), 33L to certificate.toDataItem())).toDataItem(),
            unprotected = Build.mapOfLong(),
        )
        val decoded = MdocDecoder.decode(withAuth(auth)).documents.single().issuerSigned.issuerAuth
        assertTrue(decoded.x5Chain.single().contentEquals(certificate))
    }

    @Test
    fun `identical x5chain copies in both headers agree`(): Unit {
        val certificate = byteArrayOf(1, 2, 3)
        val auth = Build.issuerAuth(
            protectedHeader = Build.encode(Build.mapOfLong(1L to (-7L), 33L to certificate.toDataItem())).toDataItem(),
            unprotected = Build.mapOfLong(33L to certificate.toDataItem()),
        )
        val decoded = MdocDecoder.decode(withAuth(auth)).documents.single().issuerSigned.issuerAuth
        assertTrue(decoded.x5Chain.single().contentEquals(certificate))
    }

    @Test
    fun `duplicate x5chain lists with different numbers of certificates conflict`(): Unit {
        val certificate = byteArrayOf(1, 2, 3)
        val auth = Build.issuerAuth(
            protectedHeader = Build.encode(Build.mapOfLong(1L to (-7L), 33L to certificate.toDataItem())).toDataItem(),
            unprotected = Build.mapOfLong(33L to Build.array(
                certificate.toDataItem(), byteArrayOf(4).toDataItem(),
            )),
        )
        val e = assertFailsWith<Refusal> { MdocDecoder.decode(withAuth(auth)) }
        assertEquals("e.input.format.mdoc.cose-conflicting-chain.f", e.error.code)
    }

    @Test
    fun `a non-numeric algorithm is malformed`() {
        val header = Build.mapOfLong(1L to "ES256".toDataItem())
        val auth = Build.issuerAuth(protectedHeader = Build.encode(header).toDataItem())
        assertTrue(shapeFailure(withAuth(auth)).contains("non-numeric algorithm"))
    }

    @Test
    fun `a protected header with no alg label declares no algorithm`() {
        val auth = Build.issuerAuth(protectedHeader = Build.encode(Build.mapOfLong(4L to 1L)).toDataItem())
        assertEquals(null, MdocDecoder.decode(withAuth(auth)).documents.single().issuerSigned.issuerAuth.algorithm)
    }

    @Test
    fun `a bare certificate outside an array is accepted, as RFC 9360 allows`() {
        val auth = Build.issuerAuth(unprotected = Build.mapOfLong(33L to ByteArray(3).toDataItem()))
        val chain = MdocDecoder.decode(withAuth(auth)).documents.single().issuerSigned.issuerAuth.x5Chain
        assertEquals(1, chain.size)
        assertEquals(3, chain.single().size)
    }

    @Test
    fun `an array of certificates is accepted`() {
        val certs = Build.array(ByteArray(2).toDataItem(), ByteArray(3).toDataItem())
        val auth = Build.issuerAuth(unprotected = Build.mapOfLong(33L to certs))
        assertEquals(2, MdocDecoder.decode(withAuth(auth)).documents.single().issuerSigned.issuerAuth.x5Chain.size)
    }

    @Test
    fun `a certificate that is not a byte string is malformed, in either form`() {
        val inArray = Build.issuerAuth(unprotected = Build.mapOfLong(33L to Build.array(1L.toDataItem())))
        assertTrue(shapeFailure(withAuth(inArray)).contains("certificate in x5chain"))
        val bare = Build.issuerAuth(unprotected = Build.mapOfLong(33L to 1L.toDataItem()))
        assertTrue(shapeFailure(withAuth(bare)).contains("x5chain is not a byte string"))
    }

    @Test
    fun `an unprotected header with no x5chain leaves the chain empty`() {
        val auth = Build.issuerAuth(unprotected = Build.mapOfLong(4L to ByteArray(1).toDataItem()))
        assertTrue(MdocDecoder.decode(withAuth(auth)).documents.single().issuerSigned.issuerAuth.x5Chain.isEmpty())
    }

    @Test
    fun `a non-numeric label in the unprotected header is not mistaken for x5chain`() {
        val auth = Build.issuerAuth(unprotected = Build.map("33" to ByteArray(1).toDataItem()))
        assertTrue(MdocDecoder.decode(withAuth(auth)).documents.single().issuerSigned.issuerAuth.x5Chain.isEmpty())
    }

    // ---------- deviceSigned ----------

    private fun withDeviceSigned(ds: org.multipaz.cbor.DataItem): ByteArray =
        Build.response(documents = Build.array(Build.document(deviceSigned = ds)))

    @Test
    fun `deviceSigned must be a map`() {
        assertTrue(shapeFailure(withDeviceSigned(Build.array())).contains("deviceSigned is not a map"))
    }

    @Test
    fun `deviceSigned must carry nameSpaces`() {
        val ds = Build.map("deviceAuth" to Build.map())
        assertTrue(shapeFailure(withDeviceSigned(ds)).contains("no nameSpaces"))
    }

    @Test
    fun `deviceSigned nameSpaces must be a tagged byte string`() {
        assertTrue(
            shapeFailure(withDeviceSigned(Build.deviceSigned(nameSpaces = "x".toDataItem())))
                .contains("not a tagged byte string"),
        )
        assertTrue(
            shapeFailure(withDeviceSigned(Build.deviceSigned(nameSpaces = Build.tagged(24, 1L.toDataItem()))))
                .contains("not tagged bytes"),
        )
    }

    @Test
    fun `deviceSigned must carry deviceAuth`() {
        val ds = Build.map("nameSpaces" to Build.tagged(24, Build.encode(Build.map()).toDataItem()))
        assertTrue(shapeFailure(withDeviceSigned(ds)).contains("no deviceAuth"))
    }

    @Test
    fun `the signature path is read when it is the one present`() {
        val ds = Build.deviceSigned(deviceAuth = Build.map("deviceSignature" to Build.array()))
        val decoded = MdocDecoder.decode(withDeviceSigned(ds)).documents.single().deviceSigned!!
        assertTrue(decoded.deviceSignature != null)
        assertTrue(decoded.deviceMac == null)
    }
}
