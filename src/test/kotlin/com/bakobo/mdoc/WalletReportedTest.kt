package com.bakobo.mdoc

import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.multipaz.cbor.toDataItem
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * What the wallet says it could not return: decoded, reported, and never acted on (`this.i`
 * @gysltj).
 *
 * The temptation with these fields is to fold them into the disclosure accounting, because they
 * look like an explanation for a withheld element. They are not the same kind of thing. Nothing
 * signs them, they sit outside everything the issuer committed to, and they are chosen by the same
 * party that chose what to send — so they are testimony, and a verdict that let them change it
 * would be letting an unauthenticated field vote.
 */
class WalletReportedTest {

    private fun errorMap(vararg entries: Pair<String, Long>) =
        Build.map(*entries.map { it.first to it.second.toDataItem() }.toTypedArray())

    @Test
    fun `a document's element errors are decoded and kept per namespace`() {
        val errors = Build.map(
            "org.iso.18013.5.1" to errorMap("portrait" to 0L, "signature_usual_mark" to 42L),
        )
        val bytes = Build.response(documents = Build.array(Build.document(errors = errors)))
        val document = MdocDecoder.decode(bytes).documents.single()
        assertEquals(setOf("org.iso.18013.5.1"), document.errors.keys)
        assertEquals(0L, document.errors.getValue("org.iso.18013.5.1")["portrait"])
        assertEquals(42L, document.errors.getValue("org.iso.18013.5.1")["signature_usual_mark"])
    }

    @Test
    fun `document errors are decoded, and a response may carry them alongside a document`() {
        val bytes = Build.response(
            documentErrors = Build.array(errorMap("org.iso.23220.photoID.1" to 7L)),
        )
        val response = MdocDecoder.decode(bytes)
        assertEquals(1, response.documents.size, "the document we asked about still arrived")
        assertEquals(listOf(mapOf("org.iso.23220.photoID.1" to 7L)), response.documentErrors)
    }

    @Test
    fun `a response with neither reports neither, rather than reporting nothing`() {
        val response = MdocDecoder.decode(Build.response())
        assertTrue(response.documentErrors.isEmpty())
        assertTrue(response.documents.single().errors.isEmpty())
    }

    @Test
    fun `the evidence record carries it in its own section, apart from the disclosure counts`(): Unit =
        kotlinx.coroutines.runBlocking {
            // The structural separation is the decision (@gysltj). A reader scanning the disclosure
            // numbers must not pick up an unsigned field along the way and take it for something
            // the issuer said.
            val minted = Signed.chain()
            val bytes = Signed.responseBytes(minted)
            val verdict = MdocVerifier.verify(
                VerificationRequest(
                    bytes,
                    TrustAnchors.of(listOf(minted.root.encoded.toByteArray())),
                    kotlin.time.Instant.parse("2020-09-01T00:00:00Z"),
                ),
            )
            val evidence = Evidence.of(verdict)
            val reported = evidence["walletReported"]!!.jsonObject
            assertEquals(0, reported["documentErrors"]!!.jsonArray.size)
            assertEquals(0, reported["elementErrors"]!!.jsonArray.size)

            // And it is nowhere near the counts, which are the issuer's word.
            val disclosure = evidence["disclosure"]!!.jsonObject
            assertTrue(!disclosure.containsKey("documentErrors"))
            assertTrue(!disclosure.containsKey("elementErrors"))
        }

    // ---------- misshapen testimony is still refused, because it is still input ----------

    @Test
    fun `errors of the wrong shape are refused rather than skipped`() {
        for ((errors, fragment) in listOf(
            "not a map".toDataItem() to "errors is not a map",
            Build.mapOfLong(1L to errorMap("x" to 1L)) to "errors namespace is not a text string",
            Build.map("ns" to "not a map".toDataItem()) to "errors for ns is not a map",
            Build.map("ns" to Build.mapOfLong(1L to 1L.toDataItem())) to "errors key in ns is not an element",
            Build.map("ns" to Build.map("x" to "not a number".toDataItem())) to "errors code for x is not a number",
        )) {
            val bytes = Build.response(documents = Build.array(Build.document(errors = errors)))
            val e = assertFailsWith<Refusal> { MdocDecoder.decode(bytes) }
            assertEquals("e.input.format.mdoc.shape.f", e.error.code)
            assertTrue(e.message!!.contains(fragment), "expected '$fragment' in: ${e.message}")
        }
    }

    @Test
    fun `documentErrors of the wrong shape are refused rather than skipped`() {
        for ((errors, fragment) in listOf(
            "not an array".toDataItem() to "documentErrors is not an array",
            Build.array("not a map".toDataItem()) to "documentErrors entry is not a map",
            Build.array(Build.mapOfLong(1L to 1L.toDataItem())) to "documentErrors key is not a document type",
            Build.array(Build.map("d" to "no".toDataItem())) to "documentErrors code for d is not a number",
        )) {
            val e = assertFailsWith<Refusal> { MdocDecoder.decode(Build.response(documentErrors = errors)) }
            assertEquals("e.input.format.mdoc.shape.f", e.error.code)
            assertTrue(e.message!!.contains(fragment), "expected '$fragment' in: ${e.message}")
        }
    }
}
