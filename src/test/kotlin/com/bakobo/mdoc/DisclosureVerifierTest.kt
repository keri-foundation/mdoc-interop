package com.bakobo.mdoc

import com.bakobo.mdoc.vectors.AnnexD
import kotlinx.coroutines.runBlocking
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.toDataItem
import org.multipaz.cbor.toDataItemDateTimeString
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * M3: the digests, and the arithmetic that keeps "verified" from meaning more than it does.
 *
 * The Annex D vector is the right fixture for exactly this: six of seventeen attested elements are
 * disclosed, so the withheld-versus-absent distinction is exercised by the standard's own material
 * rather than by a case we invented to make our own code look thorough.
 */
class DisclosureVerifierTest {

    private val response = hex(AnnexD.ISO_18013_5_ANNEX_D_DEVICE_RESPONSE)

    private fun annexD(): Pair<DecodedDocument, Mso> = runBlocking {
        val doc = MdocDecoder.decode(response).documents.single()
        doc to IssuerAuthVerifier.verify(doc).mso
    }

    private fun disclosures(): Disclosures = runBlocking {
        val (doc, mso) = annexD()
        DisclosureVerifier.verify(doc, mso)
    }

    // ---------- the known answer ----------

    @Test
    fun `every element ISO disclosed matches the digest ISO committed to`() {
        val result = disclosures()
        assertEquals(6, result.verifiedCount)
        assertEquals(
            setOf("family_name", "issue_date", "expiry_date", "document_number", "portrait", "driving_privileges"),
            result.verified.map { it.identifier }.toSet(),
        )
        assertTrue(result.verified.all { it.namespace == "org.iso.18013.5.1" })
    }

    @Test
    fun `the arithmetic is total, so no attested element goes unmentioned`() {
        val result = disclosures()
        assertEquals(17, result.attestedCount)
        assertEquals(6, result.verifiedCount)
        assertEquals(11, result.withheldCount)
        assertEquals(0, result.unaccountedCount)
        assertEquals(
            result.attestedCount,
            result.verifiedCount + result.withheldCount + result.unaccountedCount,
        )
    }

    @Test
    fun `withheld is reported per namespace, including one disclosed from not at all`() {
        val result = disclosures()
        assertEquals(7, result.withheld.getValue("org.iso.18013.5.1"), "13 attested, 6 shown")
        assertEquals(4, result.withheld.getValue("org.iso.18013.5.1.US"), "attested, nothing shown")
    }

    @Test
    fun `a verified value can be read back by name`() {
        val result = disclosures()
        assertEquals("Doe", assertNotNull(result.value("org.iso.18013.5.1", "family_name")).asTextOrNull())
        assertEquals(null, result.value("org.iso.18013.5.1", "not_disclosed"))
        assertEquals(null, result.value("other.namespace", "family_name"))
    }

    @Test
    fun `a value can be read as the shape it actually is, without touching a Multipaz type`() {
        // @k2zruo. Everything here goes through MdocValue; nothing in this test imports a CBOR
        // class, which is the property the type exists to give a consumer.
        val result = disclosures()
        val name = assertNotNull(result.value("org.iso.18013.5.1", "family_name"))
        assertEquals("Doe", name.asTextOrNull())
        assertEquals(null, name.asNumberOrNull())
        assertEquals(null, name.asBooleanOrNull())
        assertEquals(null, name.asBytesOrNull())
        assertEquals(null, name.asDateOrNull())
        assertEquals(null, name.asInstantOrNull())
        assertTrue(name.encoded.isNotEmpty())
        assertEquals(name.diagnostic, name.toString())

        // A tagged full date stays a date rather than becoming a string that used to be one.
        val issued = assertNotNull(result.value("org.iso.18013.5.1", "issue_date"))
        assertEquals("2019-10-20", issued.asDateOrNull())
        assertEquals(null, issued.asTextOrNull(), "a tagged date is not a text string")

        // The portrait is a JPEG, and it arrives as bytes rather than as mangled text.
        val portrait = assertNotNull(result.value("org.iso.18013.5.1", "portrait"))
        val bytes = assertNotNull(portrait.asBytesOrNull())
        assertEquals(0xFF.toByte(), bytes[0], "a JPEG starts FF D8")
        assertEquals(0xD8.toByte(), bytes[1])

        // A nested structure has no scalar reading, and says so rather than guessing.
        val privileges = assertNotNull(result.value("org.iso.18013.5.1", "driving_privileges"))
        assertEquals(null, privileges.asTextOrNull())
        assertTrue(privileges.diagnostic.contains("vehicle_category_code"))
    }

    @Test
    fun `booleans and numbers read back as themselves`(): Unit = runBlocking {
        // Annex D discloses neither, and age_over_NN -- the element a relying party most often
        // wants -- is a boolean, so the accessor would otherwise ship untested.
        for ((identifier, value) in listOf(
            "age_over_21" to true.toDataItem(),
            "age_over_65" to false.toDataItem(),
            "age_in_years" to 42L.toDataItem(),
        )) {
            val element = item(1, ByteArray(16) { 3 }, identifier, value)
            val digest = Crypto.digest(Algorithm.SHA256, element.encodedBytes)
            val mso = Signed.mso(
                valueDigests = Signed.cborMap("ns" to Signed.cborMapOfLong(1L to Bstr(digest))),
            )
            val doc = Signed.document(Signed.payloadOf(mso), nameSpaces = mapOf("ns" to listOf(element)))
            val result = DisclosureVerifier.verify(doc, IssuerAuthVerifier.verify(doc).mso)
            val read = assertNotNull(result.value("ns", identifier))
            when (identifier) {
                "age_in_years" -> {
                    assertEquals(42L, read.asNumberOrNull())
                    assertEquals(null, read.asBooleanOrNull())
                }
                else -> {
                    assertEquals(identifier == "age_over_21", read.asBooleanOrNull())
                    assertEquals(null, read.asNumberOrNull())
                }
            }
        }
    }

    @Test
    fun `a timestamp and a CBOR null each read as what they are and nothing else`(): Unit = runBlocking {
        // Two shapes the Annex D fixture does not carry. A tdate is the one element form that has a
        // time as well as a date; a CBOR null is a Simple that is neither true nor false, and a
        // boolean accessor that answered it would be inventing an answer.
        for ((identifier, value, check) in listOf(
            Triple("issued_at", "2020-10-01T13:30:02Z".toDataItemDateTimeString(), "instant"),
            Triple("nothing", Simple.NULL as DataItem, "null"),
        )) {
            val element = item(1, ByteArray(16) { 5 }, identifier, value)
            val digest = Crypto.digest(Algorithm.SHA256, element.encodedBytes)
            val mso = Signed.mso(
                valueDigests = Signed.cborMap("ns" to Signed.cborMapOfLong(1L to Bstr(digest))),
            )
            val doc = Signed.document(Signed.payloadOf(mso), nameSpaces = mapOf("ns" to listOf(element)))
            val read = assertNotNull(
                DisclosureVerifier.verify(doc, IssuerAuthVerifier.verify(doc).mso).value("ns", identifier),
            )
            if (check == "instant") {
                assertEquals("2020-10-01T13:30:02Z", assertNotNull(read.asInstantOrNull()).toString())
                assertEquals("2020-10-01T13:30:02Z", read.asDateOrNull(), "a tdate is still a date")
            } else {
                assertEquals(null, read.asBooleanOrNull(), "CBOR null is not false")
                assertEquals(null, read.asInstantOrNull())
                assertEquals(null, read.asDateOrNull())
            }
        }
    }

    // ---------- the digest is genuinely being recomputed ----------

    @Test
    fun `altering an element's value breaks its digest`() {
        val (doc, mso) = annexD()
        val e = refuse(withFirstElement(doc) { original ->
            item(original.digestId, original.random, original.elementIdentifier, "Altered".toDataItem())
        }, mso)
        assertEquals("e.proof.element.digest.f", e.error.code)
        assertTrue(e.message!!.contains("family_name"))
    }

    @Test
    fun `altering an element's salt breaks its digest, even with the value untouched`() {
        // The salt is what makes an undisclosed element unguessable. A verifier that digested only
        // the value would accept this, and would let a holder swap salts between elements.
        val (doc, mso) = annexD()
        val e = refuse(withFirstElement(doc) { original ->
            val salt = original.random.copyOf()
            salt[0] = (salt[0].toInt() xor 0x01).toByte()
            item(original.digestId, salt, original.elementIdentifier, original.elementValue)
        }, mso)
        assertEquals("e.proof.element.digest.f", e.error.code)
    }

    @Test
    fun `renaming an element breaks its digest, because the identifier is inside the wrapper`() {
        val (doc, mso) = annexD()
        val e = refuse(withFirstElement(doc) { original ->
            item(original.digestId, original.random, "given_name", original.elementValue)
        }, mso)
        assertEquals("e.proof.element.digest.f", e.error.code)
    }

    // ---------- what the issuer never committed to ----------

    @Test
    fun `an element with no digest behind it is refused rather than quietly dropped`() {
        val (doc, mso) = annexD()
        val e = refuse(withFirstElement(doc) { original ->
            item(9_999, original.random, original.elementIdentifier, original.elementValue)
        }, mso)
        assertEquals("e.proof.element.uncommitted.f", e.error.code)
    }

    @Test
    fun `a whole namespace the issuer never attested is refused`() {
        val (doc, _) = annexD()
        val mso = runBlocking {
            IssuerAuthVerifier.verify(Signed.document(Signed.payloadOf(Signed.mso()))).mso
        }
        val renamed = DecodedDocument(
            docType = doc.docType,
            issuerSigned = IssuerSigned(
                nameSpaces = mapOf("com.example.invented" to doc.issuerSigned.nameSpaces.values.first()),
                issuerAuth = doc.issuerSigned.issuerAuth,
            ),
            deviceSigned = doc.deviceSigned,
        )
        val e = refuse(renamed, mso)
        assertEquals("e.proof.element.namespace.f", e.error.code)
        assertTrue(e.message!!.contains("com.example.invented"))
    }

    @Test
    fun `two elements claiming one digest identifier are refused`() {
        val (doc, mso) = annexD()
        val items = doc.issuerSigned.nameSpaces.getValue("org.iso.18013.5.1")
        val duplicated = listOf(items[0], items[0])
        val e = refuse(withItems(doc, "org.iso.18013.5.1", duplicated), mso)
        assertEquals("e.input.format.mdoc.dup-digest-id.f", e.error.code)
    }

    // ---------- the digest algorithm ----------

    @Test
    fun `the three digests ISO admits are all computed`(): Unit = runBlocking {
        for (name in listOf("SHA-256", "SHA-384", "SHA-512")) {
            val algorithm = when (name) {
                "SHA-256" -> Algorithm.SHA256
                "SHA-384" -> Algorithm.SHA384
                else -> Algorithm.SHA512
            }
            val element = item(1, ByteArray(16) { 7 }, "family_name", "Doe".toDataItem())
            val digest = Crypto.digest(algorithm, element.encodedBytes)
            val mso = Signed.mso(
                digestAlgorithm = name.toDataItem(),
                valueDigests = Signed.cborMap("ns" to Signed.cborMapOfLong(1L to Bstr(digest))),
            )
            val doc = Signed.document(Signed.payloadOf(mso), nameSpaces = mapOf("ns" to listOf(element)))
            val verified = IssuerAuthVerifier.verify(doc)
            val result = DisclosureVerifier.verify(doc, verified.mso)
            assertEquals(1, result.verifiedCount, "for $name")
            assertEquals(0, result.withheldCount, "for $name")
        }
    }

    @Test
    fun `a digest we cannot compute is unsupported, not a proof failure`(): Unit = runBlocking {
        val mso = Signed.mso(digestAlgorithm = "SHA3-256".toDataItem())
        val doc = Signed.document(Signed.payloadOf(mso))
        val verified = IssuerAuthVerifier.verify(doc)
        val e = assertFailsWith<Refusal> { DisclosureVerifier.verify(doc, verified.mso) }
        assertEquals("e.feature.unsupported.digest.mdoc.f", e.error.code)
        assertTrue(e.message!!.contains("SHA3-256"))
    }

    // ---------- a credential disclosing nothing at all ----------

    @Test
    fun `a response disclosing no elements still accounts for what was attested`(): Unit = runBlocking {
        val doc = Signed.document(Signed.payloadOf(Signed.mso()))
        val result = DisclosureVerifier.verify(doc, IssuerAuthVerifier.verify(doc).mso)
        assertEquals(0, result.verifiedCount)
        assertEquals(1, result.withheldCount)
        assertEquals(1, result.attestedCount)
    }

    // ---------- helpers ----------

    private fun refuse(doc: DecodedDocument, mso: Mso): Refusal =
        assertFailsWith { runBlocking { DisclosureVerifier.verify(doc, mso) } }

    /** Builds an `IssuerSignedItem` whose retained bytes are the wrapper, as the decoder would. */
    private fun item(digestId: Long, random: ByteArray, identifier: String, value: DataItem): IssuerSignedItem {
        val content = Cbor.encode(
            CborMap(
                mutableMapOf(
                    "digestID".toDataItem() as DataItem to digestId.toDataItem(),
                    "random".toDataItem() as DataItem to Bstr(random),
                    "elementIdentifier".toDataItem() as DataItem to identifier.toDataItem(),
                    "elementValue".toDataItem() as DataItem to value,
                ),
                false,
            ),
        )
        return IssuerSignedItem(
            digestId, random, identifier, value,
            Cbor.encode(Tagged(24, Bstr(content))),
        )
    }

    private fun withFirstElement(
        doc: DecodedDocument,
        transform: (IssuerSignedItem) -> IssuerSignedItem,
    ): DecodedDocument {
        val items = doc.issuerSigned.nameSpaces.getValue("org.iso.18013.5.1")
        return withItems(doc, "org.iso.18013.5.1", listOf(transform(items.first())) + items.drop(1))
    }

    private fun withItems(
        doc: DecodedDocument,
        namespace: String,
        items: List<IssuerSignedItem>,
    ): DecodedDocument = DecodedDocument(
        docType = doc.docType,
        issuerSigned = IssuerSigned(
            nameSpaces = doc.issuerSigned.nameSpaces + (namespace to items),
            issuerAuth = doc.issuerSigned.issuerAuth,
        ),
        deviceSigned = doc.deviceSigned,
    )

    private fun hex(s: String) = ByteArray(s.length / 2) {
        ((Character.digit(s[it * 2], 16) shl 4) or Character.digit(s[it * 2 + 1], 16)).toByte()
    }
}
