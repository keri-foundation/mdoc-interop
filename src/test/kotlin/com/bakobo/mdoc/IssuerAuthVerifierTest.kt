package com.bakobo.mdoc

import com.bakobo.mdoc.vectors.AnnexD
import kotlinx.coroutines.runBlocking
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.toDataItem
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * M2: the issuer's signature, and the security object it protects.
 *
 * The positive case is the ISO Annex D vector verifying under the Annex D document signer — a real
 * ES256 signature produced by the standard's own committee, which is the strongest evidence
 * available that the `Sig_structure` is being built correctly. Building that structure wrong is the
 * classic COSE mistake, and it fails in a way that looks like a bad credential rather than like a
 * bad verifier.
 *
 * Every negative case is a mutation of that vector, so a failure means one thing changed.
 */
class IssuerAuthVerifierTest {

    private val response = hex(AnnexD.ISO_18013_5_ANNEX_D_DEVICE_RESPONSE)

    private fun document() = MdocDecoder.decode(response).documents.single()

    private fun verify(doc: DecodedDocument = document()) = runBlocking { IssuerAuthVerifier.verify(doc) }

    private fun refusal(doc: DecodedDocument): Refusal =
        assertFailsWith { runBlocking { IssuerAuthVerifier.verify(doc) } }

    // ---------- the known answer ----------

    @Test
    fun `the Annex D signature verifies under the Annex D document signer`() {
        val verified = verify()
        // RFC 4514 order, most specific last -- the Annex D document signer, as ISO issued it.
        assertEquals("C=US,CN=utopia ds", verified.suppliedSignerCertificate.subject.name)
        assertEquals("C=US,CN=utopia iaca", verified.suppliedSignerCertificate.issuer.name)
    }

    @Test
    fun `the security object it protects is the one ISO published`() {
        val mso = verify().mso
        assertEquals("1.0", mso.version)
        assertEquals("SHA-256", mso.digestAlgorithm)
        assertEquals("org.iso.18013.5.1.mDL", mso.docType)

        // Seventeen attested elements across two namespaces, against six disclosed. M3 judges the
        // gap; M2 only has to read it correctly.
        assertEquals(setOf("org.iso.18013.5.1", "org.iso.18013.5.1.US"), mso.valueDigests.keys)
        assertEquals(13, mso.valueDigests.getValue("org.iso.18013.5.1").size)
        assertEquals(4, mso.valueDigests.getValue("org.iso.18013.5.1.US").size)
        assertEquals(17, mso.attestedElementCount)
        assertTrue(mso.valueDigests.getValue("org.iso.18013.5.1").values.all { it.size == 32 })
    }

    @Test
    fun `the validity window is the one ISO published, and it closed in 2021`() {
        val validity = verify().mso.validity
        assertEquals("2020-10-01T13:30:02Z", validity.signed.toString())
        assertEquals("2020-10-01T13:30:02Z", validity.validFrom.toString())
        assertEquals("2021-10-01T13:30:02Z", validity.validUntil.toString())
        assertEquals(null, validity.expectedUpdate)
        assertTrue(validity.validUntil < validity.signed.plus(kotlin.time.Duration.parse("400d")))
    }

    @Test
    fun `the security object carries the device key that M6 will need`() {
        assertNotNull(verify().mso.deviceKey)
    }

    // ---------- the signature is actually being checked ----------

    @Test
    fun `flipping one bit of the signature is refused`() {
        val doc = document()
        val broken = doc.issuerSigned.issuerAuth.signature.copyOf()
        broken[0] = (broken[0].toInt() xor 0x01).toByte()
        val e = refusal(withAuth(doc, signature = broken))
        assertEquals("e.proof.issuer-auth.sig.f", e.error.code)
    }

    @Test
    fun `flipping one bit of the signed payload is refused`() {
        val doc = document()
        val broken = doc.issuerSigned.issuerAuth.payload.copyOf()
        broken[broken.size - 1] = (broken[broken.size - 1].toInt() xor 0x01).toByte()
        val e = refusal(withAuth(doc, payload = broken))
        assertEquals("e.proof.issuer-auth.sig.f", e.error.code)
    }

    @Test
    fun `altering the protected header is refused, because COSE signs it too`() {
        // The header is inside Sig_structure. A verifier that forgot to include it would accept
        // this, and would also accept an algorithm substitution.
        val doc = document()
        val broken = Cbor.encode(mapOfLong(1L to (-35L)))
        val e = refusal(withAuth(doc, protectedHeader = broken))
        assertEquals("e.proof.issuer-auth.sig.f", e.error.code)
    }

    @Test
    fun `a signature of the wrong length is refused rather than crashing the parser`() {
        val e = refusal(withAuth(document(), signature = ByteArray(63)))
        assertEquals("e.proof.issuer-auth.sig.f", e.error.code)
    }

    @Test
    fun `a signature that is well-formed but made by another key is refused`() {
        // r and s swapped: same length, same encoding, wrong signature.
        val doc = document()
        val original = doc.issuerSigned.issuerAuth.signature
        val swapped = original.copyOfRange(32, 64) + original.copyOfRange(0, 32)
        val e = refusal(withAuth(doc, signature = swapped))
        assertEquals("e.proof.issuer-auth.sig.f", e.error.code)
    }

    // ---------- the signer ----------

    @Test
    fun `a response with no certificate is refused, since there is nothing to verify under`() {
        val e = refusal(withAuth(document(), chain = emptyList()))
        assertEquals("e.input.missing.mdoc.signer.f", e.error.code)
    }

    @Test
    fun `a certificate that will not parse is refused`() {
        val e = refusal(withAuth(document(), chain = listOf(ByteArray(8) { 0x41 })))
        assertEquals("e.input.format.mdoc.signer.f", e.error.code)
    }

    // ---------- the algorithm ----------

    @Test
    fun `an algorithm outside the set we verify is unsupported, not a proof failure`() {
        val e = refusal(withAuth(document(), algorithm = -8L))   // EdDSA
        assertEquals("e.feature.unsupported.alg.cose.f", e.error.code)
        assertTrue(e.message!!.contains("-8"))
    }

    @Test
    fun `unsupported algorithm refuses before an unreadable signer certificate`() {
        val e = refusal(withAuth(document(), algorithm = -8L, chain = listOf(byteArrayOf(0x00))))
        assertEquals("e.feature.unsupported.alg.cose.f", e.error.code)
    }

    @Test
    fun `a missing algorithm is reported as unsupported and names that it was absent`() {
        val e = refusal(withAuth(document(), algorithm = null))
        assertEquals("e.feature.unsupported.alg.cose.f", e.error.code)
        assertTrue(e.message!!.contains("none"))
    }

    @Test
    fun `the stronger curves are accepted by the table, even though Annex D uses the weakest`() {
        // Asserted on the mapping rather than on a signature: there is no ISO known-answer vector
        // for ES384 or ES512, so claiming a verified signature for them would be claiming more
        // than has been shown.
        val doc = document()
        for (alg in listOf(-35L, -36L)) {
            val e = refusal(withAuth(doc, algorithm = alg))
            assertEquals(
                "e.proof.issuer-auth.sig.f",
                e.error.code,
                "COSE $alg should reach the signature check rather than be refused as unsupported",
            )
        }
    }

    // ---------- the security object, read only after the signature holds ----------

    @Test
    fun `the docType in the document must match the one the issuer attested`() {
        val doc = document()
        val substituted = DecodedDocument(
            docType = "org.iso.18013.5.1.SomethingElse",
            issuerSigned = doc.issuerSigned,
            deviceSigned = doc.deviceSigned,
        )
        val e = refusal(substituted)
        assertEquals("e.proof.issuer-auth.doctype.f", e.error.code)
        assertTrue(e.message!!.contains("org.iso.18013.5.1.mDL"))
    }

    @Test
    fun `a malformed security object under a good signature is reported as the issuer's output`() {
        // Signed with a key we generate, so the signature genuinely verifies and the MSO parse is
        // what fails. Without this the MSO-shape branches would only be reachable by a caller who
        // could also forge a signature, which is to say not reachable at all.
        for ((payload, fragment) in malformedPayloads()) {
            val doc = runBlocking { Signed.document(payload) }
            val e = refusal(doc)
            assertEquals("e.input.format.mdoc.mso.f", e.error.code, "for: $fragment")
            assertTrue(e.message!!.contains(fragment), "expected '$fragment' in: ${e.message}")
        }
    }

    private fun malformedPayloads(): List<Pair<ByteArray, String>> {
        val goodMso = Cbor.encode(
            CborMap(
                mutableMapOf(
                    "version".toDataItem() as DataItem to "1.0".toDataItem(),
                    "digestAlgorithm".toDataItem() as DataItem to "SHA-256".toDataItem(),
                    "docType".toDataItem() as DataItem to "d".toDataItem(),
                ),
                false,
            ),
        )
        return listOf(
            byteArrayOf(0x1C) to "signed payload is not CBOR",
            Cbor.encode(1L.toDataItem()) to "not a tagged value",
            Cbor.encode(Tagged(25, Bstr(goodMso))) to "tag 25",
            Cbor.encode(Tagged(24, 1L.toDataItem())) to "tagged content is not a byte string",
            Cbor.encode(Tagged(24, Bstr(byteArrayOf(0x1C)))) to "security object is not CBOR",
            Cbor.encode(Tagged(24, Bstr(Cbor.encode(CborArray(mutableListOf(), false))))) to
                "security object is not a map",
        )
    }

    // ---------- helpers: rebuild a document around a mutated issuerAuth ----------

    private fun withAuth(
        doc: DecodedDocument,
        protectedHeader: ByteArray = doc.issuerSigned.issuerAuth.protectedHeader,
        payload: ByteArray = doc.issuerSigned.issuerAuth.payload,
        signature: ByteArray = doc.issuerSigned.issuerAuth.signature,
        chain: List<ByteArray> = doc.issuerSigned.issuerAuth.x5Chain,
        algorithm: Long? = doc.issuerSigned.issuerAuth.algorithm,
    ): DecodedDocument = DecodedDocument(
        docType = doc.docType,
        issuerSigned = IssuerSigned(
            nameSpaces = doc.issuerSigned.nameSpaces,
            issuerAuth = IssuerAuth(algorithm, chain, protectedHeader, payload, signature),
        ),
        deviceSigned = doc.deviceSigned,
    )

    private fun mapOfLong(vararg entries: Pair<Long, Long>): DataItem =
        CborMap(
            entries.associate { (k, v) -> k.toDataItem() as DataItem to v.toDataItem() as DataItem }
                .toMutableMap(),
            false,
        )

    private fun hex(s: String) = ByteArray(s.length / 2) {
        ((Character.digit(s[it * 2], 16) shl 4) or Character.digit(s[it * 2 + 1], 16)).toByte()
    }
}
