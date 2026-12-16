package com.bakobo.mdoc

import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.toDataItem
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Named hostile rows against the whole evidence pipeline. Annex D proves the positive signature,
 * digest and MAC behavior in the focused suites; Signed builds only the mutations Annex D lacks.
 * Each row checks the *evidence record's* refusing step and code, not merely an exception.
 */
class MdocAttackCorpusTest {
    private val judged = Instant.parse("2020-09-01T00:00:00Z")

    private suspend fun verdict(
        minted: Signed.Minted,
        bytes: ByteArray,
        session: SessionContext? = null,
        anchors: TrustAnchors = TrustAnchors.of(listOf(minted.root.encoded.toByteArray())),
        limits: DecodeLimits = DecodeLimits.DEFAULT,
    ): Verdict = MdocVerifier.verify(VerificationRequest(bytes, anchors, judged, session, limits))

    private fun assertRefused(verdict: Verdict, step: String, code: String) {
        assertFalse(verdict.verified)
        val refused = Evidence.of(verdict)["checks"]!!.jsonArray.map { it.jsonObject }
            .single { it["outcome"]!!.jsonPrimitive.content == "refused" }
        assertEquals(step, refused["name"]!!.jsonPrimitive.content)
        assertEquals(code, refused["code"]!!.jsonPrimitive.content)
        assertTrue(refused["detail"]!!.jsonPrimitive.content.isNotBlank())
    }

    private suspend fun edited(bytes: ByteArray, edit: suspend (CborMap) -> Unit): ByteArray {
        val root = Cbor.decode(bytes) as CborMap
        edit(root)
        return Cbor.encode(root)
    }

    private fun document(root: CborMap): CborMap =
        ((root.getOrNull("documents") as CborArray).items.single() as CborMap)

    private fun auth(root: CborMap): CborArray =
        ((document(root).getOrNull("issuerSigned") as CborMap).getOrNull("issuerAuth") as CborArray)

    private fun namespaces(root: CborMap): CborMap =
        ((document(root).getOrNull("issuerSigned") as CborMap).getOrNull("nameSpaces") as CborMap)

    private fun firstItems(root: CborMap): CborArray =
        namespaces(root).getOrNull("org.iso.18013.5.1") as CborArray

    private fun changeFirstItem(root: CborMap, change: (CborMap) -> Unit) {
        val items = firstItems(root)
        val encoded = (items.items.first() as Tagged).taggedItem as Bstr
        val inner = Cbor.decode(encoded.value) as CborMap
        change(inner)
        items.items[0] = Tagged(24, Bstr(Cbor.encode(inner)))
    }

    private suspend fun signedMso(minted: Signed.Minted, mso: DataItem): ByteArray =
        signedMsoBytes(minted, Cbor.encode(mso))

    private suspend fun signedMsoBytes(minted: Signed.Minted, msoBytes: ByteArray): ByteArray =
        edited(Signed.responseBytes(minted)) { root ->
            val auth = auth(root)
            val protected = (auth.items[0] as Bstr).value
            val payload = Cbor.encode(Tagged(24, Bstr(msoBytes)))
            auth.items[2] = Bstr(payload)
            auth.items[3] = Bstr(Crypto.sign(
                minted.signerKey, Algorithm.ES256, Signed.sigStructure(protected, payload),
            ).toCoseEncoded())
        }

    @Test fun `COSE algorithm outside allowlist is refused at issuer signature`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) { auth(it).items[0] = Bstr(Cbor.encode(Build.mapOfLong(1L to (-8L)))) }
        assertRefused(verdict(minted, bytes), MdocVerifier.ISSUER_SIGNATURE, "e.feature.unsupported.alg.cose.f")
    }

    @Test fun `COSE algorithm absent is refused at issuer signature`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) { auth(it).items[0] = Bstr(Cbor.encode(Build.map())) }
        assertRefused(verdict(minted, bytes), MdocVerifier.ISSUER_SIGNATURE, "e.feature.unsupported.alg.cose.f")
    }

    @Test fun `COSE algorithm only in unprotected header is refused at decode`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) {
            auth(it).items[0] = Bstr(Cbor.encode(Build.map()))
            auth(it).items[1] = Build.mapOfLong(1L to (-7L), 33L to (auth(it).items[1] as CborMap).getOrNull(33L)!!)
        }
        assertRefused(verdict(minted, bytes), MdocVerifier.DECODED, "e.input.format.mdoc.cose-unprotected-alg.f")
    }

    @Test fun `conflicting COSE algorithms are refused at decode`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) {
            auth(it).items[1] = Build.mapOfLong(1L to (-35L), 33L to (auth(it).items[1] as CborMap).getOrNull(33L)!!)
        }
        assertRefused(verdict(minted, bytes), MdocVerifier.DECODED, "e.input.format.mdoc.cose-unprotected-alg.f")
    }

    @Test fun `x5chain moved to protected header without resigning is refused at issuer signature`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) {
            val chain = (auth(it).items[1] as CborMap).getOrNull(33L)!!
            auth(it).items[0] = Bstr(Cbor.encode(Build.mapOfLong(1L to (-7L), 33L to chain)))
            auth(it).items[1] = Build.mapOfLong()
        }
        assertRefused(verdict(minted, bytes), MdocVerifier.ISSUER_SIGNATURE, "e.proof.issuer-auth.sig.f")
    }

    @Test fun `x5chain duplicated with different certificate is refused at decode`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) {
            auth(it).items[0] = Bstr(Cbor.encode(Build.mapOfLong(1L to (-7L), 33L to Bstr(byteArrayOf(1)))))
        }
        assertRefused(verdict(minted, bytes), MdocVerifier.DECODED, "e.input.format.mdoc.cose-conflicting-chain.f")
    }

    @Test fun `x5chain in protected header with a valid signature is accepted`(): Unit = runBlocking {
        // Annex D exercises unprotected x5chain; RFC 9360 permits the protected placement. The
        // signed test fixture checks only that the same verification path works in that location.
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) {
            val auth = auth(it)
            val chain = (auth.items[1] as CborMap).getOrNull(33L)!!
            val protected = Cbor.encode(Build.mapOfLong(1L to (-7L), 33L to chain))
            val payload = (auth.items[2] as Bstr).value
            auth.items[0] = Bstr(protected)
            auth.items[1] = Build.mapOfLong()
            auth.items[3] = Bstr(Crypto.sign(
                minted.signerKey, Algorithm.ES256, Signed.sigStructure(protected, payload),
            ).toCoseEncoded())
        }
        val result = verdict(minted, bytes)
        assertTrue(result.verified)
        assertEquals("passed", Evidence.of(result)["checks"]!!.jsonArray
            .single { it.jsonObject["name"]!!.jsonPrimitive.content == MdocVerifier.ISSUER_SIGNATURE }
            .jsonObject["outcome"]!!.jsonPrimitive.content)
    }

    @Test fun `unprotected x5chain certificate substitution is refused at issuer signature`(): Unit = runBlocking {
        val minted = Signed.chain()
        val foreign = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) {
            auth(it).items[1] = Build.mapOfLong(33L to Bstr(foreign.signer.encoded.toByteArray()))
        }
        assertRefused(verdict(minted, bytes), MdocVerifier.ISSUER_SIGNATURE, "e.proof.issuer-auth.sig.f")
    }

    @Test fun `COSE protected header not a byte string map is refused at decode`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) { auth(it).items[0] = Build.map() }
        assertRefused(verdict(minted, bytes), MdocVerifier.DECODED, "e.input.format.mdoc.shape.f")
    }

    @Test fun `COSE protected byte string containing an array is refused at decode`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) { auth(it).items[0] = Bstr(Cbor.encode(Build.array())) }
        assertRefused(verdict(minted, bytes), MdocVerifier.DECODED, "e.input.format.mdoc.shape.f")
    }

    @Test fun `non-map COSE unprotected header is refused with a protected chain`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) {
            val chain = (auth(it).items[1] as CborMap).getOrNull(33L)!!
            auth(it).items[0] = Bstr(Cbor.encode(Build.mapOfLong(1L to (-7L), 33L to chain)))
            auth(it).items[1] = Build.array()
        }
        assertRefused(verdict(minted, bytes), MdocVerifier.DECODED, "e.input.format.mdoc.shape.f")
    }

    @Test fun `duplicate protected COSE x5chain labels are refused at decode`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) {
            val chain = (auth(it).items[1] as CborMap).getOrNull(33L)!!
            val encodedChain = Cbor.encode(chain)
            auth(it).items[0] = Bstr(byteArrayOf(0xA3.toByte(), 0x01, 0x26, 0x18, 0x21) +
                encodedChain + byteArrayOf(0x18, 0x21) + encodedChain)
        }
        assertRefused(verdict(minted, bytes), MdocVerifier.DECODED, "e.input.format.mdoc.cose-dup-key.f")
    }

    @Test fun `IssuerSignedItem value tampering is refused at element digests`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) { changeFirstItem(it) { item -> item.items["elementValue".toDataItem()] = "Mallory".toDataItem() } }
        assertRefused(verdict(minted, bytes), MdocVerifier.ELEMENT_DIGESTS, "e.proof.element.digest.f")
    }

    @Test fun `IssuerSignedItem digestID changed to another element is refused`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) { changeFirstItem(it) { item -> item.items["digestID".toDataItem()] = 1L.toDataItem() } }
        assertRefused(verdict(minted, bytes), MdocVerifier.ELEMENT_DIGESTS, "e.proof.element.digest.f")
    }

    @Test fun `IssuerSignedItem salt tampering is refused at element digests`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) { changeFirstItem(it) { item -> item.items["random".toDataItem()] = Bstr(ByteArray(16) { 9 }) } }
        assertRefused(verdict(minted, bytes), MdocVerifier.ELEMENT_DIGESTS, "e.proof.element.digest.f")
    }

    @Test fun `same element disclosed twice is refused at element digests`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) { firstItems(it).items.add(firstItems(it).items.first()) }
        assertRefused(verdict(minted, bytes), MdocVerifier.ELEMENT_DIGESTS, "e.input.format.mdoc.dup-digest-id.f")
    }

    @Test fun `element in unattested namespace is refused at element digests`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = edited(Signed.responseBytes(minted)) {
            val namespaces = namespaces(it)
            val items = namespaces.getOrNull("org.iso.18013.5.1")!!
            namespaces.items.remove("org.iso.18013.5.1".toDataItem())
            namespaces.items["attacker.namespace".toDataItem()] = items
        }
        assertRefused(verdict(minted, bytes), MdocVerifier.ELEMENT_DIGESTS, "e.proof.element.namespace.f")
    }

    @Test fun `MSO digest algorithm outside allowlist is refused at element digests`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = signedMso(minted, Signed.mso(digestAlgorithm = "SHA3-256".toDataItem()))
        assertRefused(verdict(minted, bytes), MdocVerifier.ELEMENT_DIGESTS, "e.feature.unsupported.digest.mdoc.f")
    }

    @Test fun `MSO docType mismatch is refused at issuer signature`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = signedMso(minted, Signed.mso(docType = "wrong.type".toDataItem()))
        assertRefused(verdict(minted, bytes), MdocVerifier.ISSUER_SIGNATURE, "e.proof.issuer-auth.doctype.f")
    }

    @Test fun `MSO valueDigests duplicate digest ID is refused at issuer signature`(): Unit = runBlocking {
        val minted = Signed.chain()
        val original = Cbor.encode(Signed.mso())
        val prefix = byteArrayOf(0xA1.toByte(), 0x01, 0x58, 0x20)
        val start = original.indices.first { at ->
            at + prefix.size <= original.size && prefix.indices.all { original[at + it] == prefix[it] }
        }
        val entry = original.copyOfRange(start + 1, start + 36)
        val duplicate = original.copyOfRange(0, start) + byteArrayOf(0xA2.toByte()) + entry + entry +
            original.copyOfRange(start + 36, original.size)
        assertRefused(verdict(minted, signedMsoBytes(minted, duplicate)), MdocVerifier.ISSUER_SIGNATURE,
            "e.input.format.mdoc.mso.dup-key.f")
    }

    @Test fun `different SessionTranscript is refused at device authentication`(): Unit = runBlocking {
        val minted = Signed.chain()
        val presented = Signed.presented(minted)
        val other = Cbor.encode(Tagged(24, Bstr(Cbor.encode("another session".toDataItem()))))
        assertRefused(verdict(minted, presented.response, SessionContext.of(other, presented.readerKey)),
            MdocVerifier.DEVICE_AUTHENTICATED, "e.proof.device-auth.mac.f")
    }

    @Test fun `wrong reader key is refused at device authentication`(): Unit = runBlocking {
        val minted = Signed.chain()
        val presented = Signed.presented(minted)
        assertRefused(verdict(minted, presented.response, SessionContext.of(presented.transcript, Signed.key())),
            MdocVerifier.DEVICE_AUTHENTICATED, "e.proof.device-auth.mac.f")
    }

    @Test fun `response exactly at maxBytes passes the size gate`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = Signed.responseBytes(minted)
        val result = verdict(minted, bytes, limits = DecodeLimits(bytes.size, 32))
        assertEquals("passed", Evidence.of(result)["checks"]!!.jsonArray.first().jsonObject["outcome"]!!.jsonPrimitive.content)
    }

    @Test fun `response one byte past maxBytes is refused before decode`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = Signed.responseBytes(minted)
        assertRefused(verdict(minted, bytes, limits = DecodeLimits(bytes.size - 1, 32)),
            MdocVerifier.DECODED, "e.input.range.mdoc.size.f")
    }

    @Test fun `nesting exactly at maxDepth reaches shape check`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = ByteArray(32) { 0x81.toByte() } + byteArrayOf(0)
        assertRefused(verdict(minted, bytes), MdocVerifier.DECODED, "e.input.format.mdoc.shape.f")
    }

    @Test fun `nesting one past maxDepth is refused before decode`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = ByteArray(33) { 0x81.toByte() } + byteArrayOf(0)
        assertRefused(verdict(minted, bytes), MdocVerifier.DECODED, "e.input.range.mdoc.depth.f")
    }

    @Test fun `huge declared byte string length is refused before allocation`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = byteArrayOf(0x5B, 0x7F, 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(),
            0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte())
        assertRefused(verdict(minted, bytes), MdocVerifier.DECODED, "e.input.format.mdoc.cbor.f")
    }

    @Test fun `indefinite byte string hiding a huge length is refused before allocation`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = byteArrayOf(0x5F, 0x5B, 0x7F, 0xFF.toByte(), 0xFF.toByte(),
            0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte())
        assertRefused(verdict(minted, bytes), MdocVerifier.DECODED, "e.input.format.mdoc.cbor.f")
    }

    @Test fun `untrusted signer is refused at signer trust`(): Unit = runBlocking {
        val trusted = Signed.chain()
        val foreign = Signed.chain(rootName = "CN=foreign iaca,C=US")
        assertRefused(verdict(trusted, Signed.responseBytes(foreign)), MdocVerifier.SIGNER_TRUSTED,
            "e.party.signer.untrusted.f")
    }
}
