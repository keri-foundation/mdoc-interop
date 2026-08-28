package com.bakobo.mdoc

import com.bakobo.mdoc.vectors.AnnexD
import kotlinx.coroutines.runBlocking
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.toDataItem
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPrivateKeyDoubleCoordinate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * M6: the device took part in this exchange.
 *
 * The MAC path has an ISO known answer and the signature path does not, and the two are not
 * presented here as though they were equally well founded. The MAC test reproduces the exact tag
 * ISO published, `e99521a8…`, from ISO's own ephemeral reader key and session transcript. The
 * signature test is proved against material we minted, which shows the structure is *self*
 * consistent and nothing more.
 */
class DeviceAuthVerifierTest {

    private fun hex(s: String) = ByteArray(s.length / 2) {
        ((Character.digit(s[it * 2], 16) shl 4) or Character.digit(s[it * 2 + 1], 16)).toByte()
    }

    private val transcriptBytes = hex(AnnexD.ISO_18013_5_ANNEX_D_SESSION_TRANSCRIPT_BYTES)

    private fun readerKey(): EcPrivateKey = EcPrivateKeyDoubleCoordinate(
        EcCurve.P256,
        hex(AnnexD.ISO_18013_5_ANNEX_D_EPHEMERAL_READER_KEY_D),
        hex(AnnexD.ISO_18013_5_ANNEX_D_EPHEMERAL_READER_KEY_X),
        hex(AnnexD.ISO_18013_5_ANNEX_D_EPHEMERAL_READER_KEY_Y),
    )

    private fun annexD(): Pair<DecodedDocument, Mso> = runBlocking {
        val doc = MdocDecoder.decode(hex(AnnexD.ISO_18013_5_ANNEX_D_DEVICE_RESPONSE)).documents.single()
        doc to IssuerAuthVerifier.verify(doc).mso
    }

    private fun session(
        bytes: ByteArray = transcriptBytes,
        key: EcPrivateKey? = readerKey(),
    ) = SessionContext.of(bytes, key)

    // ---------- the ISO known answer ----------

    @Test
    fun `ISO's device MAC verifies from ISO's ephemeral reader key and session transcript`(): Unit =
        runBlocking {
            val (doc, mso) = annexD()
            val result = DeviceAuthVerifier.verify(doc, mso, session())
            assertEquals(DeviceAuthMethod.MAC, result.method)
        }

    @Test
    fun `a different session transcript does not verify, which is the whole point of it`(): Unit =
        runBlocking {
            // Replay: the same response, presented into a different session. If this passed, a
            // captured presentation would be reusable against any other relying party.
            val (doc, mso) = annexD()
            val other = Cbor.encode(Tagged(24, Bstr(Cbor.encode("a different session".toDataItem()))))
            val e = assertFailsWith<Refusal> {
                DeviceAuthVerifier.verify(doc, mso, session(bytes = other))
            }
            assertEquals("e.proof.device-auth.mac.f", e.error.code)
        }

    @Test
    fun `another reader's ephemeral key does not verify`(): Unit = runBlocking {
        val (doc, mso) = annexD()
        val stranger = Crypto.createEcPrivateKey(EcCurve.P256)
        val e = assertFailsWith<Refusal> {
            DeviceAuthVerifier.verify(doc, mso, session(key = stranger))
        }
        assertEquals("e.proof.device-auth.mac.f", e.error.code)
    }

    @Test
    fun `altering the device-signed namespaces breaks the MAC`(): Unit = runBlocking {
        val (doc, mso) = annexD()
        val tampered = DecodedDocument(
            docType = doc.docType,
            issuerSigned = doc.issuerSigned,
            deviceSigned = DeviceSigned(
                nameSpacesBytes = Cbor.encode(Cbor.decode(doc.deviceSigned!!.nameSpacesBytes)) + byteArrayOf(),
                deviceSignature = null,
                deviceMac = doc.deviceSigned.deviceMac,
            ),
        )
        // The re-encoding is byte-identical, so this must still pass -- proving the next assertion
        // is about the change and not about the round trip.
        DeviceAuthVerifier.verify(tampered, mso, session())

        val broken = DecodedDocument(
            docType = doc.docType,
            issuerSigned = doc.issuerSigned,
            deviceSigned = DeviceSigned(
                nameSpacesBytes = Cbor.encode(Cbor.decode(doc.deviceSigned.nameSpacesBytes)) + byteArrayOf(0x00),
                deviceSignature = null,
                deviceMac = doc.deviceSigned.deviceMac,
            ),
        )
        assertEquals(
            "e.proof.device-auth.mac.f",
            assertFailsWith<Refusal> { DeviceAuthVerifier.verify(broken, mso, session()) }.error.code,
        )
    }

    @Test
    fun `presenting the document as another docType breaks the MAC`(): Unit = runBlocking {
        val (doc, mso) = annexD()
        val relabelled = DecodedDocument("org.iso.18013.5.1.other", doc.issuerSigned, doc.deviceSigned)
        val e = assertFailsWith<Refusal> { DeviceAuthVerifier.verify(relabelled, mso, session()) }
        assertEquals("e.proof.device-auth.mac.f", e.error.code)
    }

    @Test
    fun `the MAC path without a reader key is refused, rather than skipped`() {
        val (doc, mso) = annexD()
        val e = assertFailsWith<Refusal> {
            runBlocking { DeviceAuthVerifier.verify(doc, mso, session(key = null)) }
        }
        assertEquals("e.input.missing.mdoc.reader-key.f", e.error.code)
    }

    // ---------- the signature path, with no ISO answer to check against ----------

    @Test
    fun `a device signature verifies under the key the issuer committed to`(): Unit = runBlocking {
        // Minted, and it proves only self-consistency: ISO published no signature-path vector, so
        // this cannot be a known-answer test however it is written (`this.i` @a7dett).
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val doc = documentSignedBy(deviceKey)
        val mso = msoWithDeviceKey(deviceKey)
        val result = DeviceAuthVerifier.verify(doc, mso, session(key = null))
        assertEquals(DeviceAuthMethod.SIGNATURE, result.method)
    }

    @Test
    fun `a device signature made by another key is refused`(): Unit = runBlocking {
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val doc = documentSignedBy(Crypto.createEcPrivateKey(EcCurve.P256))
        val e = assertFailsWith<Refusal> {
            DeviceAuthVerifier.verify(doc, msoWithDeviceKey(deviceKey), session(key = null))
        }
        assertEquals("e.proof.device-auth.sig.f", e.error.code)
    }

    @Test
    fun `a device signature that is not well-formed is refused`(): Unit = runBlocking {
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val doc = documentSignedBy(deviceKey, signature = ByteArray(63))
        val e = assertFailsWith<Refusal> {
            DeviceAuthVerifier.verify(doc, msoWithDeviceKey(deviceKey), session(key = null))
        }
        assertEquals("e.proof.device-auth.sig.f", e.error.code)
    }

    @Test
    fun `a device signature algorithm we do not verify is unsupported`(): Unit = runBlocking {
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val doc = documentSignedBy(deviceKey, algorithm = -8L)
        val e = assertFailsWith<Refusal> {
            DeviceAuthVerifier.verify(doc, msoWithDeviceKey(deviceKey), session(key = null))
        }
        assertEquals("e.feature.unsupported.alg.cose.f", e.error.code)
    }

    @Test
    fun `a device signature with an empty protected header declares no algorithm`(): Unit = runBlocking {
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val doc = documentSignedBy(deviceKey, protectedHeader = ByteArray(0))
        val e = assertFailsWith<Refusal> {
            DeviceAuthVerifier.verify(doc, msoWithDeviceKey(deviceKey), session(key = null))
        }
        assertEquals("e.feature.unsupported.alg.cose.f", e.error.code)
        assertTrue(e.message!!.contains("none"))
    }

    @Test
    fun `a protected header with no algorithm label declares none either`(): Unit = runBlocking {
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val doc = documentSignedBy(deviceKey, protectedHeader = Cbor.encode(mapOfLong(4L to 1L)))
        val e = assertFailsWith<Refusal> {
            DeviceAuthVerifier.verify(doc, msoWithDeviceKey(deviceKey), session(key = null))
        }
        assertEquals("e.feature.unsupported.alg.cose.f", e.error.code)
    }

    @Test
    fun `a protected header that is not a map declares no algorithm`(): Unit = runBlocking {
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val doc = documentSignedBy(deviceKey, protectedHeader = Cbor.encode(1L.toDataItem()))
        val e = assertFailsWith<Refusal> {
            DeviceAuthVerifier.verify(doc, msoWithDeviceKey(deviceKey), session(key = null))
        }
        assertEquals("e.feature.unsupported.alg.cose.f", e.error.code)
    }

    @Test
    fun `a non-numeric algorithm label declares no algorithm`(): Unit = runBlocking {
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val header = org.multipaz.cbor.CborMap(
            mutableMapOf(1L.toDataItem() as DataItem to "ES256".toDataItem() as DataItem),
            false,
        )
        val doc = documentSignedBy(deviceKey, protectedHeader = Cbor.encode(header))
        val e = assertFailsWith<Refusal> {
            DeviceAuthVerifier.verify(doc, msoWithDeviceKey(deviceKey), session(key = null))
        }
        assertEquals("e.feature.unsupported.alg.cose.f", e.error.code)
    }

    @Test
    fun `a protected header that is not CBOR is malformed`(): Unit = runBlocking {
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val doc = documentSignedBy(deviceKey, protectedHeader = byteArrayOf(0x1C))
        val e = assertFailsWith<Refusal> {
            DeviceAuthVerifier.verify(doc, msoWithDeviceKey(deviceKey), session(key = null))
        }
        assertEquals("e.input.format.mdoc.device-auth.f", e.error.code)
        assertTrue(e.message!!.contains("not CBOR"))
    }

    // ---------- what has to be present at all ----------

    @Test
    fun `a document with no deviceSigned is refused`(): Unit = runBlocking {
        val (doc, mso) = annexD()
        val e = assertFailsWith<Refusal> {
            DeviceAuthVerifier.verify(DecodedDocument(doc.docType, doc.issuerSigned, null), mso, session())
        }
        assertEquals("e.input.missing.mdoc.device-auth.f", e.error.code)
    }

    @Test
    fun `a deviceSigned carrying neither a MAC nor a signature is refused`(): Unit = runBlocking {
        val (doc, mso) = annexD()
        val empty = DeviceSigned(doc.deviceSigned!!.nameSpacesBytes, null, null)
        val e = assertFailsWith<Refusal> {
            DeviceAuthVerifier.verify(DecodedDocument(doc.docType, doc.issuerSigned, empty), mso, session())
        }
        assertEquals("e.input.missing.mdoc.device-auth.f", e.error.code)
    }

    @Test
    fun `a security object with no device key cannot support device authentication`(): Unit = runBlocking {
        val (doc, _) = annexD()
        val mso = IssuerAuthVerifier.verify(Signed.document(Signed.payloadOf(Signed.mso()))).mso
        val e = assertFailsWith<Refusal> { DeviceAuthVerifier.verify(doc, mso, session()) }
        assertEquals("e.input.missing.mdoc.device-key.f", e.error.code)
    }

    @Test
    fun `a device key that is not a COSE key is refused`(): Unit = runBlocking {
        val (doc, _) = annexD()
        val info = Signed.cborMap("deviceKey" to "not a key".toDataItem())
        val mso = IssuerAuthVerifier.verify(
            Signed.document(Signed.payloadOf(Signed.mso(deviceKeyInfo = info))),
        ).mso
        val e = assertFailsWith<Refusal> { DeviceAuthVerifier.verify(doc, mso, session()) }
        assertEquals("e.input.format.mdoc.device-key.f", e.error.code)
    }

    @Test
    fun `a device authentication structure of the wrong shape is refused`(): Unit = runBlocking {
        val (doc, mso) = annexD()
        for ((mac, fragment) in listOf(
            "not an array".toDataItem() to "not an array",
            CborArray(mutableListOf(1L.toDataItem()), false) to "four-element",
            CborArray(
                mutableListOf(1L.toDataItem(), 1L.toDataItem(), 1L.toDataItem(), 1L.toDataItem()),
                false,
            ) to "protected header is not a byte string",
            CborArray(
                mutableListOf(Bstr(ByteArray(0)), 1L.toDataItem(), 1L.toDataItem(), 1L.toDataItem()),
                false,
            ) to "tag is not a byte string",
        )) {
            val signed = DeviceSigned(doc.deviceSigned!!.nameSpacesBytes, null, mac)
            val e = assertFailsWith<Refusal> {
                DeviceAuthVerifier.verify(DecodedDocument(doc.docType, doc.issuerSigned, signed), mso, session())
            }
            assertEquals("e.input.format.mdoc.device-auth.f", e.error.code, "for: $fragment")
            assertTrue(e.message!!.contains(fragment), "expected '$fragment' in: ${e.message}")
        }
    }

    // ---------- the session door ----------

    @Test
    fun `an empty session transcript is refused`() {
        assertEquals(
            "e.input.missing.mdoc.transcript.f",
            assertFailsWith<Refusal> { SessionContext.of(ByteArray(0)) }.error.code,
        )
    }

    @Test
    fun `a session transcript past the bound is refused before it is parsed`() {
        assertEquals(
            "e.input.range.mdoc.transcript.f",
            assertFailsWith<Refusal> {
                SessionContext.of(ByteArray(SessionContext.MAX_TRANSCRIPT_BYTES + 1))
            }.error.code,
        )
    }

    @Test
    fun `a session transcript nested past the bound is refused, not merely size-capped`() {
        // The transcript door capped at 64 KiB and never scanned depth, which is six times more
        // room than it takes to overflow the decoder. A size cap is not a bound when the cost is
        // depth. Found by the review panel, 2026-08-28.
        val nested = ByteArray(20_000) { 0x81.toByte() } + byteArrayOf(0x00)
        val e = assertFailsWith<Refusal> { SessionContext.of(nested) }
        assertEquals("e.input.format.mdoc.transcript.f", e.error.code)

        val wrapped = Cbor.encode(Tagged(24, Bstr(nested)))
        val inner = assertFailsWith<Refusal> { SessionContext.of(wrapped) }
        assertEquals("e.input.format.mdoc.transcript.f", inner.error.code)
        assertTrue(inner.message!!.contains("content is not CBOR"))
    }

    @Test
    fun `a session transcript of the wrong shape names what was wrong with it`() {
        for ((bytes, fragment) in listOf(
            byteArrayOf(0x1C) to "not CBOR",
            Cbor.encode(1L.toDataItem()) to "not tagged as encoded CBOR",
            Cbor.encode(Tagged(25, Bstr(byteArrayOf(0x01)))) to "not tagged as encoded CBOR",
            Cbor.encode(Tagged(24, 1L.toDataItem())) to "tagged content is not a byte string",
            Cbor.encode(Tagged(24, Bstr(byteArrayOf(0x1C)))) to "content is not CBOR",
        )) {
            val e = assertFailsWith<Refusal> { SessionContext.of(bytes) }
            assertEquals("e.input.format.mdoc.transcript.f", e.error.code)
            assertTrue(e.message!!.contains(fragment), "expected '$fragment' in: ${e.message}")
        }
    }

    // ---------- helpers ----------

    private suspend fun documentSignedBy(
        deviceKey: EcPrivateKey,
        algorithm: Long = -7L,
        protectedHeader: ByteArray = Cbor.encode(mapOfLong(1L to algorithm)),
        signature: ByteArray? = null,
    ): DecodedDocument {
        val (doc, _) = annexD()
        val payload = Cbor.encode(
            Tagged(
                24,
                Bstr(
                    Cbor.encode(
                        CborArray(
                            mutableListOf(
                                Tstr("DeviceAuthentication"),
                                Cbor.decode(transcriptBytes).asTaggedEncodedCbor,
                                Tstr(doc.docType),
                                Tagged(24, Bstr(doc.deviceSigned!!.nameSpacesBytes)),
                            ),
                            false,
                        ),
                    ),
                ),
            ),
        )
        val structure = Cbor.encode(
            CborArray(
                mutableListOf(Tstr("Signature1"), Bstr(protectedHeader), Bstr(ByteArray(0)), Bstr(payload)),
                false,
            ),
        )
        val tag = signature
            ?: Crypto.sign(deviceKey, Algorithm.ES256, structure).toCoseEncoded()
        val cose = CborArray(
            mutableListOf(Bstr(protectedHeader), Signed.cborMap(), Bstr(ByteArray(0)), Bstr(tag)),
            false,
        )
        return DecodedDocument(
            doc.docType,
            doc.issuerSigned,
            DeviceSigned(doc.deviceSigned.nameSpacesBytes, cose, null),
        )
    }

    private suspend fun msoWithDeviceKey(key: EcPrivateKey): Mso {
        val info = Signed.cborMap("deviceKey" to key.publicKey.toCoseKey().toDataItem())
        return IssuerAuthVerifier.verify(
            Signed.document(Signed.payloadOf(Signed.mso(deviceKeyInfo = info))),
        ).mso
    }

    private fun mapOfLong(vararg entries: Pair<Long, Long>): DataItem =
        org.multipaz.cbor.CborMap(
            entries.associate { (k, v) -> k.toDataItem() as DataItem to v.toDataItem() as DataItem }
                .toMutableMap(),
            false,
        )
}
