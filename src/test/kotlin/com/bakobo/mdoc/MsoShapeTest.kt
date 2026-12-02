package com.bakobo.mdoc

import kotlinx.coroutines.runBlocking
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.toDataItem
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Every way a *validly signed* security object can still be unreadable.
 *
 * These branches exist in an odd place: past the signature check, which means only the holder of
 * the issuer's key can reach them. That is exactly why they need minted material rather than
 * mutations of Annex D — a mutation of Annex D never gets here, because the signature fails first
 * (`this.i` @lhzg44). It is also why these refusals are worth reporting rather than treating as
 * hostile input: at this point the malformed thing is a real issuer's own output.
 */
class MsoShapeTest {

    private fun refuse(mso: DataItem, expected: String) = runBlocking {
        val doc = Signed.document(Signed.payloadOf(mso))
        val e = assertFailsWith<Refusal> { IssuerAuthVerifier.verify(doc) }
        assertEquals("e.input.format.mdoc.mso.f", e.error.code)
        assertTrue(e.message!!.contains(expected), "expected '$expected' in: ${e.message}")
    }

    private fun accept(mso: DataItem): Mso = runBlocking {
        IssuerAuthVerifier.verify(Signed.document(Signed.payloadOf(mso))).mso
    }

    @Test
    fun `a well-formed minted security object is read, so the negatives below mean something`() {
        val mso = accept(Signed.mso())
        assertEquals("1.0", mso.version)
        assertEquals(1, mso.attestedElementCount)
    }

    // ---------- the text members ----------

    @Test
    fun `version, digestAlgorithm and docType must each be text`() {
        refuse(Signed.mso(version = 1L.toDataItem()), "version is missing or is not text")
        refuse(Signed.mso(digestAlgorithm = 1L.toDataItem()), "digestAlgorithm is missing or is not text")
        refuse(Signed.mso(docType = 1L.toDataItem()), "docType is missing or is not text")
    }

    // ---------- valueDigests ----------

    @Test
    fun `valueDigests must be present and a map`() {
        refuse(Signed.mso(valueDigests = null), "no valueDigests map")
        refuse(Signed.mso(valueDigests = CborArray(mutableListOf(), false)), "no valueDigests map")
    }

    @Test
    fun `a valueDigests namespace must be text and must hold a map`() {
        refuse(
            Signed.mso(valueDigests = Signed.cborMapOfLong(1L to Signed.cborMapOfLong(1L to Bstr(ByteArray(32))))),
            "namespace is not a text string",
        )
        refuse(
            Signed.mso(valueDigests = Signed.cborMap("ns" to "not a map".toDataItem())),
            "valueDigests for ns is not a map",
        )
    }

    @Test
    fun `a repeated digest identifier in the signed valueDigests is refused`(): Unit = runBlocking {
        // Annex D has no duplicate digest ID. This negative fixture is signed with Signed's
        // independent test key; the refusal must happen after signature verification, while
        // reading the authenticated MSO. Multipaz otherwise collapses the two entries.
        val original = Cbor.encode(Signed.mso())
        val prefix = byteArrayOf(0xA1.toByte(), 0x01, 0x58, 0x20)
        val start = original.indices.first { at ->
            at + prefix.size <= original.size && prefix.indices.all { original[at + it] == prefix[it] }
        }
        val entry = original.copyOfRange(start + 1, start + 36)
        val duplicated = original.copyOfRange(0, start) + byteArrayOf(0xA2.toByte()) + entry + entry +
            original.copyOfRange(start + 36, original.size)
        val doc = Signed.document(Cbor.encode(Tagged(24, Bstr(duplicated))))
        val e = assertFailsWith<Refusal> { IssuerAuthVerifier.verify(doc) }
        assertEquals("e.input.format.mdoc.mso.dup-key.f", e.error.code)
    }

    @Test
    fun `a digest must be identified by a number and must itself be bytes`() {
        refuse(
            Signed.mso(valueDigests = Signed.cborMap("ns" to Signed.cborMap("one" to Bstr(ByteArray(32))))),
            "digest identifier in ns is not a number",
        )
        refuse(
            Signed.mso(valueDigests = Signed.cborMap("ns" to Signed.cborMapOfLong(1L to "x".toDataItem()))),
            "digest in ns is not a byte string",
        )
    }

    // ---------- validityInfo ----------

    @Test
    fun `validityInfo must be present and a map`() {
        refuse(Signed.mso(validityInfo = null), "no validityInfo")
        refuse(Signed.mso(validityInfo = "soon".toDataItem()), "no validityInfo")
    }

    @Test
    fun `validityInfo must carry signed, validFrom and validUntil`() {
        refuse(Signed.mso(validityInfo = Signed.validity(validFrom = null)), "validityInfo has no validFrom")
        refuse(Signed.mso(validityInfo = Signed.validity(validUntil = null)), "validityInfo has no validUntil")
    }

    @Test
    fun `a validity member that is not a date-time is refused`() {
        refuse(
            Signed.mso(validityInfo = Signed.validity(signed = "yesterday".toDataItem())),
            "signed is not a date-time string",
        )
    }

    @Test
    fun `expectedUpdate is read when present, and it is advice rather than expiry`() {
        val mso = accept(
            Signed.mso(validityInfo = Signed.validity(expectedUpdate = Signed.dateTime("2021-04-01T00:00:00Z"))),
        )
        assertEquals("2021-04-01T00:00:00Z", assertNotNull(mso.validity.expectedUpdate).toString())
    }

    @Test
    fun `an expectedUpdate that is not a date-time is refused`() {
        refuse(
            Signed.mso(validityInfo = Signed.validity(expectedUpdate = 1L.toDataItem())),
            "expectedUpdate is not a date-time string",
        )
    }

    // ---------- deviceKeyInfo ----------

    @Test
    fun `deviceKeyInfo is optional, and its absence is not a refusal here`() {
        assertEquals(null, accept(Signed.mso(deviceKeyInfo = null)).deviceKey)
    }

    @Test
    fun `a deviceKeyInfo that is not a map leaves no device key rather than failing`() {
        // M6 is where the absence of a device key becomes a refusal. Failing here would refuse a
        // credential for a reason that has nothing to do with what M2 claims to have checked.
        assertEquals(null, accept(Signed.mso(deviceKeyInfo = "not a map".toDataItem())).deviceKey)
    }

    @Test
    fun `a deviceKeyInfo carrying a deviceKey yields it`() {
        val info = Signed.cborMap("deviceKey" to Signed.cborMapOfLong(1L to 2L.toDataItem()))
        assertNotNull(accept(Signed.mso(deviceKeyInfo = info)).deviceKey)
    }

    @Test
    fun `a deviceKeyInfo with no deviceKey member yields none`() {
        assertEquals(null, accept(Signed.mso(deviceKeyInfo = Signed.cborMap("other" to 1L.toDataItem()))).deviceKey)
    }
}
