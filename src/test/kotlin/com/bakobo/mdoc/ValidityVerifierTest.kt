package com.bakobo.mdoc

import com.bakobo.mdoc.vectors.AnnexD
import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.toDataItem
import org.multipaz.crypto.X509Cert
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * M5: the moment the caller named, and the two windows it is judged against.
 *
 * The Annex D credential is the reason this milestone exists in the shape it does. It was valid
 * from 2020-10-01 to 2021-10-01 and its document signer expired the same day, so a verifier that
 * read a clock would fail its own known-answer test today, for a reason that has nothing to do
 * with what the test is about (`this.i` @rv424m).
 */
class ValidityVerifierTest {

    private val insideWindow = Instant.parse("2021-01-01T00:00:00Z")

    private fun annexD(): Pair<Mso, X509Cert> = runBlocking {
        val response = ByteArray(AnnexD.ISO_18013_5_ANNEX_D_DEVICE_RESPONSE.length / 2) {
            val s = AnnexD.ISO_18013_5_ANNEX_D_DEVICE_RESPONSE
            ((Character.digit(s[it * 2], 16) shl 4) or Character.digit(s[it * 2 + 1], 16)).toByte()
        }
        val doc = MdocDecoder.decode(response).documents.single()
        val verified = IssuerAuthVerifier.verify(doc)
        verified.mso to verified.suppliedSignerCertificate
    }

    @Test
    fun `ISO's credential is in force in the middle of the window ISO gave it`() {
        val (mso, signer) = annexD()
        val validity = ValidityVerifier.verify(mso, signer, insideWindow)
        assertEquals(insideWindow, validity.judgedAt, "the verdict carries the moment it was rendered against")
        assertEquals(false, validity.pastExpectedUpdate)
    }

    @Test
    fun `the boundaries are inclusive, so a credential is in force on its first and last instant`() {
        val (mso, signer) = annexD()
        ValidityVerifier.verify(mso, signer, mso.validity.validFrom)
        ValidityVerifier.verify(mso, signer, mso.validity.validUntil)
    }

    @Test
    fun `one moment before it began is refused as not yet valid`() {
        val (mso, signer) = annexD()
        val e = assertFailsWith<Refusal> {
            ValidityVerifier.verify(mso, signer, mso.validity.validFrom.minus(kotlin.time.Duration.parse("1s")))
        }
        assertEquals("e.state.not-yet-valid.mdoc.f", e.error.code)
        assertTrue(e.message!!.contains("2020-10-01"))
    }

    @Test
    fun `one moment after it ended is refused as expired`() {
        val (mso, signer) = annexD()
        val e = assertFailsWith<Refusal> {
            ValidityVerifier.verify(mso, signer, mso.validity.validUntil.plus(kotlin.time.Duration.parse("1s")))
        }
        assertEquals("e.state.expired.mdoc.f", e.error.code)
        assertTrue(e.message!!.contains("2021-10-01"))
    }

    @Test
    fun `a moment well past the window is refused, which is why the instant is an argument`() {
        val (mso, signer) = annexD()
        val e = assertFailsWith<Refusal> {
            // A fixed instant, not a clock: @rv424m. It is the day this was written, which makes
            // the point concrete -- the credential expired five years before -- without the test
            // meaning something different tomorrow.
            ValidityVerifier.verify(mso, signer, Instant.parse("2026-08-28T00:00:00Z"))
        }
        assertEquals("e.state.expired.mdoc.f", e.error.code)
    }

    // ---------- the second window, which is not the same window ----------

    @Test
    fun `a security object signed before its certificate began is refused`(): Unit = runBlocking {
        val minted = Signed.chain(signerNotBefore = Instant.parse("2021-01-01T00:00:00Z"))
        val mso = msoSignedAt("2020-06-01T00:00:00Z")
        val e = assertFailsWith<Refusal> {
            ValidityVerifier.verify(mso, minted.signer, insideWindow)
        }
        assertEquals("e.proof.mso.signed-at.f", e.error.code)
        assertTrue(e.message!!.contains("bakobo test ds"))
    }

    @Test
    fun `a security object signed after its certificate lapsed is refused even inside its own window`(): Unit =
        runBlocking {
            // The shape a leaked signing key produces: the credential's own window is open, and the
            // certificate that entitled the key to sign had already ended.
            val minted = Signed.chain(
                signerNotBefore = Instant.parse("2019-01-01T00:00:00Z"),
                signerNotAfter = Instant.parse("2020-01-01T00:00:00Z"),
            )
            val mso = msoSignedAt("2020-10-01T13:30:02Z")
            val e = assertFailsWith<Refusal> {
                ValidityVerifier.verify(mso, minted.signer, insideWindow)
            }
            assertEquals("e.proof.mso.signed-at.f", e.error.code)
        }

    @Test
    fun `a security object signed inside its certificate's window is accepted`(): Unit = runBlocking {
        val minted = Signed.chain(
            signerNotBefore = Instant.parse("2020-01-01T00:00:00Z"),
            signerNotAfter = Instant.parse("2021-03-01T00:00:00Z"),
        )
        ValidityVerifier.verify(msoSignedAt("2020-10-01T13:30:02Z"), minted.signer, insideWindow)
    }

    // ---------- expectedUpdate is advice ----------

    @Test
    fun `past the expected update is reported and is not a refusal`(): Unit = runBlocking {
        val minted = Signed.chain(signerNotAfter = Instant.parse("2021-06-01T00:00:00Z"))
        val mso = msoWith(Signed.validity(expectedUpdate = Signed.dateTime("2020-12-01T00:00:00Z")))
        val validity = ValidityVerifier.verify(mso, minted.signer, insideWindow)
        assertTrue(validity.pastExpectedUpdate)
    }

    @Test
    fun `before the expected update is reported too`(): Unit = runBlocking {
        val minted = Signed.chain(signerNotAfter = Instant.parse("2021-06-01T00:00:00Z"))
        val mso = msoWith(Signed.validity(expectedUpdate = Signed.dateTime("2021-06-01T00:00:00Z")))
        assertEquals(false, ValidityVerifier.verify(mso, minted.signer, insideWindow).pastExpectedUpdate)
    }

    // ---------- helpers ----------

    private suspend fun msoSignedAt(iso: String): Mso =
        msoWith(Signed.validity(signed = Signed.dateTime(iso)))

    private suspend fun msoWith(validityInfo: org.multipaz.cbor.DataItem): Mso {
        val doc = Signed.document(Signed.payloadOf(Signed.mso(validityInfo = validityInfo)))
        return IssuerAuthVerifier.verify(doc).mso
    }
}
