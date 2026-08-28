package com.bakobo.mdoc

import com.bakobo.mdoc.vectors.AnnexD
import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.cbor.toDataItem
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * M7: the whole sequence, and the record it leaves behind.
 *
 * The assertions that matter here are not about cryptography — every cryptographic claim is
 * anchored to Annex D further up — but about *accounting*. A verdict has to say what ran, what
 * refused, and what never ran, because "verified" with the second and third omitted is the sentence
 * a relying party cannot defend (`this.i` @xh5ezh).
 */
class VerdictTest {

    private val judged = Instant.parse("2020-09-01T00:00:00Z")

    private fun verify(request: VerificationRequest) = runBlocking { MdocVerifier.verify(request) }

    private suspend fun request(
        minted: Signed.Minted,
        at: Instant = judged,
        session: SessionContext? = null,
        response: ByteArray? = null,
    ) = VerificationRequest(
        deviceResponse = response ?: Signed.responseBytes(minted),
        anchors = TrustAnchors.of(listOf(minted.root.encoded.toByteArray())),
        at = at,
        session = session,
    )

    // ---------- a verdict accounts for the whole sequence ----------

    @Test
    fun `a credential that passes every check reports every check`(): Unit = runBlocking {
        val verdict = MdocVerifier.verify(request(Signed.chain()))
        assertTrue(verdict.verified)
        assertEquals(MdocVerifier.ORDER, verdict.checks.map { it.name }, "checks run in the stated order")
        assertEquals(null, verdict.refusal)

        // Device authentication was not asked for, and that is reported rather than passed over.
        val device = verdict.checks.single { it.name == MdocVerifier.DEVICE_AUTHENTICATED }
        assertEquals(CheckOutcome.NOT_RUN, device.outcome)
        assertEquals(
            6,
            verdict.checks.count { it.outcome == CheckOutcome.PASSED },
            "six checks passed and the seventh was declined",
        )
    }

    @Test
    fun `a refusal stops the sequence, and everything after it is recorded as never having run`(): Unit =
        runBlocking {
            // Judged a year past the credential's window: the first five checks hold, the sixth
            // refuses, and the seventh never happens.
            val verdict = MdocVerifier.verify(request(Signed.chain(), at = Instant.parse("2021-01-01T00:00:00Z")))
            assertEquals(false, verdict.verified)
            assertEquals("e.state.expired.mdoc.f", verdict.refusal!!.error.code)

            assertEquals(MdocVerifier.ORDER, verdict.checks.map { it.name }, "the record is still complete")
            assertEquals(1, verdict.checks.count { it.outcome == CheckOutcome.REFUSED })
            assertEquals(
                listOf(MdocVerifier.DEVICE_AUTHENTICATED),
                verdict.checks.filter { it.outcome == CheckOutcome.NOT_RUN }.map { it.name },
            )
        }

    @Test
    fun `a refusal at the very first check still accounts for all seven`(): Unit = runBlocking {
        val minted = Signed.chain()
        val verdict = MdocVerifier.verify(request(minted, response = byteArrayOf(0x1C)))
        assertEquals(false, verdict.verified)
        assertEquals("e.input.format.mdoc.cbor.f", verdict.refusal!!.error.code)
        assertEquals(MdocVerifier.ORDER, verdict.checks.map { it.name })
        assertEquals(6, verdict.checks.count { it.outcome == CheckOutcome.NOT_RUN })
    }

    @Test
    fun `more than one document is refused rather than silently reduced to the first`(): Unit = runBlocking {
        val minted = Signed.chain()
        val two = Signed.responseBytes(minted, documentCount = 2)
        val verdict = MdocVerifier.verify(request(minted, response = two))
        assertEquals("e.feature.unsupported.mdoc.multi-doc.f", verdict.refusal!!.error.code)
        assertTrue(verdict.refusal!!.message!!.contains("2"))
    }

    @Test
    fun `device authentication, when asked for and failing, refuses the whole verdict`(): Unit = runBlocking {
        val minted = Signed.chain()
        val session = SessionContext.of(hex(AnnexD.ISO_18013_5_ANNEX_D_SESSION_TRANSCRIPT_BYTES))
        val verdict = MdocVerifier.verify(request(minted, session = session))
        assertEquals(false, verdict.verified)
        // The minted response carries no deviceSigned at all, so this is the honest refusal.
        assertEquals("e.input.missing.mdoc.device-auth.f", verdict.refusal!!.error.code)
    }

    @Test
    fun `a device MAC that verifies is reported as the method it was`(): Unit = runBlocking {
        val minted = Signed.chain()
        val presented = Signed.presented(minted)
        val verdict = MdocVerifier.verify(
            VerificationRequest(
                presented.response,
                TrustAnchors.of(listOf(minted.root.encoded.toByteArray())),
                judged,
                SessionContext.of(presented.transcript, presented.readerKey),
            ),
        )
        assertTrue(verdict.verified)
        assertEquals(7, verdict.checks.count { it.outcome == CheckOutcome.PASSED })
        assertEquals("mac", Evidence.of(verdict)["device"]!!.jsonObject["method"]!!.jsonPrimitive.content)
        assertEquals("true", Evidence.of(verdict)["device"]!!.jsonObject["authenticated"]!!.jsonPrimitive.content)
    }

    @Test
    fun `a device signature that verifies is reported as a signature, not as a MAC`(): Unit = runBlocking {
        val minted = Signed.chain()
        val presented = Signed.presented(minted, useSignature = true)
        val verdict = MdocVerifier.verify(
            VerificationRequest(
                presented.response,
                TrustAnchors.of(listOf(minted.root.encoded.toByteArray())),
                judged,
                // No reader key: the signature path does not need one, and requiring it would be
                // asking for a secret that has nothing to do with the check being made.
                SessionContext.of(presented.transcript),
            ),
        )
        assertTrue(verdict.verified)
        assertEquals("signature", Evidence.of(verdict)["device"]!!.jsonObject["method"]!!.jsonPrimitive.content)
    }

    @Test
    fun `a broken issuer signature refuses at the signature check`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = Signed.responseBytes(minted, corruptSignature = true)
        val verdict = MdocVerifier.verify(request(minted, response = bytes))
        assertEquals("issuer.signature", verdict.checks.single { it.outcome == CheckOutcome.REFUSED }.name)
        assertEquals("e.proof.issuer-auth.sig.f", verdict.refusal!!.error.code)
    }

    @Test
    fun `a digest that does not match refuses at the element check, keeping what came before it`(): Unit =
        runBlocking {
            val minted = Signed.chain()
            val bytes = Signed.responseBytes(minted, corruptFirstDigest = true)
            val verdict = MdocVerifier.verify(request(minted, response = bytes))
            assertEquals("elements.digests", verdict.checks.single { it.outcome == CheckOutcome.REFUSED }.name)
            assertEquals("e.proof.element.digest.f", verdict.refusal!!.error.code)
            // The security object was read before the refusal, so the record can still say what the
            // issuer claimed to attest even though none of it can be relied on.
            val evidence = Evidence.of(verdict)
            assertEquals("5", evidence["issuer"]!!.jsonObject["attestedElements"]!!.jsonPrimitive.content)
        }

    // ---------- the evidence record ----------

    @Test
    fun `the evidence record says what was checked, what was shown, and what was withheld`(): Unit =
        runBlocking {
            val verdict = MdocVerifier.verify(request(Signed.chain()))
            val evidence = Evidence.of(verdict)

            assertEquals(true, evidence["verified"]!!.jsonPrimitive.content.toBoolean())
            assertEquals("2020-09-01T00:00:00Z", evidence["judgedAt"]!!.jsonPrimitive.content)
            assertEquals(7, evidence["checks"]!!.jsonArray.size)

            val disclosure = evidence["disclosure"]!!.jsonObject
            assertEquals("2", disclosure["verified"]!!.jsonPrimitive.content)
            assertEquals("3", disclosure["withheld"]!!.jsonPrimitive.content)
            assertEquals("0", disclosure["unaccounted"]!!.jsonPrimitive.content)
            assertEquals("5", disclosure["attested"]!!.jsonPrimitive.content)

            val identifiers = disclosure["elements"]!!.jsonArray
                .map { it.jsonObject["identifier"]!!.jsonPrimitive.content }
            assertEquals(setOf("family_name", "given_name"), identifiers.toSet())

            val device = evidence["device"]!!.jsonObject
            assertEquals("not-checked", device["method"]!!.jsonPrimitive.content)
            // Both fields, because a consumer may read either one, and "authenticated": true beside
            // "method": "not-checked" would be the record contradicting itself.
            assertEquals("false", device["authenticated"]!!.jsonPrimitive.content)
        }

    @Test
    fun `a refusal in the record carries its code, its retryability and its hint`(): Unit = runBlocking {
        val verdict = MdocVerifier.verify(request(Signed.chain(), at = Instant.parse("2021-01-01T00:00:00Z")))
        val refused = Evidence.of(verdict)["checks"]!!.jsonArray
            .map { it.jsonObject }
            .single { it["outcome"]!!.jsonPrimitive.content == "refused" }
        assertEquals("credential.in-force", refused["name"]!!.jsonPrimitive.content)
        assertEquals("e.state.expired.mdoc.f", refused["code"]!!.jsonPrimitive.content)
        assertEquals("false", refused["retryable"]!!.jsonPrimitive.content)
        assertTrue(refused["hint"]!!.jsonPrimitive.content.isNotEmpty())
    }

    @Test
    fun `the record never echoes the credential back at its reader`(): Unit = runBlocking {
        val minted = Signed.chain()
        val bytes = Signed.responseBytes(minted)
        val rendered = Evidence.render(MdocVerifier.verify(request(minted, response = bytes)))
        // The response is 1.5 kB of CBOR; an evidence record that carried it would make every log
        // of a verification a copy of the credential.
        assertTrue(rendered.length < bytes.size * 2, "the record is not a transcription of the input")
        assertTrue(!rendered.contains("issuerAuth"))
    }

    @Test
    fun `an unverified verdict renders without the sections it has no answer for`(): Unit = runBlocking {
        val minted = Signed.chain()
        val evidence = Evidence.of(MdocVerifier.verify(request(minted, response = byteArrayOf(0x1C))))
        assertEquals(false, evidence.containsKey("signer"))
        assertEquals(false, evidence.containsKey("validity"))
        assertEquals(false, evidence.containsKey("disclosure"))
        assertEquals(false, evidence.containsKey("docType"))
        assertTrue(evidence.containsKey("checks"), "but it always says what it tried")
    }

    @Test
    fun `the rendered record is valid JSON a caller can parse`(): Unit = runBlocking {
        val rendered = Evidence.render(MdocVerifier.verify(request(Signed.chain())))
        assertTrue(rendered.trimStart().startsWith("{"))
        assertTrue(rendered.contains("\"signer\""))
        assertTrue(rendered.contains("\"anchor\""))
    }

    @Test
    fun `an untrusted signer refuses at the trust check, not before it`(): Unit = runBlocking {
        // Signed by a real document signer whose root we were not given. Everything about the
        // response is internally consistent; the only thing wrong with it is whose it is.
        val minted = Signed.chain()
        val stranger = Signed.chain(rootName = "CN=some other authority,C=NZ")
        val verdict = MdocVerifier.verify(
            VerificationRequest(
                Signed.responseBytes(stranger),
                TrustAnchors.of(listOf(minted.root.encoded.toByteArray())),
                judged,
            ),
        )
        assertEquals("signer.trusted", verdict.checks.single { it.outcome == CheckOutcome.REFUSED }.name)
        assertEquals("e.party.signer.untrusted.f", verdict.refusal!!.error.code)
    }

    // ---------- the arithmetic holds on ISO's own credential too ----------

    @Test
    fun `the Annex D credential reaches the trust question and stops there`(): Unit = runBlocking {
        // It cannot be verified end to end: ISO published no root above CN=utopia ds (plan.md).
        // What the sequence should do is get that far and say so precisely.
        val minted = Signed.chain()
        val verdict = MdocVerifier.verify(
            VerificationRequest(
                hex(AnnexD.ISO_18013_5_ANNEX_D_DEVICE_RESPONSE),
                TrustAnchors.of(listOf(minted.root.encoded.toByteArray())),
                Instant.parse("2021-01-01T00:00:00Z"),
            ),
        )
        assertEquals(false, verdict.verified)
        assertEquals("e.party.signer.untrusted.f", verdict.refusal!!.error.code)

        val evidence = Evidence.of(verdict)
        val outcomes = evidence["checks"]!!.jsonArray.associate {
            it.jsonObject["name"]!!.jsonPrimitive.content to it.jsonObject["outcome"]!!.jsonPrimitive.content
        }
        assertEquals("passed", outcomes["response.decoded"])
        assertEquals("passed", outcomes["issuer.signature"])
        assertEquals("passed", outcomes["elements.digests"], "six of seventeen, all matching")
        assertEquals("refused", outcomes["signer.trusted"])
        assertEquals("not-run", outcomes["credential.in-force"])
        assertEquals("6", evidence["disclosure"]!!.jsonObject["verified"]!!.jsonPrimitive.content)
        assertEquals("11", evidence["disclosure"]!!.jsonObject["withheld"]!!.jsonPrimitive.content)
    }

    private fun hex(s: String) = ByteArray(s.length / 2) {
        ((Character.digit(s[it * 2], 16) shl 4) or Character.digit(s[it * 2 + 1], 16)).toByte()
    }
}
