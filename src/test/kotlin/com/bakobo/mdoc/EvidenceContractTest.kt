package com.bakobo.mdoc

import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The three properties `this.i` @ycx7po says a consumer may rely on.
 *
 * `VerdictTest` checks that the record says the right things about a particular verification. This
 * checks the shape itself, across every outcome the sequence can produce, because the record is a
 * cross-process contract and a Kotlin compiler will not notice when a Python consumer's field goes
 * missing. Writing the properties into `this.i` and not testing them would leave the contract
 * exactly as enforceable as it was before it was written down.
 */
class EvidenceContractTest {

    private val judged = Instant.parse("2020-09-01T00:00:00Z")

    /** One verdict of every shape the sequence can end in. */
    private fun verdicts(): List<Pair<String, Verdict>> = runBlocking {
        val minted = Signed.chain()
        val anchors = TrustAnchors.of(listOf(minted.root.encoded.toByteArray()))
        val presented = Signed.presented(minted)

        fun request(bytes: ByteArray, at: Instant = judged, session: SessionContext? = null) =
            VerificationRequest(bytes, anchors, at, session)

        listOf(
            "verified, device not checked" to
                MdocVerifier.verify(request(Signed.responseBytes(minted))),
            "verified, device authenticated" to
                MdocVerifier.verify(
                    request(
                        presented.response,
                        session = SessionContext.of(presented.transcript, presented.readerKey),
                    ),
                ),
            "refused at the first check" to
                MdocVerifier.verify(request(byteArrayOf(0x1C))),
            "refused in the middle" to
                MdocVerifier.verify(request(Signed.responseBytes(minted, corruptSignature = true))),
            "refused at the last check that runs" to
                MdocVerifier.verify(request(Signed.responseBytes(minted), at = Instant.parse("2021-06-01T00:00:00Z"))),
        )
    }

    @Test
    fun `every check appears in the record, whatever happened, including the ones that did not run`() {
        // A consumer must never infer a check's absence from its absence. Silence is the one thing
        // an evidence record may not use to mean something.
        for ((label, verdict) in verdicts()) {
            val names = Evidence.of(verdict)["checks"]!!.jsonArray
                .map { it.jsonObject["name"]!!.jsonPrimitive.content }
            assertEquals(MdocVerifier.ORDER, names, "for: $label")
        }
    }

    @Test
    fun `every check reports exactly one of the three outcomes`() {
        val allowed = setOf("passed", "refused", "not-run")
        for ((label, verdict) in verdicts()) {
            for (check in Evidence.of(verdict)["checks"]!!.jsonArray) {
                val outcome = check.jsonObject["outcome"]!!.jsonPrimitive.content
                assertTrue(outcome in allowed, "for: $label, got '$outcome'")
            }
        }
    }

    @Test
    fun `verified is always present, is a boolean, and agrees with the checks beneath it`() {
        for ((label, verdict) in verdicts()) {
            val evidence = Evidence.of(verdict)
            val verified = evidence["verified"]!!.jsonPrimitive.content
            assertTrue(verified == "true" || verified == "false", "for: $label")

            val refusals = evidence["checks"]!!.jsonArray
                .count { it.jsonObject["outcome"]!!.jsonPrimitive.content == "refused" }
            assertEquals(
                verified == "true",
                refusals == 0,
                "for: $label -- verified must mean exactly what the checks say",
            )
            assertTrue(refusals <= 1, "for: $label -- the sequence stops at the first refusal")
        }
    }

    @Test
    fun `a refusal always carries the code a caller branches on`() {
        // Prose may be reworded; the code may not. A consumer that had to match on `title` would
        // break the first time someone improved the wording.
        for ((label, verdict) in verdicts()) {
            for (check in Evidence.of(verdict)["checks"]!!.jsonArray) {
                val fields = check.jsonObject
                if (fields["outcome"]!!.jsonPrimitive.content != "refused") continue
                val code = fields["code"]!!.jsonPrimitive.content
                assertTrue(code.isNotEmpty(), "for: $label")
                assertTrue(
                    MdocCodes.all.any { it.code == code },
                    "for: $label -- $code is not a code this library declares",
                )
                assertTrue(fields.containsKey("retryable"), "for: $label")
            }
        }
    }

    @Test
    fun `the moment the verdict was judged against is always recorded`() {
        for ((label, verdict) in verdicts()) {
            assertEquals(
                verdict.request.at.toString(),
                Evidence.of(verdict)["judgedAt"]!!.jsonPrimitive.content,
                "for: $label",
            )
        }
    }

    @Test
    fun `the device section is always present, so its absence never has to be interpreted`() {
        for ((label, verdict) in verdicts()) {
            val device = Evidence.of(verdict)["device"]!!.jsonObject
            assertTrue(device.containsKey("authenticated"), "for: $label")
            assertTrue(device.containsKey("method"), "for: $label")
        }
    }
}
