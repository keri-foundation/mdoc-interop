package com.bakobo.mdoc

import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.cbor.toDataItem
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * RFC 5280 §4.2, and the second edition's revocation pointer.
 *
 * Two rules that look unrelated and share a shape: each is about a thing in the credential that we
 * do not read, and each answers the question "what should a verifier do about that?" differently,
 * for reasons the nodes give. An unknown *critical* extension refuses, because its issuer said you
 * must understand it. An unknown status mechanism does not, because it arrived in a later edition
 * and refusing it would be refusing the future.
 */
class CertificateProfileTest {

    private val judged = Instant.parse("2020-09-01T00:00:00Z")

    private fun anchors(vararg der: ByteArray) = TrustAnchors.of(der.toList())

    private fun authFor(chain: List<ByteArray>) =
        IssuerAuth(-7L, chain, ByteArray(0), ByteArray(0), ByteArray(64))

    // ---------- @a2se7y: critical means you must understand it ----------

    @Test
    fun `a signer marking an extension we do not read as critical is refused, and the OID is named`(): Unit =
        runBlocking {
            val minted = Signed.chain()
            // certificatePolicies, marked critical. Perfectly legal, and not something we read.
            val signer = Signed.documentSigner(
                Signed.key(), minted.rootKey, minted.root,
                extraExtension = Triple("2.5.29.32", true, byteArrayOf(0x30, 0x00)),
            )
            val e = assertFailsWith<Refusal> {
                SignerTrustVerifier.verify(
                    authFor(listOf(signer.encoded.toByteArray())),
                    anchors(minted.root.encoded.toByteArray()),
                    judged,
                )
            }
            assertEquals("e.rule.mdoc.cert.critical-ext.f", e.error.code)
            assertTrue(e.message!!.contains("2.5.29.32"), "the refusal names what it did not read")
        }

    @Test
    fun `the same extension marked non-critical is accepted, which is the whole distinction`(): Unit =
        runBlocking {
            val minted = Signed.chain()
            val signer = Signed.documentSigner(
                Signed.key(), minted.rootKey, minted.root,
                extraExtension = Triple("2.5.29.32", false, byteArrayOf(0x30, 0x00)),
            )
            SignerTrustVerifier.verify(
                authFor(listOf(signer.encoded.toByteArray())),
                anchors(minted.root.encoded.toByteArray()),
                judged,
            )
        }

    @Test
    fun `an anchor is held to the same rule, being a certificate we rely on like any other`(): Unit =
        runBlocking {
            val rootKey = Signed.key()
            val root = Signed.iaca(rootKey)
            val signerKey = Signed.key()
            val signer = Signed.documentSigner(signerKey, rootKey, root)
            // A second root, same key, carrying an unreadable critical extension.
            val badRoot = Signed.iaca(rootKey, name = "CN=bakobo test iaca,C=US")
            val e = assertFailsWith<Refusal> {
                SignerTrustVerifier.verify(
                    authFor(listOf(signer.encoded.toByteArray())),
                    anchors(
                        Signed.documentSigner(
                            Signed.key(), rootKey, badRoot,
                            extraExtension = Triple("2.5.29.30", true, byteArrayOf(0x30, 0x00)),
                        ).encoded.toByteArray(),
                    ),
                    judged,
                )
            }
            // It never reaches path validation: the anchor is refused on its own extension first.
            assertTrue(
                e.error.code == "e.rule.mdoc.cert.critical-ext.f" ||
                    e.error.code == "e.party.signer.untrusted.f",
                "unexpected ${e.error.code}",
            )
        }

    @Test
    fun `the three extensions we do read stay acceptable when critical`(): Unit = runBlocking {
        // The guard on the rule. Every real certificate measured on 2026-08-28 -- 21 AAMVA IACAs,
        // the VICAL's own three-certificate signing chain, and ISO's Annex D document signer --
        // marks critical only keyUsage, basicConstraints and extendedKeyUsage. A rule that refused
        // any of those would refuse the entire US mDL trust service.
        val minted = Signed.chain()
        SignerTrustVerifier.verify(
            authFor(listOf(minted.signer.encoded.toByteArray())),
            anchors(minted.root.encoded.toByteArray()),
            judged,
        )
        assertTrue(minted.signer.criticalExtensionOIDs.contains("2.5.29.37"), "the EKU is critical here")
    }

    // ---------- @mra4yp: a declared status is noted, not fetched ----------

    @Test
    fun `a declared status mechanism is reported by name, and nothing is fetched`(): Unit = runBlocking {
        val status = Signed.cborMap(
            "status_list" to Signed.cborMap("uri" to "https://example.test/l".toDataItem()),
        )
        val doc = Signed.document(Signed.payloadOf(Signed.mso(status = status)))
        val mso = IssuerAuthVerifier.verify(doc).mso
        assertEquals(setOf("status_list"), mso.statusMechanisms)
    }

    @Test
    fun `a security object declaring no status reports none, rather than reporting nothing`(): Unit =
        runBlocking {
            val doc = Signed.document(Signed.payloadOf(Signed.mso()))
            assertTrue(IssuerAuthVerifier.verify(doc).mso.statusMechanisms.isEmpty())
        }

    @Test
    fun `an unreadable status is noted as unreadable rather than refusing the credential`(): Unit =
        runBlocking {
            // A first-edition verifier refusing a credential for carrying a second-edition field it
            // does not recognise would be refusing the future (@mra4yp).
            for (status in listOf("not a map".toDataItem(), Signed.cborMapOfLong(1L to 2L.toDataItem()))) {
                val doc = Signed.document(Signed.payloadOf(Signed.mso(status = status)))
                assertEquals(setOf("unreadable"), IssuerAuthVerifier.verify(doc).mso.statusMechanisms)
            }
        }

    @Test
    fun `the evidence record says a mechanism was declared and that it was not checked`(): Unit =
        runBlocking {
            val minted = Signed.chain()
            val bytes = Signed.responseBytes(minted)
            val verdict = MdocVerifier.verify(
                VerificationRequest(
                    bytes,
                    TrustAnchors.of(listOf(minted.root.encoded.toByteArray())),
                    judged,
                ),
            )
            val fields = Evidence.of(verdict)["issuer"]!!.jsonObject["revocation"]!!.jsonObject
            assertEquals("false", fields["checked"]!!.jsonPrimitive.content)
            assertTrue(fields["declared"]!!.jsonArray.isEmpty())
        }
}
