package com.bakobo.mdoc

import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import org.multipaz.crypto.X509Cert
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * A certificate chain nobody here minted.
 *
 * Everything else that exercises path validation uses fixtures this repository produced, which
 * proves the pieces compose and nothing about whether the rules match what other people issue. ISO
 * cannot help: Annex D publishes a document signer and no root above it, which is why M4 needed
 * minted material in the first place.
 *
 * These two certificates were issued by **OpenWallet Foundation Multipaz** and are consumed by
 * **spruceid/isomdl**'s own validation tests; vendored from isomdl under Apache-2.0/MIT. One
 * implementation minted them, a second verifies them, and this is the third. See
 * `src/test/resources/vendor/PROVENANCE.md`.
 *
 * They also carry a shape nothing here mints: a **P-384** issuing authority signing a **P-256**
 * document signer with SHA-384, so the case where the signature algorithm differs from the leaf's
 * key type is finally covered.
 */
class ForeignChainTest {

    /** Inside both certificates' windows: DS from 2025-12-16, IACA from 2024-12-01. */
    private val judged = Instant.parse("2026-06-01T00:00:00Z")

    private fun vendored(name: String): X509Cert =
        X509Cert.fromPem(sourceRoot("src/test/resources/vendor").resolve(name).readText())

    private val documentSigner get() = vendored("owf_multipaz_ds_p384.pem")
    private val issuingAuthority get() = vendored("owf_multipaz_iaca_p384.pem")

    private fun authFor(vararg chain: X509Cert) =
        IssuerAuth(-7L, chain.map { it.encoded.toByteArray() }, ByteArray(0), ByteArray(0), ByteArray(64))

    @Test
    fun `a chain minted by another implementation validates against our rules`(): Unit = runBlocking {
        val trusted = SignerTrustVerifier.verify(
            authFor(documentSigner),
            TrustAnchors.of(listOf(issuingAuthority.encoded.toByteArray())),
            judged,
        )
        // RFC 4514 order, as ISO's own Annex D certificate renders and unlike the fixtures we mint
        // -- a small reminder that a distinguished name's spelling is the issuer's choice, which is
        // half of why @7hthtc matches on key identifiers instead.
        assertEquals("C=US,CN=OWF Multipaz TEST DS", trusted.certificate.subject.name)
        assertEquals("C=US,CN=OWF Multipaz TEST IACA", trusted.anchor.subject.name)
        assertEquals(2, trusted.path.size)
    }

    @Test
    fun `it is genuinely a mixed-curve chain, which is what makes it worth having`(): Unit = runBlocking {
        // Asserting the fixture's own properties, so that if it is ever silently replaced by
        // something less interesting the test says so rather than continuing to pass.
        assertEquals("P384", issuingAuthority.ecPublicKey.curve.name, "the authority is P-384")
        assertEquals("P256", documentSigner.ecPublicKey.curve.name, "the signer it issued is P-256")
    }

    @Test
    fun `somebody else's document signer satisfies the profile we enforce`(): Unit = runBlocking {
        // The guard against having invented a profile nobody conforms to -- the same question the
        // Annex D certificate answers for the EKU and the AAMVA trust list answers for the twenty
        // year ceiling, asked here of a real 455-day signer two days inside our limit.
        val lifetime = documentSigner.validityNotAfter - documentSigner.validityNotBefore
        assertEquals(455, lifetime.inWholeDays, "455 days, and our ceiling is 457")
        assertTrue(documentSigner.criticalExtensionOIDs.contains("1.0.18013.5.1.2").not())
        assertEquals(
            setOf("2.5.29.15", "2.5.29.37"),
            documentSigner.criticalExtensionOIDs,
            "its critical set is inside the three we read, so @a2se7y does not refuse it",
        )
    }

    @Test
    fun `the authority is refused as an anchor for a chain it did not issue`(): Unit = runBlocking {
        // The negative, so the positive above means something: this anchor accepts its own signer
        // and nobody else's.
        val ours = Signed.chain()
        val e = kotlin.test.assertFailsWith<Refusal> {
            SignerTrustVerifier.verify(
                authFor(X509Cert(ours.signer.encoded)),
                TrustAnchors.of(listOf(issuingAuthority.encoded.toByteArray())),
                judged,
            )
        }
        assertEquals("e.party.signer.untrusted.f", e.error.code)
    }
}
