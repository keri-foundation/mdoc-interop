package com.bakobo.mdoc

import com.bakobo.mdoc.vectors.AnnexD
import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import org.multipaz.crypto.X509CertChainValidationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * M4: the chain, and the certificate profile.
 *
 * Annex D cannot carry this milestone and the plan said so before a line was written: its document
 * signer names an issuer, `CN=utopia iaca`, whose certificate ISO did not publish. So the fixtures
 * here are minted (`Signed.kt`), and the one thing the vector still proves — that a real ISO
 * document signer satisfies the profile we enforce — is asserted separately at the end.
 */
class SignerTrustVerifierTest {

    private val judged = Instant.parse("2020-11-01T00:00:00Z")

    private fun anchors(vararg der: ByteArray) = TrustAnchors.of(der.toList())

    private fun refuse(
        auth: IssuerAuth,
        anchors: TrustAnchors,
        at: Instant = judged,
    ): Refusal = assertFailsWith { runBlocking { SignerTrustVerifier.verify(auth, anchors, at) } }

    private fun authFor(chain: List<ByteArray>) =
        IssuerAuth(-7L, chain, ByteArray(0), ByteArray(0), ByteArray(64))

    // ---------- the anchor door ----------

    @Test
    fun `an empty anchor set is a configuration mistake, not a silent refusal of everything`() {
        val e = assertFailsWith<Refusal> { TrustAnchors.of(emptyList()) }
        assertEquals("e.self.config.anchors.f", e.error.code)
    }

    @Test
    fun `more anchors than we will read is refused`() {
        val many = List(TrustAnchors.MAX_ANCHORS + 1) { ByteArray(1) }
        val e = assertFailsWith<Refusal> { TrustAnchors.of(many) }
        assertEquals("e.input.range.mdoc.anchors.f", e.error.code)
    }

    @Test
    fun `an anchor larger than a certificate should be is refused before it is parsed`() {
        val e = assertFailsWith<Refusal> {
            TrustAnchors.of(listOf(ByteArray(TrustAnchors.MAX_ANCHOR_BYTES + 1)))
        }
        assertEquals("e.input.range.mdoc.anchor-size.f", e.error.code)
    }

    @Test
    fun `an anchor that will not parse names which one it was`() {
        val e = assertFailsWith<Refusal> { TrustAnchors.of(listOf(ByteArray(8) { 0x41 })) }
        assertEquals("e.input.format.mdoc.anchor.f", e.error.code)
        assertTrue(e.message!!.contains("position 0"))
    }

    // ---------- the happy path ----------

    @Test
    fun `a signer whose chain reaches a supplied anchor is trusted`(): Unit = runBlocking {
        val minted = Signed.chain()
        val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
        val trusted = SignerTrustVerifier.verify(auth, anchors(minted.root.encoded.toByteArray()), judged)
        assertEquals("CN=bakobo test ds,C=US", trusted.certificate.subject.name)
        assertEquals("CN=bakobo test iaca,C=US", trusted.anchor.subject.name)
        assertEquals(2, trusted.path.size, "the anchor is appended to the supplied chain")
    }

    @Test
    fun `a chain that already carries its root is not given a second copy of it`(): Unit = runBlocking {
        val minted = Signed.chain()
        val auth = authFor(
            listOf(minted.signer.encoded.toByteArray(), minted.root.encoded.toByteArray()),
        )
        val trusted = SignerTrustVerifier.verify(auth, anchors(minted.root.encoded.toByteArray()), judged)
        assertEquals(2, trusted.path.size)
    }

    @Test
    fun `the right anchor is picked out of a set that holds several`(): Unit = runBlocking {
        val minted = Signed.chain()
        val other = Signed.chain()
        val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
        val set = anchors(other.root.encoded.toByteArray(), minted.root.encoded.toByteArray())
        assertEquals(
            minted.root.encoded,
            SignerTrustVerifier.verify(auth, set, judged).anchor.encoded,
        )
    }

    // ---------- @s34u7x: a name is an index, never the decision ----------

    @Test
    fun `a self-signed root under a trusted authority's name is not trusted`(): Unit = runBlocking {
        // The impostor's root carries the same distinguished name as the real anchor. A verifier
        // that matched on the name would validate the chain internally and believe it, and the
        // anchor set would have contributed nothing at all.
        val real = Signed.chain()
        val impostorKey = Signed.key()
        val impostorRoot = Signed.iaca(impostorKey, name = "CN=bakobo test iaca,C=US")
        val impostorSignerKey = Signed.key()
        val impostorSigner = Signed.documentSigner(impostorSignerKey, impostorKey, impostorRoot)

        val auth = authFor(
            listOf(impostorSigner.encoded.toByteArray(), impostorRoot.encoded.toByteArray()),
        )
        // The impostor's chain ends self-signed, so it must *be* an anchor, which it is not.
        val e = refuse(auth, anchors(real.root.encoded.toByteArray()))
        assertEquals("e.party.signer.untrusted.f", e.error.code)
    }

    @Test
    fun `a chain that names an authority we hold no anchor for is refused as untrusted`(): Unit =
        runBlocking {
            val minted = Signed.chain()
            val strangerKey = Signed.key()
            val strangerRoot = Signed.iaca(strangerKey, name = "CN=some other authority,C=NZ")
            val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
            val e = refuse(auth, anchors(strangerRoot.encoded.toByteArray()))
            assertEquals("e.party.signer.untrusted.f", e.error.code)
            assertTrue(e.message!!.contains("bakobo test iaca"))
        }

    @Test
    fun `two anchors sharing one name are both tried, so a rotated root still verifies`(): Unit =
        runBlocking {
            // Distinguished names are not unique. An authority that rotates its root has two
            // anchors with one name, and a verifier that tried only the first would refuse a valid
            // credential about half the time -- and report it as a signature failure.
            val minted = Signed.chain()
            val decoy = Signed.chain()
            val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
            assertEquals("CN=bakobo test iaca,C=US", decoy.root.subject.name, "the decoy shares the name")
            val set = anchors(decoy.root.encoded.toByteArray(), minted.root.encoded.toByteArray())
            assertEquals(minted.root.encoded, SignerTrustVerifier.verify(auth, set, judged).anchor.encoded)
        }

    @Test
    fun `the anchor is found by key identifier, so a name collision costs nothing`(): Unit =
        runBlocking {
            // Two roots sharing one distinguished name, only one of which issued this signer.
            // Selecting by name would have offered both and relied on the signature check to sort
            // them out; selecting by authority key identifier offers exactly the right one.
            val minted = Signed.chain()
            val decoy = Signed.chain()
            val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
            val set = anchors(decoy.root.encoded.toByteArray(), minted.root.encoded.toByteArray())
            val trusted = SignerTrustVerifier.verify(auth, set, judged)
            assertEquals(minted.root.encoded, trusted.anchor.encoded)
            assertTrue(
                minted.signer.authorityKeyIdentifier.contentEquals(minted.root.subjectKeyIdentifier),
                "the fixture actually exercises the identifier link",
            )
        }

    @Test
    fun `a signer with no authority key identifier still verifies, by name`(): Unit = runBlocking {
        // The fallback, and it is deliberate (@7hthtc). This is not a security boundary -- path
        // validation runs either way -- so refusing a certificate for omitting metadata would be
        // strictness with nothing to buy.
        val rootKey = Signed.key()
        val root = Signed.iaca(rootKey)
        val signerKey = Signed.key()
        val signer = Signed.documentSigner(signerKey, rootKey, root, includeAuthorityKeyId = false)
        assertEquals(null, signer.authorityKeyIdentifier, "the fixture has no AKI to match on")
        val auth = authFor(listOf(signer.encoded.toByteArray()))
        SignerTrustVerifier.verify(auth, anchors(root.encoded.toByteArray()), judged)
    }

    @Test
    fun `an authority key identifier that matches no anchor falls back rather than refusing`(): Unit =
        runBlocking {
            // A certificate pointing at a key identifier we do not hold is still verified on its
            // signature. The alternative refuses conformant credentials over a mis-stamped
            // extension, and buys nothing, because the wrong anchor could never have been accepted.
            val minted = Signed.chain()
            val stranger = Signed.chain()
            val signer = Signed.documentSigner(
                Signed.key(), minted.rootKey, minted.root,
                authorityKeyIdOverride = stranger.root,
            )
            val auth = authFor(listOf(signer.encoded.toByteArray()))
            // Points at the stranger's key, was issued by minted's, and minted's is the only anchor.
            SignerTrustVerifier.verify(auth, anchors(minted.root.encoded.toByteArray()), judged)
        }

    // ---------- the certificate profile ----------

    @Test
    fun `a signer with no document-signer extended key usage is refused`(): Unit = runBlocking {
        val minted = Signed.chain(eku = null)
        val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
        val e = refuse(auth, anchors(minted.root.encoded.toByteArray()))
        assertEquals("e.rule.mdoc.signer.eku.f", e.error.code)
    }

    @Test
    fun `a signer carrying some other extended key usage is refused`(): Unit = runBlocking {
        val minted = Signed.chain(eku = "1.3.6.1.5.5.7.3.1")   // TLS server authentication
        val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
        val e = refuse(auth, anchors(minted.root.encoded.toByteArray()))
        assertEquals("e.rule.mdoc.signer.eku.f", e.error.code)
    }

    @Test
    fun `a document-signer marking that a verifier may ignore is refused`(): Unit = runBlocking {
        // ISO's Annex B gives this extension presence M and criticality C (@zgoa4i). A marking a
        // relying party is free to ignore does not constrain what the key may sign.
        val minted = Signed.chain(ekuCritical = false)
        val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
        val e = refuse(auth, anchors(minted.root.encoded.toByteArray()))
        assertEquals("e.rule.mdoc.signer.eku-critical.f", e.error.code)
    }

    @Test
    fun `a signer valid for longer than 457 days is refused, and the refusal names both numbers`(): Unit =
        runBlocking {
            val minted = Signed.chain(
                signerNotAfter = Instant.parse("2020-01-01T00:00:00Z")
                    .plus(kotlin.time.Duration.parse("500d")),
            )
            val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
            val e = refuse(auth, anchors(minted.root.encoded.toByteArray()))
            assertEquals("e.rule.mdoc.signer.validity.f", e.error.code)
            assertTrue(e.message!!.contains("500"))
            assertTrue(e.message!!.contains("457"))
        }

    @Test
    fun `a signer valid for exactly 457 days is accepted, so the bound is not off by one`(): Unit =
        runBlocking {
            val minted = Signed.chain(
                signerNotAfter = Instant.parse("2020-01-01T00:00:00Z")
                    .plus(kotlin.time.Duration.parse("457d")),
            )
            val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
            SignerTrustVerifier.verify(auth, anchors(minted.root.encoded.toByteArray()), judged)
        }

    @Test
    fun `an anchor issued for a calendar twenty years is accepted, leap days and all`(): Unit =
        runBlocking {
            // Measured against the real AAMVA trust list on 2026-08-28: the AAMVA DTS Root CA runs
            // 2023-03-31 to 2043-03-31, which is 7305 days rather than 7300, because twenty
            // calendar years contains five leap days. A ceiling written as 20 * 365 refuses the
            // root of the entire US mDL trust service, and nothing in our own minted fixtures would
            // ever have shown it -- they were all built by adding a round number of days.
            // 2020-01-01 to 2040-01-01 is the same 7305 days as AAMVA's root, and unlike AAMVA's
            // it contains the instant these tests judge against.
            val minted = Signed.chain(
                rootNotBefore = Instant.parse("2020-01-01T00:00:00Z"),
                rootNotAfter = Instant.parse("2040-01-01T00:00:00Z"),
            )
            val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
            SignerTrustVerifier.verify(auth, anchors(minted.root.encoded.toByteArray()), judged)
        }

    @Test
    fun `an anchor valid for longer than twenty years is refused as the anchor's problem`(): Unit =
        runBlocking {
            val minted = Signed.chain(
                rootNotAfter = Instant.parse("2020-01-01T00:00:00Z")
                    .plus(kotlin.time.Duration.parse("8000d")),
            )
            val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
            val e = refuse(auth, anchors(minted.root.encoded.toByteArray()))
            assertEquals("e.rule.mdoc.anchor.validity.f", e.error.code)
        }

    @Test
    fun `an extended key usage extension that is not a sequence leaves the signer unmarked`(): Unit =
        runBlocking {
            // Fail closed rather than guessing: an extension we cannot read is an extension that
            // does not say what we needed it to say.
            val minted = Signed.chain()
            val signerKey = Signed.key()
            val signer = Signed.documentSigner(
                signerKey, minted.rootKey, minted.root,
                rawEkuExtension = byteArrayOf(0x02, 0x01, 0x01),   // an INTEGER, not a SEQUENCE
            )
            val auth = authFor(listOf(signer.encoded.toByteArray()))
            val e = refuse(auth, anchors(minted.root.encoded.toByteArray()))
            assertEquals("e.rule.mdoc.signer.eku.f", e.error.code)
        }

    @Test
    fun `when several same-named anchors all fail, the first reason is the one reported`(): Unit =
        runBlocking {
            // Two decoys sharing the real issuer's name, neither of which signed anything here.
            // Both are tried, and the refusal is the first failure rather than the last.
            val minted = Signed.chain()
            val decoyA = Signed.chain()
            val decoyB = Signed.chain()
            val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
            val set = anchors(decoyA.root.encoded.toByteArray(), decoyB.root.encoded.toByteArray())
            assertEquals("e.proof.chain.sig.f", refuse(auth, set).error.code)
        }

    @Test
    fun `when several same-named anchors are all out of profile, that is what is reported`(): Unit =
        runBlocking {
            val minted = Signed.chain()
            val long = kotlin.time.Duration.parse("8000d")
            val start = Instant.parse("2020-01-01T00:00:00Z")
            val a = Signed.iaca(Signed.key(), notBefore = start, notAfter = start.plus(long))
            val b = Signed.iaca(Signed.key(), notBefore = start, notAfter = start.plus(long))
            val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
            val set = anchors(a.encoded.toByteArray(), b.encoded.toByteArray())
            assertEquals("e.rule.mdoc.anchor.validity.f", refuse(auth, set).error.code)
        }

    // ---------- path validation, each failure by its own code ----------

    @Test
    fun `a certificate past its window at the judged instant is refused as expired`(): Unit = runBlocking {
        val minted = Signed.chain()
        val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
        val e = refuse(auth, anchors(minted.root.encoded.toByteArray()), Instant.parse("2024-01-01T00:00:00Z"))
        assertEquals("e.proof.chain.expired.f", e.error.code)
        assertTrue(e.message!!.contains("2024"), "the refusal says which moment it judged")
    }

    @Test
    fun `a certificate not yet in its window at the judged instant is refused as not yet valid`(): Unit =
        runBlocking {
            val minted = Signed.chain()
            val auth = authFor(listOf(minted.signer.encoded.toByteArray()))
            val e = refuse(auth, anchors(minted.root.encoded.toByteArray()), Instant.parse("2019-01-01T00:00:00Z"))
            assertEquals("e.proof.chain.not-yet-valid.f", e.error.code)
        }

    @Test
    fun `a signer not actually issued by the anchor is refused`(): Unit = runBlocking {
        // Same names, different keys: the chain links by name and fails by signature.
        val real = Signed.chain()
        val impostorKey = Signed.key()
        val impostorRoot = Signed.iaca(impostorKey, name = "CN=bakobo test iaca,C=US")
        val signerKey = Signed.key()
        val signer = Signed.documentSigner(signerKey, impostorKey, impostorRoot)
        val auth = authFor(listOf(signer.encoded.toByteArray()))
        val e = refuse(auth, anchors(real.root.encoded.toByteArray()))
        assertEquals("e.proof.chain.sig.f", e.error.code)
    }

    @Test
    fun `each way Multipaz can reject a path gets its own code`() {
        // Tested on the mapping directly rather than by contorting fixtures. Multipaz checks
        // signatures before names, so SubjectIssuerMismatch cannot be provoked through a real
        // chain -- a path whose names disagree fails on a signature first. Exercising the mapping
        // here is what keeps the code reachable and the enumeration honest, rather than shipping a
        // branch nobody has ever seen taken.
        val at = judged
        val cases = listOf(
            X509CertChainValidationException.Expired(at) to "e.proof.chain.expired.f",
            X509CertChainValidationException.NotYetValid(at) to "e.proof.chain.not-yet-valid.f",
            X509CertChainValidationException.Signature() to "e.proof.chain.sig.f",
            X509CertChainValidationException.SubjectIssuerMismatch() to "e.proof.chain.name.f",
            X509CertChainValidationException.KeyUsageMissing() to "e.proof.chain.authority.f",
            X509CertChainValidationException.BasicConstraintsMissing() to "e.proof.chain.authority.f",
            X509CertChainValidationException.BasicConstraintsNotCA() to "e.proof.chain.authority.f",
            X509CertChainValidationException.BasicConstraintsPathLength() to "e.proof.chain.authority.f",
        )
        for ((exception, code) in cases) {
            assertEquals(code, SignerTrustVerifier.refusalFor(exception, at).error.code)
        }
        assertEquals(
            5,
            cases.map { it.second }.toSet().size,
            "eight ways to fail, five codes: the four authority cases share one, with the reason " +
                "carried as an argument rather than as four codes nobody would branch on separately",
        )
    }

    @Test
    fun `a certificate that is not a certificate authority may not have issued the one below it`(): Unit =
        runBlocking {
            // Two document signers stacked: the upper one has no CA basic constraints.
            val minted = Signed.chain()
            val middleKey = Signed.key()
            val middle = Signed.documentSigner(middleKey, minted.rootKey, minted.root, name = "CN=middle,C=US")
            val leafKey = Signed.key()
            val leaf = Signed.documentSigner(leafKey, middleKey, middle)
            val auth = authFor(
                listOf(leaf.encoded.toByteArray(), middle.encoded.toByteArray()),
            )
            val e = refuse(auth, anchors(minted.root.encoded.toByteArray()))
            assertTrue(
                e.error.code.startsWith("e.proof.chain."),
                "expected a path-validation refusal, got ${e.error.code}",
            )
        }

    // ---------- what is left of x5chain itself ----------

    @Test
    fun `a chain with nothing in it is refused for having no signer`(): Unit = runBlocking {
        val set = anchors(Signed.chain().root.encoded.toByteArray())
        assertEquals("e.input.missing.mdoc.signer.f", refuse(authFor(emptyList()), set).error.code)
    }

    @Test
    fun `an unreadable leaf and an unreadable certificate above it are told apart`(): Unit = runBlocking {
        val minted = Signed.chain()
        val set = anchors(minted.root.encoded.toByteArray())
        assertEquals(
            "e.input.format.mdoc.signer.f",
            refuse(authFor(listOf(ByteArray(8) { 0x41 })), set).error.code,
        )
        assertEquals(
            "e.input.format.mdoc.chain.f",
            refuse(
                authFor(listOf(minted.signer.encoded.toByteArray(), ByteArray(8) { 0x41 })),
                set,
            ).error.code,
        )
    }

    // ---------- the one thing Annex D can still say here ----------

    @Test
    fun `ISO's own document signer satisfies the profile this milestone enforces`(): Unit = runBlocking {
        // Not a chain test -- there is no root to chain to. It is a check that the rules we enforce
        // are rules a real, standard-published certificate actually meets, which is the cheapest
        // guard there is against having invented a profile nobody conforms to.
        val response = ByteArray(AnnexD.ISO_18013_5_ANNEX_D_DEVICE_RESPONSE.length / 2) {
            val s = AnnexD.ISO_18013_5_ANNEX_D_DEVICE_RESPONSE
            ((Character.digit(s[it * 2], 16) shl 4) or Character.digit(s[it * 2 + 1], 16)).toByte()
        }
        val auth = MdocDecoder.decode(response).documents.single().issuerSigned.issuerAuth
        val e = refuse(auth, anchors(Signed.chain().root.encoded.toByteArray()))
        // It reaches the anchor question, which means it passed the profile checks before it.
        assertEquals("e.party.signer.untrusted.f", e.error.code)
    }
}
