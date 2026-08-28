package com.bakobo.mdoc

import kotlin.time.Instant

/**
 * The whole sequence, and the only thing a caller needs to know about.
 *
 * What it returns is the point of this repo. A boolean would be cheaper and would let a relying
 * party say "we verified this", which is a sentence nobody can check. A [Verdict] says which checks
 * ran, which one refused if any did, and — just as importantly — which ones never ran because an
 * earlier one stopped the sequence. `this.i` @xh5ezh: the point is the enumeration.
 *
 * Checks run in order and stop at the first refusal, because each one is only meaningful if the one
 * before it held: reading a security object before its signature verifies makes an attacker's
 * structure reachable (@lhzg44), and judging a credential's window before knowing who signed it
 * judges a stranger's calendar.
 */
object MdocVerifier {

    /**
     * Runs the whole sequence.
     *
     * `suspend` because every cryptographic primitive underneath is (`this.i` @2aimcr), and hiding
     * that behind an internal `runBlocking` would borrow a caller's thread without saying so. A
     * caller that is not already in a coroutine wraps this the way [Cli] does — one `runBlocking`
     * at the process boundary, which is where blocking is honest. A caller inside a coroutine
     * simply calls it.
     */
    suspend fun verify(request: VerificationRequest): Verdict {
        val checks = mutableListOf<CheckRecord>()
        // Whatever is established before a refusal is kept and reported. "Six of seventeen elements
        // verified, then refused because the signer is not one we trust" is a materially different
        // account from "refused", and it is the one a relying party can act on -- the difference
        // between not accepting a credential and not knowing anything about it (@xh5ezh).
        var document: DecodedDocument? = null
        var mso: Mso? = null
        var disclosures: Disclosures? = null
        var signer: TrustedSigner? = null
        var validity: Validity? = null
        var walletReported: WalletReported? = null

        suspend fun <T> step(name: String, block: suspend () -> T): T? = try {
            val value = block()
            checks += CheckRecord(name, CheckOutcome.PASSED, null)
            value
        } catch (refusal: Refusal) {
            checks += CheckRecord(name, CheckOutcome.REFUSED, refusal)
            null
        }

        fun refused() = Verdict(
            false, checks + notRun(checks), request, document, mso, disclosures, signer, validity,
            null, walletReported,
        )

        val response = step(DECODED) { MdocDecoder.decode(request.deviceResponse, request.limits) }
            ?: return refused()

        // One document is the case every deployed mDL presents. More than one is legal, and
        // verifying only the first while reporting on "the credential" would be an evidence record
        // that quietly picks a document for the reader.
        if (response.documents.size != 1) {
            checks += CheckRecord(
                SINGLE_DOCUMENT,
                CheckOutcome.REFUSED,
                MdocCodes.MULTIPLE_DOCUMENTS("count" to response.documents.size),
            )
            return refused()
        }
        checks += CheckRecord(SINGLE_DOCUMENT, CheckOutcome.PASSED, null)
        document = response.documents.single()
        walletReported = WalletReported(response.documentErrors, document.errors)

        val issuerAuth = step(ISSUER_SIGNATURE) { IssuerAuthVerifier.verify(document) }
            ?: return refused()
        mso = issuerAuth.mso

        disclosures = step(ELEMENT_DIGESTS) { DisclosureVerifier.verify(document, mso) }
            ?: return refused()

        signer = step(SIGNER_TRUSTED) {
            SignerTrustVerifier.verify(document.issuerSigned.issuerAuth, request.anchors, request.at)
        } ?: return refused()

        validity = step(IN_FORCE) {
            ValidityVerifier.verify(mso, signer.certificate, request.at)
        } ?: return refused()

        // Device authentication is the one check a caller can decline to make, and declining is
        // recorded rather than passed over. A verifier that silently skipped it would be reporting
        // a stronger claim than it checked.
        val device = if (request.session == null) {
            checks += CheckRecord(DEVICE_AUTHENTICATED, CheckOutcome.NOT_RUN, null)
            null
        } else {
            step(DEVICE_AUTHENTICATED) {
                DeviceAuthVerifier.verify(document, mso, request.session)
            } ?: return refused()
        }

        return Verdict(
            verified = true,
            checks = checks,
            request = request,
            document = document,
            mso = mso,
            disclosures = disclosures,
            signer = signer,
            validity = validity,
            device = device,
            walletReported = walletReported,
        )
    }

    /**
     * Everything after the refusal, recorded as never having run. Absence of a failure is not
     * evidence of a pass, and a record that simply omitted them would imply otherwise.
     */
    private fun notRun(checks: List<CheckRecord>): List<CheckRecord> {
        val ran = checks.map { it.name }.toSet()
        return ORDER.filterNot { it in ran }.map { CheckRecord(it, CheckOutcome.NOT_RUN, null) }
    }

    const val DECODED = "response.decoded"
    const val SINGLE_DOCUMENT = "response.single-document"
    const val ISSUER_SIGNATURE = "issuer.signature"
    const val ELEMENT_DIGESTS = "elements.digests"
    const val SIGNER_TRUSTED = "signer.trusted"
    const val IN_FORCE = "credential.in-force"
    const val DEVICE_AUTHENTICATED = "device.authenticated"

    /** The sequence, in order. The suite asserts every verdict accounts for all of it. */
    val ORDER = listOf(
        DECODED, SINGLE_DOCUMENT, ISSUER_SIGNATURE, ELEMENT_DIGESTS,
        SIGNER_TRUSTED, IN_FORCE, DEVICE_AUTHENTICATED,
    )
}

/**
 * Everything the verifier needs, and nothing it could fetch for itself.
 *
 * [at] has no default on purpose (`this.i` @rv424m). [session] is nullable because a caller may
 * legitimately have no session — verifying a stored response after the fact — and its absence is
 * reported rather than hidden.
 */
class VerificationRequest(
    val deviceResponse: ByteArray,
    val anchors: TrustAnchors,
    val at: Instant,
    val session: SessionContext? = null,
    val limits: DecodeLimits = DecodeLimits.DEFAULT,
)

/**
 * The wallet's own account of what it could not return.
 *
 * Separated from everything else in the verdict because it is the one part no signature covers.
 */
class WalletReported internal constructor(
    val documentErrors: List<Map<String, Long>>,
    val elementErrors: Map<String, Map<String, Long>>,
)

enum class CheckOutcome { PASSED, REFUSED, NOT_RUN }

class CheckRecord internal constructor(
    val name: String,
    val outcome: CheckOutcome,
    val refusal: Refusal?,
)

/**
 * The evidence record: what was checked, what it concluded, and what it declined to conclude.
 */
class Verdict internal constructor(
    val verified: Boolean,
    val checks: List<CheckRecord>,
    val request: VerificationRequest,
    val document: DecodedDocument?,
    val mso: Mso?,
    val disclosures: Disclosures?,
    val signer: TrustedSigner?,
    val validity: Validity?,
    val device: DeviceAuthentication?,
    /** What the wallet said it could not supply. Testimony, not evidence (@gysltj). */
    val walletReported: WalletReported?,
) {
    /** The refusal that stopped the sequence, if one did. */
    val refusal: Refusal? get() = checks.firstOrNull { it.outcome == CheckOutcome.REFUSED }?.refusal
}
