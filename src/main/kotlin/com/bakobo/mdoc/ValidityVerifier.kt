package com.bakobo.mdoc

import kotlin.time.Instant
import org.multipaz.crypto.X509Cert

/**
 * M5: was this credential in force at the moment the caller named?
 *
 * There is no clock in this file, and there is none anywhere else in the library either
 * (`this.i` @rv424m). The instant arrives as an argument, has no default, and is carried into the
 * verdict, so a verification rendered against an unusual moment says so rather than looking like
 * every other one.
 *
 * Two windows are checked, and they are not the same window. The security object says how long the
 * issuer stands behind the attestation. The document signer's certificate says how long that key
 * was entitled to say anything at all. A credential can sit inside the first and outside the
 * second, and that combination is the one worth catching: it is what a leaked signing key produces
 * after its certificate has lapsed.
 */
object ValidityVerifier {

    fun verify(mso: Mso, signer: X509Cert, at: Instant): Validity {
        val window = mso.validity

        if (at < window.validFrom) {
            throw MdocCodes.CREDENTIAL_NOT_YET_VALID("at" to at, "from" to window.validFrom)
        }
        if (at > window.validUntil) {
            throw MdocCodes.CREDENTIAL_EXPIRED("at" to at, "until" to window.validUntil)
        }

        // The issuer cannot have signed before its certificate began or after it ended. A security
        // object claiming otherwise is either back-dated or signed by a key whose certificate had
        // already lapsed, and both are worth refusing even when the credential's own window is open.
        if (window.signed < signer.validityNotBefore || window.signed > signer.validityNotAfter) {
            throw MdocCodes.SIGNED_OUTSIDE_CERTIFICATE(
                "signed" to window.signed,
                "subject" to signer.subject.name,
            )
        }

        return Validity(
            judgedAt = at,
            window = window,
            /**
             * The issuer's own advice about when a fresher credential should exist, reported and
             * never enforced: a credential past its expected update has not expired, and treating
             * the two alike would refuse credentials the issuer still stands behind.
             */
            pastExpectedUpdate = window.expectedUpdate?.let { at > it } ?: false,
        )
    }
}

/** When this verdict was rendered, and the window it was rendered against. */
class Validity internal constructor(
    val judgedAt: Instant,
    val window: ValidityInfo,
    val pastExpectedUpdate: Boolean,
)
