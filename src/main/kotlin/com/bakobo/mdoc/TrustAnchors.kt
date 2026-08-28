package com.bakobo.mdoc

import kotlinx.io.bytestring.ByteString
import org.multipaz.crypto.X509Cert

/**
 * The IACA certificates a caller is willing to trust, and the second named door in this library.
 *
 * Anchors arrive from outside like everything else, so they are bounded before they are parsed and
 * parsed before they are trusted (`dev/standards/input-handling.md`). Where they came from — a
 * VICAL, a jurisdiction's published list, a file someone put on disk — is deliberately not this
 * repo's business (`this.i` @opsn52); it takes them as input and has no opinion about their
 * provenance.
 *
 * An empty set is refused rather than treated as "trust nothing", because the two are the same
 * verdict for opposite reasons, and only one of them is a configuration mistake worth reporting.
 */
class TrustAnchors private constructor(val certificates: List<X509Cert>) {

    companion object {
        /**
         * A flood guard, not an opinion about how many issuers exist. AAMVA's VICAL carries a few
         * dozen; a thousand is far beyond any real list and far below anything that would trouble
         * the process.
         */
        const val MAX_ANCHORS = 1_000

        /** The largest DER certificate we will read. Real ones are one to two kilobytes. */
        const val MAX_ANCHOR_BYTES = 64 * 1024

        fun of(der: List<ByteArray>): TrustAnchors {
            if (der.isEmpty()) throw MdocCodes.NO_TRUST_ANCHORS()
            if (der.size > MAX_ANCHORS) {
                throw MdocCodes.TOO_MANY_TRUST_ANCHORS("actual" to der.size, "limit" to MAX_ANCHORS)
            }
            val parsed = der.mapIndexed { index, bytes ->
                if (bytes.size > MAX_ANCHOR_BYTES) {
                    throw MdocCodes.TRUST_ANCHOR_TOO_LARGE(
                        "index" to index,
                        "limit" to MAX_ANCHOR_BYTES,
                    )
                }
                try {
                    val certificate = X509Cert(ByteString(bytes))
                    // X509Cert parses lazily; touching these is what makes the refusal happen here
                    // rather than somewhere downstream that cannot explain it.
                    certificate.subject
                    certificate.ecPublicKey
                    certificate
                } catch (e: Throwable) {
                    throw MdocCodes.TRUST_ANCHOR_UNREADABLE("index" to index)
                }
            }
            return TrustAnchors(parsed)
        }
    }
}
