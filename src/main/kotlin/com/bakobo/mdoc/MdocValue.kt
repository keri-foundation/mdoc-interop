package com.bakobo.mdoc

import kotlin.time.Instant
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborInt
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.DiagnosticOption
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr

/**
 * The value of one disclosed element.
 *
 * This type exists so that Multipaz does not (`this.i` @k2zruo). A verified element used to hand
 * back Multipaz's `DataItem`, which meant reading one required depending on a wallet SDK's CBOR
 * classes — so a minor release there could break a consumer here, and @lggyhp says Multipaz supplies
 * primitives rather than appearing in what we promise.
 *
 * It deliberately does not convert values into ordinary Kotlin types and stop there. An mdoc element
 * may be a text string, a boolean, a byte string holding a JPEG, a tagged full date, or a nested
 * array of maps — and flattening a tagged date into a `String` loses the distinction the issuer
 * signed. So the accessors below cover the shapes an mdoc actually uses, each returning null rather
 * than throwing when the value is something else, and [encoded] is always there for a caller who
 * wants what we did not anticipate.
 */
class MdocValue internal constructor(
    private val item: DataItem,
    /** The element's value as CBOR, exactly as it appeared inside the wrapper the issuer digested. */
    val encoded: ByteArray,
) {
    /** CBOR diagnostic notation, which is what the evidence record carries. Never null. */
    val diagnostic: String by lazy { Cbor.toDiagnostics(item, setOf(DiagnosticOption.PRETTY_PRINT)) }

    /** The value as text, or null if it is not a text string. `family_name`, `document_number`. */
    fun asTextOrNull(): String? = (item as? Tstr)?.value

    /** The value as a whole number, or null. `age_in_years`, `un_distinguishing_sign` is text. */
    fun asNumberOrNull(): Long? = (item as? CborInt)?.asNumber

    /** The value as a boolean, or null. Every `age_over_NN` element is one of these. */
    fun asBooleanOrNull(): Boolean? = when {
        item !is Simple -> null
        item == Simple.TRUE -> true
        item == Simple.FALSE -> false
        else -> null
    }

    /** The value as bytes, or null. `portrait` and `signature_usual_mark` are these. */
    fun asBytesOrNull(): ByteArray? = (item as? Bstr)?.value

    /**
     * The value as a date, or null.
     *
     * mdoc dates are `full-date` (CBOR tag 1004) for `birth_date`, `issue_date` and `expiry_date`,
     * and `tdate` for a few others. Both are accepted; anything else returns null rather than
     * guessing at what a string was meant to mean.
     */
    fun asDateOrNull(): String? = runCatching { item.asDateString.toString() }
        .recoverCatching { item.asDateTimeString.toString() }
        .getOrNull()

    /** The value as an instant, or null, for the elements that carry a time as well as a date. */
    fun asInstantOrNull(): Instant? = runCatching { item.asDateTimeString }.getOrNull()

    override fun toString() = diagnostic
}
