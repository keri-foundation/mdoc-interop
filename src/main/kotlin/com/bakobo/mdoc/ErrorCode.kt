package com.bakobo.mdoc

/**
 * An error's identity, as `dev/standards/error-codes.md` defines it:
 * `<sorter>.<descriptor>[.<sub>...].<disposition>`, lower kebab-case, meaning growing more specific
 * left to right, so a recipient can match a whole branch by prefix.
 *
 * This type re-expresses the grammar and the closed first-descriptor set, because the package that
 * enforces them, `bakobo/errors`, is Python and a JVM build cannot import it. `this.i` @bi533d
 * records that as an open tension and narrows what is copied: the grammar and the descriptor set,
 * and deliberately not the prefix matcher, which stays in one place because the consumer of these
 * codes lives on the Python side of the CLI boundary.
 */
class ErrorCode(
    val code: String,
    val title: String,
    val detail: String,
    val args: List<String> = emptyList(),
    val hint: String,
) {
    val sorter: String
    val descriptor: String
    val subs: List<String>
    val disposition: String

    init {
        val tokens = code.split('.')
        require(tokens.size >= 4) {
            "$code has no sub-descriptor. A first descriptor is a category, never a code."
        }
        sorter = tokens.first()
        descriptor = tokens[1]
        subs = tokens.subList(2, tokens.size - 1)
        disposition = tokens.last()

        require(sorter in SORTERS) { "$code: '$sorter' is not a sorter; expected one of $SORTERS." }
        require(disposition in DISPOSITIONS) {
            "$code: '$disposition' is not a disposition; expected one of $DISPOSITIONS."
        }
        require(descriptor in DESCRIPTORS) {
            "$code: '$descriptor' is not in the closed first-descriptor set $DESCRIPTORS."
        }
        for (sub in subs) {
            require(sub !in DISPOSITIONS) {
                "$code: '$sub' is reserved as a disposition and may not be a descriptor."
            }
            require(TOKEN.matches(sub)) { "$code: '$sub' is not a lower kebab-case token." }
        }
        val placeholders = PLACEHOLDER.findAll(detail).map { it.groupValues[1] }.toSet()
        require(placeholders == args.toSet()) {
            "$code: the detail template interpolates $placeholders but declares args $args."
        }
    }

    /** True when trying the same thing again could produce a different answer. */
    val retryable: Boolean get() = disposition == RETRYABLE

    /** Every prefix a recipient could match this code by, coarsest first. */
    val prefixes: List<String>
        get() = buildList {
            var acc = ""
            for (token in listOf(sorter, descriptor) + subs) {
                acc += "$token."
                add(acc)
            }
        }

    /** Mint a refusal, interpolating exactly the declared args and nothing else. */
    operator fun invoke(vararg values: Pair<String, Any?>): Refusal {
        val supplied = values.toMap()
        require(supplied.keys == args.toSet()) {
            "$code expects args ${args.toSet()} but was given ${supplied.keys}."
        }
        var message = detail
        for ((name, value) in supplied) message = message.replace("{$name}", value.toString())
        return Refusal(this, supplied, message)
    }

    override fun toString() = code

    private companion object {
        const val RETRYABLE = "r"
        val SORTERS = setOf("e", "w")
        val DISPOSITIONS = setOf("f", RETRYABLE)

        /**
         * Closed by the standard: adding a first descriptor is a change to `error-codes.md`, which
         * is what makes prefixes stable enough to build handlers on. Copied 2026-08-28; the estate-level fix is tracked as bakobo/errors tick 7d3l.
         */
        val DESCRIPTORS = setOf(
            "input", "id", "grant", "feature", "proof", "party", "state", "env", "self", "rule",
        )

        val TOKEN = Regex("[a-z0-9]+(-[a-z0-9]+)*")
        val PLACEHOLDER = Regex("\\{([a-z0-9_]+)}")
    }
}

/**
 * A refusal. Named for what it is: this library declines to proceed, and says which check declined.
 *
 * It carries the code rather than only prose, so a caller across the CLI boundary can branch on the
 * kind without matching strings — the property `dev/standards/error-handling.md` calls load-bearing
 * at a library boundary.
 */
class Refusal internal constructor(
    val error: ErrorCode,
    val args: Map<String, Any?>,
    message: String,
) : Exception(message)
