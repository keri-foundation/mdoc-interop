package com.bakobo.mdoc

/**
 * The two flood guards every response passes before anything reads what it says.
 *
 * Both numbers are guards, not opinions about what a legitimate credential weighs
 * (`dev/standards/input-handling.md`, rubric 1). The Annex D response is 3562 bytes and nests about
 * ten levels, and an mdoc carrying a portrait is a few tens of kilobytes, so a real credential sits
 * two orders of magnitude below the byte bound. They are deliberately not tunable upward: a caller
 * who can raise a flood guard is a caller who can remove it, and `this.i` @kx57aw records that no
 * requirement yet argues for that.
 */
class DecodeLimits(val maxBytes: Int, val maxDepth: Int) {
    init {
        require(maxBytes in 1..MAX_BYTES) { "maxBytes must be between 1 and $MAX_BYTES." }
        require(maxDepth in 1..MAX_DEPTH) { "maxDepth must be between 1 and $MAX_DEPTH." }
    }

    companion object {
        private const val MAX_BYTES = 2 * 1024 * 1024
        private const val MAX_DEPTH = 32

        val DEFAULT = DecodeLimits(MAX_BYTES, MAX_DEPTH)
    }
}
