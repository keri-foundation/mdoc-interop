package com.bakobo.mdoc

import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem

/**
 * A structural pass over CBOR bytes that never recurses. Its default scan allocates nothing
 * proportional to the input; the response door can opt into recording tag-24 byte-string ranges.
 *
 * It exists because the checks that matter cannot be made by the decoder that comes after it.
 * Measured against Multipaz 0.100.0 on 2026-08-28: `Cbor.decode` recurses, and 10,000 nested arrays
 * raise `StackOverflowError` — an `Error`, not an `Exception`, so it is not a failure a caller can
 * be handed. A depth bound enforced after decoding is not a bound at all, which is the
 * "bound that only exists downstream" anti-pattern in `dev/standards/input-handling.md`.
 *
 * It also counts how many map entries the encoding *declares*. The same measurement showed that
 * `Cbor.decode` accepts `{"a": 1, "a": 2}` and returns a one-entry map with no signal, so comparing
 * the declared count against the decoded count is how a duplicated key is caught. Counting is
 * enough: a collapsed entry is a lost entry however the duplicate keys were spelled, so this
 * catches value-level duplicates that a comparison of raw key bytes would miss.
 */
internal object CborScan {

    /**
     * The depth every *nested* decode is held to.
     *
     * A byte string's content is opaque to [scan] — it skips it by length, because at that level it
     * is bytes and not structure. But an mdoc is full of CBOR nested inside byte strings: an
     * element wrapper, a COSE protected header, a security object, a session transcript. Each of
     * those is a second door, and each was walked through unscanned until 2026-08-28, when the
     * review panel pointed out that ~10 KB of nested arrays hidden inside an `IssuerSignedItemBytes`
     * reaches `Cbor.decode` *before any signature is checked* and takes the process down with a
     * `StackOverflowError` — an `Error` that none of the catches on that path handle, so the CLI
     * dies with a stack trace and no evidence record. Exactly the pre-authentication denial of
     * service the outer door exists to stop, walking in through the side.
     */
    const val NESTED_MAX_DEPTH = 32

    /**
     * Decode CBOR that arrived inside a byte string, scanning it first.
     *
     * Every `Cbor.decode` in this library goes through here or through the door in [MdocDecoder],
     * and a test over the sources enforces that. Returns null when the content is not well-formed
     * or is too deep, leaving the caller to say what that means in its own vocabulary.
     */
    fun decodeNested(bytes: ByteArray): DataItem? {
        try {
            val scan = scan(bytes, NESTED_MAX_DEPTH)
            if (scan.end != bytes.size) return null
        } catch (failure: Failed) {
            return null
        }
        return try {
            Cbor.decode(bytes)
        } catch (e: IllegalArgumentException) {
            null
        }
    }

    class Result(val end: Int, val declaredMapEntries: Long, val taggedBstrRanges: List<ByteRange>)

    class ByteRange(val start: Int, val end: Int)

    /** Why a scan stopped. Mapped to codes by the caller, since the door owns the vocabulary. */
    class Failed(val tooDeep: Boolean, val offset: Int) : Exception()

    private const val BREAK = 0xFF

    /** One open container: how many items it still owes, and what it is. */
    private class Frame(
        var remaining: Long,
        val indefinite: Boolean,
        val isMap: Boolean,
        val tag24Start: Int? = null,
    ) {
        var seen: Long = 0
    }

    fun scan(bytes: ByteArray, maxDepth: Int, collectTaggedBstrRanges: Boolean = false): Result {
        var offset = 0
        var declaredMapEntries = 0L
        val taggedBstrRanges = ArrayList<ByteRange>()
        val stack = ArrayList<Frame>()
        // The top level owes exactly one item. Modelling it as a frame means the loop has one shape.
        stack.add(Frame(remaining = 1, indefinite = false, isMap = false))

        while (true) {
            while (stack.isNotEmpty() && !stack.last().indefinite && stack.last().remaining == 0L) {
                stack.removeAt(stack.size - 1)
            }
            if (stack.isEmpty()) return Result(offset, declaredMapEntries, taggedBstrRanges)
            if (offset >= bytes.size) throw Failed(tooDeep = false, offset = offset)

            val head = bytes[offset].toInt() and 0xFF
            val start = offset
            offset++

            if (head == BREAK) {
                val frame = stack.last()
                if (!frame.indefinite) throw Failed(tooDeep = false, offset = start)
                if (frame.isMap && frame.seen % 2 != 0L) throw Failed(tooDeep = false, offset = start)
                if (frame.isMap) declaredMapEntries += frame.seen / 2
                stack.removeAt(stack.size - 1)
                continue
            }

            stack.last().let { parent ->
                parent.seen++
                if (!parent.indefinite) parent.remaining--
            }

            val major = head ushr 5
            val info = head and 0x1F
            var value = 0L
            var indefinite = false
            when {
                info < 24 -> value = info.toLong()
                info == 24 -> value = readUnsigned(bytes, offset, 1, start).also { offset += 1 }
                info == 25 -> value = readUnsigned(bytes, offset, 2, start).also { offset += 2 }
                info == 26 -> value = readUnsigned(bytes, offset, 4, start).also { offset += 4 }
                info == 27 -> value = readUnsigned(bytes, offset, 8, start).also { offset += 8 }
                info == 31 -> {
                    // Only strings, arrays and maps may be indefinite. An indefinite integer, tag
                    // or simple value is not CBOR.
                    if (major !in 2..5) throw Failed(tooDeep = false, offset = start)
                    indefinite = true
                }
                else -> throw Failed(tooDeep = false, offset = start) // 28, 29, 30 are reserved
            }

            // A count or a length can never exceed the bytes available to satisfy it. Checking that
            // here is what keeps the scan total: no declared size can make it allocate or spin.
            //
            // Only for majors 2 to 5, where the head's number means "how many". For an integer or a
            // tag it means "what", and a credential may legitimately carry a number far larger than
            // its own encoding -- an issue date in epoch milliseconds already is one.
            if (major in 2..5 && !indefinite && (value < 0 || value > bytes.size)) {
                throw Failed(tooDeep = false, offset = start)
            }

            when (major) {
                0, 1 -> {}
                2, 3 -> {
                    if (indefinite) {
                        push(stack, Frame(0, indefinite = true, isMap = false), maxDepth, start)
                    } else {
                        if (offset + value > bytes.size) throw Failed(tooDeep = false, offset = start)
                        offset += value.toInt()
                        if (major == 2 && collectTaggedBstrRanges) {
                            stack.last().tag24Start?.let { taggedBstrRanges.add(ByteRange(it, offset)) }
                        }
                    }
                }
                4 -> push(stack, Frame(value, indefinite, isMap = false), maxDepth, start)
                5 -> {
                    if (!indefinite) declaredMapEntries += value
                    push(stack, Frame(value * 2, indefinite, isMap = true), maxDepth, start)
                }
                6 -> push(
                    stack,
                    Frame(1, indefinite = false, isMap = false,
                        tag24Start = if (collectTaggedBstrRanges && value == 24L) start else null),
                    maxDepth,
                    start,
                )
                // Major type 7 -- simple values and floats -- and major types 0 and 1 are
                // complete at their head; any payload they have was consumed by the width read
                // above, so there is nothing left to walk into.
                else -> {}
            }
        }
    }

    /** Compare the encoding's map-entry count with the decoded tree, which may have lost keys. */
    fun countMapEntries(item: DataItem): Long = when (item) {
        is org.multipaz.cbor.CborMap -> item.items.size.toLong() +
            item.items.entries.sumOf { countMapEntries(it.key) + countMapEntries(it.value) }
        is org.multipaz.cbor.CborArray -> item.items.sumOf { countMapEntries(it) }
        is org.multipaz.cbor.Tagged -> countMapEntries(item.taggedItem)
        else -> 0L
    }

    private fun push(stack: ArrayList<Frame>, frame: Frame, maxDepth: Int, offset: Int) {
        // The pseudo-frame for the top level does not count as a level of nesting.
        if (stack.size > maxDepth) throw Failed(tooDeep = true, offset = offset)
        stack.add(frame)
    }

    private fun readUnsigned(bytes: ByteArray, at: Int, width: Int, itemStart: Int): Long {
        if (at + width > bytes.size) throw Failed(tooDeep = false, offset = itemStart)
        var acc = 0L
        for (i in 0 until width) acc = (acc shl 8) or (bytes[at + i].toLong() and 0xFF)
        return acc
    }
}
