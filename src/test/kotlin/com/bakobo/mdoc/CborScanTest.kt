package com.bakobo.mdoc

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The structural pass, tested directly rather than only through the door.
 *
 * It is worth its own suite because it is the one piece here that must be *total*: on any byte
 * sequence at all, hostile or absurd, it has to return or refuse without recursing, hanging, or
 * allocating in proportion to what the input claims about itself. That property is invisible from
 * the door, where every input is a plausible credential.
 */
class CborScanTest {

    private fun scan(hex: String, maxDepth: Int = 32) = CborScan.scan(bytes(hex), maxDepth)

    private fun bytes(hex: String) = ByteArray(hex.length / 2) {
        ((Character.digit(hex[it * 2], 16) shl 4) or Character.digit(hex[it * 2 + 1], 16)).toByte()
    }

    private fun failure(hex: String, maxDepth: Int = 32) =
        assertFailsWith<CborScan.Failed> { scan(hex, maxDepth) }

    // ---------- the shapes CBOR admits ----------

    @Test
    fun `an integer is complete at its head`() {
        assertEquals(1, scan("01").end)
        assertEquals(0, scan("01").declaredMapEntries)
    }

    @Test
    fun `a negative integer is complete at its head`() {
        assertEquals(1, scan("20").end)
    }

    @Test
    fun `each integer width is walked`() {
        assertEquals(2, scan("1818").end)          // uint8
        assertEquals(3, scan("190100").end)        // uint16
        assertEquals(5, scan("1a00010000").end)    // uint32
        assertEquals(9, scan("1b0000000100000000").end) // uint64
    }

    @Test
    fun `a number larger than its own encoding is a number, not an overlong length`() {
        // The guard that stops a declared length from exceeding the input must not fire here: an
        // epoch-millisecond timestamp is four bytes of head describing a value in the billions.
        assertEquals(5, scan("1a5f5e1000").end)
    }

    @Test
    fun `strings are skipped by their length`() {
        assertEquals(4, scan("63616263").end)      // "abc"
        assertEquals(3, scan("4200ff").end)        // h'00ff'
    }

    @Test
    fun `arrays and maps are walked, and map entries are counted`() {
        assertEquals(0, scan("820102").declaredMapEntries)
        assertEquals(1, scan("a1616101").declaredMapEntries)
        assertEquals(2, scan("a2616101616202").declaredMapEntries)
    }

    @Test
    fun `a nested map's entries are counted too`() {
        assertEquals(2, scan("a16161a1616202").declaredMapEntries)
    }

    @Test
    fun `a tag is followed by exactly one item`() {
        assertEquals(2, scan("c101").end)
        assertEquals(3, scan("d81801").end)
    }

    @Test
    fun `range collection records only definite tag 24 byte strings`() {
        assertTrue(CborScan.scan(bytes("d8184100"), 32).taggedBstrRanges.isEmpty())
        val range = CborScan.scan(bytes("82d8184100d8184101"), 32, true).taggedBstrRanges
        assertEquals(listOf(1 to 5, 5 to 9), range.map { it.start to it.end })
        assertTrue(CborScan.scan(bytes("d81801"), 32, true).taggedBstrRanges.isEmpty())
        assertTrue(CborScan.scan(bytes("d8185f4100ff"), 32, true).taggedBstrRanges.isEmpty())
    }

    @Test
    fun `simple values and floats are walked`() {
        assertEquals(1, scan("f5").end)            // true
        assertEquals(2, scan("f820").end)          // simple(32)
        assertEquals(3, scan("f93c00").end)        // float16
        assertEquals(5, scan("fa3f800000").end)    // float32
        assertEquals(9, scan("fb3ff0000000000000").end) // float64
    }

    // ---------- indefinite lengths ----------

    @Test
    fun `an indefinite array closes at its break`() {
        assertEquals(4, scan("9f0102ff").end)
    }

    @Test
    fun `an indefinite map's entries are counted when it closes`() {
        assertEquals(1, scan("bf616101ff").declaredMapEntries)
    }

    @Test
    fun `an indefinite string closes at its break`() {
        // Two chunks, h'0102' and h'00', then the break.
        assertEquals(7, scan("5f4201024100ff").end)
    }

    @Test
    fun `an indefinite map that closes mid-entry is refused`() {
        failure("bf6161ff")
    }

    @Test
    fun `an indefinite integer is not CBOR`() {
        failure("1f")
    }

    @Test
    fun `an indefinite tag is not CBOR`() {
        failure("df")
    }

    // ---------- what it refuses ----------

    @Test
    fun `a reserved additional-information value is refused`() {
        for (head in listOf("1c", "1d", "1e")) failure(head)
    }

    @Test
    fun `a break with no indefinite container open is refused`() {
        failure("ff")        // at the top level
        failure("8201ff")    // and inside a definite-length container
    }

    @Test
    fun `a head that runs off the end is refused`() {
        failure("18")          // announces one more byte and has none
        failure("19")
        failure("1a")
        failure("1b")
    }

    @Test
    fun `a string whose length runs off the end is refused`() {
        failure("436162")   // announces three bytes and supplies two
    }

    @Test
    fun `a length whose top bit is set reads as negative and is refused rather than trusted`() {
        // An eight-byte length of 0xFFFF... does not fit a signed 64-bit integer. Treating the
        // resulting negative number as "small" is how a length check becomes a buffer overrun
        // somewhere else, so it is refused on the sign alone.
        failure("5bffffffffffffffff")
    }

    @Test
    fun `a container that declares more items than the input could hold is refused`() {
        failure("9a7fffffff")   // array of 2 billion items in five bytes
        failure("bb7fffffffffffffff")
    }

    @Test
    fun `a container left unfinished is refused`() {
        failure("8201")         // array(2) with one item
        failure("a1")           // map(1) with nothing
    }

    @Test
    fun `nesting past the bound is refused, and the bound is where it is set`() {
        val e = failure("81818101", maxDepth = 2)   // three arrays deep, bound of two
        assertTrue(e.tooDeep)
        assertEquals(3, scan("818101", maxDepth = 3).end)  // two deep, bound of three
    }

    @Test
    fun `a malformed input reports where it gave up, not what it contained`() {
        val e = failure("82011c")
        assertTrue(!e.tooDeep)
        assertEquals(2, e.offset)
    }

    // ---------- the nested door ----------

    @Test
    fun `nested content is decoded only when it is well formed, bounded, and complete`() {
        assertTrue(CborScan.decodeNested(bytes("01")) != null)
        // Too deep: the whole point of the nested door.
        assertTrue(CborScan.decodeNested(ByteArray(2_000) { 0x81.toByte() } + byteArrayOf(0x00)) == null)
        // Not well formed.
        assertTrue(CborScan.decodeNested(bytes("1c")) == null)
        // Well formed, but with bytes after it. A byte string holding one CBOR item plus trailing
        // rubbish is not one CBOR item, and accepting it would let a producer hide content that
        // every other reader ignores.
        assertTrue(CborScan.decodeNested(bytes("0101")) == null)
    }

    // ---------- trailing content is the door's business, but the scan is what reveals it ----------

    @Test
    fun `the scan ends at the end of the first complete item`() {
        assertEquals(1, scan("0101").end)
    }
}
