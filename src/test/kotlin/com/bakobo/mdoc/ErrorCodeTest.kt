package com.bakobo.mdoc

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The grammar of `dev/standards/error-codes.md`, enforced at the point a code is minted.
 *
 * This duplicates a slice of `bakobo/errors`, which is Python and cannot be imported here. `this.i`
 * @bi533d records that as a tension rather than pretending it is fine: what is copied is the closed
 * first-descriptor set and the grammar, and nothing else -- the prefix matcher stays where the
 * standard put it, because the consumer of these codes is on the Python side of the CLI boundary.
 */
class ErrorCodeTest {
    private fun code(s: String) =
        ErrorCode(s, title = "A title.", detail = "A detail.", hint = "A hint.")

    @Test
    fun `a well-formed code is accepted and decomposed`() {
        val c = code("e.input.format.mdoc.cbor.f")
        assertEquals("e", c.sorter)
        assertEquals("input", c.descriptor)
        assertEquals(listOf("format", "mdoc", "cbor"), c.subs)
        assertEquals("f", c.disposition)
        assertEquals(false, c.retryable)
    }

    @Test
    fun `a retryable code reports itself retryable`() {
        assertTrue(code("e.env.vical.timeout.r").retryable)
    }

    @Test
    fun `a warning sorter is accepted`() {
        assertEquals("w", code("w.feature.deprecated.f").sorter)
    }

    @Test
    fun `prefixes are offered at every level, so a caller can match a branch of meaning`() {
        assertEquals(
            listOf("e.", "e.input.", "e.input.format.", "e.input.format.mdoc.", "e.input.format.mdoc.cbor."),
            code("e.input.format.mdoc.cbor.f").prefixes,
        )
    }

    @Test
    fun `a code with no sub-descriptor is refused, because a bare descriptor is a category`() {
        assertFailsWith<IllegalArgumentException> { code("e.input.f") }
    }

    @Test
    fun `an unknown sorter is refused`() {
        assertFailsWith<IllegalArgumentException> { code("x.input.format.f") }
    }

    @Test
    fun `an unknown disposition is refused`() {
        assertFailsWith<IllegalArgumentException> { code("e.input.format.x") }
    }

    @Test
    fun `a first descriptor outside the closed set is refused`() {
        assertFailsWith<IllegalArgumentException> { code("e.parsing.format.f") }
    }

    @Test
    fun `a disposition letter may not appear as a descriptor`() {
        assertFailsWith<IllegalArgumentException> { code("e.input.f.mdoc.f") }
    }

    @Test
    fun `an empty token is refused`() {
        assertFailsWith<IllegalArgumentException> { code("e.input..mdoc.f") }
    }

    @Test
    fun `an uppercase or underscored token is refused, since codes are lower kebab-case`() {
        assertFailsWith<IllegalArgumentException> { code("e.input.format.Mdoc.f") }
        assertFailsWith<IllegalArgumentException> { code("e.input.format.mdoc_cbor.f") }
    }

    @Test
    fun `a token may not lead or trail with a hyphen`() {
        assertFailsWith<IllegalArgumentException> { code("e.input.format.-mdoc.f") }
        assertFailsWith<IllegalArgumentException> { code("e.input.format.mdoc-.f") }
    }

    @Test
    fun `a refusal carries its code and interpolates only its declared args`() {
        val c = ErrorCode(
            "e.input.range.mdoc.size.f",
            title = "The response is larger than I will read.",
            detail = "The response is {actual} bytes, and I stop at {limit}.",
            args = listOf("actual", "limit"),
            hint = "A hint.",
        )
        val refusal = c("actual" to 9, "limit" to 4)
        assertEquals(c, refusal.error)
        assertTrue(refusal.message!!.contains("9 bytes"))
        assertTrue(refusal.message!!.contains("stop at 4"))
    }

    @Test
    fun `a refusal that omits a declared arg is a programming error, caught here rather than in prose`() {
        val c = ErrorCode(
            "e.input.range.mdoc.size.f",
            title = "A title.",
            detail = "{actual} of {limit}.",
            args = listOf("actual", "limit"),
            hint = "A hint.",
        )
        assertFailsWith<IllegalArgumentException> { c("actual" to 9) }
    }

    @Test
    fun `a refusal that supplies an undeclared arg is refused too`() {
        val c = ErrorCode("e.input.format.mdoc.cbor.f", "A title.", "No placeholders.", hint = "A hint.")
        assertFailsWith<IllegalArgumentException> { c("unexpected" to 1) }
    }

    @Test
    fun `a detail template naming a placeholder that is not a declared arg is refused at declaration`() {
        assertFailsWith<IllegalArgumentException> {
            ErrorCode("e.input.format.mdoc.cbor.f", "A title.", "{nope} appears.", hint = "A hint.")
        }
    }

    @Test
    fun `every code this repo declares is legal and unique`() {
        val all = MdocCodes.all
        assertEquals(all.size, all.map { it.code }.toSet().size, "two codes share a string")
        assertTrue(all.isNotEmpty())
    }

    @Test
    fun `every code this repo declares reads as a complete sentence`() {
        // dev/standards/error-handling.md: never "something went wrong". A title that does not end
        // in a full stop is a label, and a label is what that standard exists to refuse.
        for (c in MdocCodes.all) {
            assertTrue(c.title.endsWith("."), "${c.code}: title is not a sentence")
            assertTrue(c.detail.endsWith("."), "${c.code}: detail is not a sentence")
            assertTrue(c.hint.endsWith("."), "${c.code}: hint is not a sentence")
            assertTrue(c.title.first().isUpperCase(), "${c.code}: title does not start a sentence")
        }
    }
}
