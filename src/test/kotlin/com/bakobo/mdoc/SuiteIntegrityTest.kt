package com.bakobo.mdoc

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The census applied to the suite itself: every test that claims to exist must actually run.
 *
 * This exists because three of them did not, and nothing said so. In Kotlin an expression-bodied
 * function infers its return type from its last expression, so a test written as
 * `@Test fun x() = runBlocking { verifier.verify(...) }` returns whatever `verify` returns. JUnit 5
 * quietly declines to run a test method with a non-void return type — no failure, no skip, no
 * warning, just a number three lower than it should be.
 *
 * The three it hit were, of course, the *acceptance* tests: "a signer valid for exactly 457 days is
 * accepted", "an anchor issued for a calendar twenty years is accepted", "a security object signed
 * inside its certificate's window is accepted". Those are the tests that guard against
 * over-strictness — the failure mode @26tgnu says you only discover in production — so the suite
 * was silently missing exactly the coverage it was least able to do without. Branch coverage did
 * not catch it either: other tests reach the same lines by refusing rather than accepting.
 *
 * The rule below makes the whole class impossible rather than fixing three instances of it.
 */
class SuiteIntegrityTest {

    private val PROJECT_DIR = "mdoc.projectDir"

    @Test
    fun `every test method returns Unit, so none of them can be silently skipped`() {
        val offenders = mutableListOf<String>()
        for (file in testSources()) {
            val text = file.readText()
            // An @Test with an expression body and no explicit return type: the inferred type may
            // not be Unit, and if it is not, JUnit will pass over the test without a word.
            val pattern = Regex("""@Test\s*\n\s*fun `([^`]+)`\([^)]*\)(\s*:\s*\w+)?\s*=""")
            for (match in pattern.findAll(text)) {
                if (match.groupValues[2].isBlank()) offenders += "${file.name}: ${match.groupValues[1]}"
            }
        }
        assertEquals(
            emptyList(),
            offenders,
            "These tests have an expression body with an inferred return type. Add `: Unit`, or " +
                "give them a block body. JUnit skips a test method that returns a value, and says " +
                "nothing when it does.",
        )
    }

    @Test
    fun `the census is looking at something, so a passing run means what it says`() {
        val sources = testSources()
        assertTrue(sources.size >= 10, "the census found only ${sources.size} test files")
        assertTrue(sources.any { it.name == "SignerTrustVerifierTest.kt" })
    }

    @Test
    fun `the censuses refuse to run without a project directory, rather than guessing`() {
        // The guard on the guard, proved rather than asserted. Both censuses read this repo's own
        // sources; if the path resolved to the wrong place they would find nothing and report
        // clean. Neither a missing property nor a path that is not a directory may fall back.
        val saved = System.getProperty(PROJECT_DIR)
        try {
            System.clearProperty(PROJECT_DIR)
            assertFailsWith<IllegalArgumentException> { sourceRoot("src/main/kotlin") }
            System.setProperty(PROJECT_DIR, "/nonexistent")
            assertFailsWith<IllegalArgumentException> { sourceRoot("src/main/kotlin") }
        } finally {
            System.setProperty(PROJECT_DIR, saved)
        }
    }

    private fun testSources(): List<File> =
        sourceRoot("src/test/kotlin").walkTopDown()
            .filter { it.isFile && it.extension == "kt" && it.name.endsWith("Test.kt") }
            .toList()
}
