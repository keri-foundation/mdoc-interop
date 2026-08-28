package com.bakobo.mdoc

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The door census that `dev/standards/input-handling.md` requires: an enumeration of the primitives
 * that bring bytes across a boundary, asserting each call site sits inside a named door or is
 * listed below with a written reason.
 *
 * It is a test rather than a review note for the reason that standard gives: a new call site that
 * reads a file directly is not obviously wrong when you write it, and a rule that lives only in a
 * document is a rule the next call site never hears about. Today it passes trivially, because the
 * only input this library takes is a `ByteArray` its caller already holds. It stops being trivial
 * at M7, when the CLI grows the ability to open a file, and that is exactly when it should fire.
 */
class DoorCensusTest {

    /**
     * Primitives that move bytes across a boundary. Matched as plain text rather than by parsing
     * Kotlin: a regex over source is a blunt instrument, but a blunt instrument that over-reports
     * is the right shape for a census, since a false positive costs one line in the list below and
     * a false negative costs the guarantee.
     */
    private val boundaryPrimitives = listOf(
        "File(", "FileInputStream", "Files.", "readBytes", "readText", "readLine",
        "System.getenv", "System.getProperty", "URL(", "openConnection", "Socket(",
        "System.`in`", "InputStreamReader",
    )

    /**
     * Call sites that are permitted to use a primitive above, each with the reason it needs no
     * door. This list is the point of the census, not a weakness in it: the reason is the artifact
     * a reviewer can disagree with.
     */
    private val exemptions: Map<String, String> = mapOf(
        "FileInput.kt" to
            "This is the file door itself. It bounds by the filesystem's reported length before " +
            "opening, then bounds the read again on its own, because the length is advisory and a " +
            "file can grow between the two calls. Nothing else in the library opens a file.",
        "Cli.kt" to
            "Takes argv, which is the process's own input rather than a stranger's, and every byte " +
            "it then opens goes through FileInput and on into MdocDecoder or TrustAnchors. It " +
            "names no filesystem primitive itself; it is listed so that a future edit adding one " +
            "is a deliberate act with a reason beside it.",
    )

    @Test
    fun `every byte that crosses a boundary enters through a named door`() {
        val undoored = mutableListOf<String>()
        for (file in mainSources()) {
            if (file.name in exemptions) continue
            val text = file.readText()
            for ((index, line) in text.lines().withIndex()) {
                if (line.trimStart().startsWith("*") || line.trimStart().startsWith("//")) continue
                for (primitive in boundaryPrimitives) {
                    if (primitive in line) undoored += "${file.name}:${index + 1}  $primitive"
                }
            }
        }
        assertEquals(
            emptyList(),
            undoored,
            "These call sites bring bytes across a boundary outside a door. Either route them " +
                "through one, or add the file to `exemptions` with a written reason.",
        )
    }

    @Test
    fun `the census is looking at something, so a passing run means what it says`() {
        // A census that silently found no files would pass forever. This is the guard on the guard.
        val sources = mainSources()
        assertTrue(sources.size >= 5, "the census found only ${sources.size} source files")
        assertTrue(sources.any { it.name == "MdocDecoder.kt" }, "the door itself was not scanned")
    }

    @Test
    fun `every exemption names a file that still exists`() {
        val names = mainSources().map { it.name }.toSet()
        for (exempt in exemptions.keys) {
            assertTrue(exempt in names, "$exempt is exempted but no longer exists")
        }
    }

    private fun mainSources(): List<File> =
        File("src/main/kotlin").walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
}
