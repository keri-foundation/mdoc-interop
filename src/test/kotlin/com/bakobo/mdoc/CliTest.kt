package com.bakobo.mdoc

import kotlinx.coroutines.runBlocking
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * M7: the process boundary.
 *
 * The CLI is the integration seam rather than a convenience (`this.i` @ue3o4e), so its contract is
 * tested the way a contract is: exit codes a caller can branch on without parsing, and one JSON
 * record on standard output. `run` is tested rather than `main`, because `main` calls
 * `exitProcess`, and a test that could take the JVM down with it is a test nobody can trust.
 */
class CliTest {

    private val dir: File = Files.createTempDirectory("mdoc-cli-test").toFile()

    private fun file(name: String, bytes: ByteArray): String =
        File(dir, name).also { it.writeBytes(bytes) }.absolutePath

    private suspend fun fixture(): Pair<String, String> {
        val minted = Signed.chain()
        return file("response.cbor", Signed.responseBytes(minted)) to
            file("anchor.der", minted.root.encoded.toByteArray())
    }

    @Test
    fun `a credential that verifies exits zero and prints its evidence record`(): Unit = runBlocking {
        val (response, anchor) = fixture()
        val result = Cli.run(arrayOf("--response", response, "--anchor", anchor, "--at", "2020-09-01T00:00:00Z"))
        assertEquals(Cli.EXIT_VERIFIED, result.exitCode)
        assertTrue(result.output.contains("\"verified\": true"))
        assertTrue(result.output.contains("\"judgedAt\": \"2020-09-01T00:00:00Z\""))
    }

    @Test
    fun `a credential that is refused exits one and still prints its evidence record`(): Unit = runBlocking {
        // The refusal is the product here as much as the pass is: a caller gets a code to branch on
        // and a record saying which check declined.
        val (response, anchor) = fixture()
        val result = Cli.run(arrayOf("--response", response, "--anchor", anchor, "--at", "2021-01-01T00:00:00Z"))
        assertEquals(Cli.EXIT_REFUSED, result.exitCode)
        assertTrue(result.output.contains("\"verified\": false"))
        assertTrue(result.output.contains("e.state.expired.mdoc.f"))
    }

    @Test
    fun `several anchors may be given, and the right one is found`(): Unit = runBlocking {
        val (response, anchor) = fixture()
        val other = file("other.der", Signed.chain().root.encoded.toByteArray())
        val result = Cli.run(
            arrayOf("--response", response, "--anchor", other, "--anchor", anchor, "--at", "2020-09-01T00:00:00Z"),
        )
        assertEquals(Cli.EXIT_VERIFIED, result.exitCode)
    }

    @Test
    fun `a presentation with device authentication verifies end to end through the CLI`(): Unit = runBlocking {
        val minted = Signed.chain()
        val presented = Signed.presented(minted)
        val key = presented.readerKey as org.multipaz.crypto.EcPrivateKeyDoubleCoordinate
        val result = Cli.run(
            arrayOf(
                "--response", file("presented.cbor", presented.response),
                "--anchor", file("presented-anchor.der", minted.root.encoded.toByteArray()),
                "--at", "2020-09-01T00:00:00Z",
                "--transcript", file("presented-transcript.cbor", presented.transcript),
                "--reader-key", file("presented-key.bin", key.d + key.x + key.y),
            ),
        )
        assertEquals(Cli.EXIT_VERIFIED, result.exitCode, result.output)
        assertTrue(result.output.contains("\"method\": \"mac\""))
    }

    @Test
    fun `a transcript without a reader key reaches the device check and refuses there`(): Unit = runBlocking {
        // Not a usage error: the caller asked for device authentication and supplied a session, so
        // the sequence runs and stops at the one check it cannot make. The evidence record says so.
        val minted = Signed.chain()
        val presented = Signed.presented(minted)
        val result = Cli.run(
            arrayOf(
                "--response", file("nokey.cbor", presented.response),
                "--anchor", file("nokey-anchor.der", minted.root.encoded.toByteArray()),
                "--at", "2020-09-01T00:00:00Z",
                "--transcript", file("nokey-transcript.cbor", presented.transcript),
            ),
        )
        assertEquals(Cli.EXIT_REFUSED, result.exitCode, result.output)
        assertTrue(result.output.contains("e.input.missing.mdoc.reader-key.f"))
    }

    // ---------- usage errors are a third outcome, not a refusal ----------

    @Test
    fun `no arguments at all is a usage error and prints the usage`() {
        val result = Cli.run(emptyArray())
        assertEquals(Cli.EXIT_USAGE, result.exitCode)
        assertTrue(result.output.contains("--response"))
        assertTrue(result.output.contains("Exit codes"))
    }

    @Test
    fun `the moment to judge against has no default, so omitting it is an error`(): Unit = runBlocking {
        val (response, anchor) = fixture()
        val result = Cli.run(arrayOf("--response", response, "--anchor", anchor))
        assertEquals(Cli.EXIT_USAGE, result.exitCode)
        assertTrue(result.output.contains("--at"))
    }

    @Test
    fun `each missing or malformed argument is named`(): Unit = runBlocking {
        val (response, anchor) = fixture()
        val cases = listOf(
            arrayOf("--anchor", anchor, "--at", "2020-09-01T00:00:00Z") to "--response",
            arrayOf("--response", response, "--at", "2020-09-01T00:00:00Z") to "--anchor",
            arrayOf("--response", response, "--anchor", anchor, "--at", "yesterday") to "yesterday",
            arrayOf("--response", response, "--anchor", anchor, "--at") to "--at",
            arrayOf("--nonsense", "x") to "--nonsense",
            arrayOf("--response", response, "--anchor", anchor, "--at", "2020-09-01T00:00:00Z",
                "--reader-key", anchor) to "--transcript",
        )
        for ((args, fragment) in cases) {
            val result = Cli.run(args)
            assertEquals(Cli.EXIT_USAGE, result.exitCode, "for ${args.joinToString(" ")}")
            assertTrue(result.output.contains(fragment), "expected '$fragment' in: ${result.output}")
        }
    }

    @Test
    fun `a file that is not there is a usage error naming which one`(): Unit = runBlocking {
        val (_, anchor) = fixture()
        val result = Cli.run(
            arrayOf("--response", "${dir.absolutePath}/absent.cbor", "--anchor", anchor, "--at", "2020-09-01T00:00:00Z"),
        )
        assertEquals(Cli.EXIT_USAGE, result.exitCode)
        assertTrue(result.output.contains("device response"))
    }

    @Test
    fun `a directory given where a file was expected is refused`(): Unit = runBlocking {
        val (_, anchor) = fixture()
        val result = Cli.run(
            arrayOf("--response", dir.absolutePath, "--anchor", anchor, "--at", "2020-09-01T00:00:00Z"),
        )
        assertEquals(Cli.EXIT_USAGE, result.exitCode)
    }

    @Test
    fun `an unreadable anchor is a usage error rather than a refusal`(): Unit = runBlocking {
        // It never reached the sequence, so there is no evidence record behind it, and reporting
        // one would be reporting checks that never ran.
        val (response, _) = fixture()
        val bad = file("bad.der", ByteArray(8) { 0x41 })
        val result = Cli.run(arrayOf("--response", response, "--anchor", bad, "--at", "2020-09-01T00:00:00Z"))
        assertEquals(Cli.EXIT_USAGE, result.exitCode)
        assertTrue(result.output.contains("not DER I can parse"))
    }

    // ---------- the session, and the file door ----------

    @Test
    fun `a reader key of the wrong length is named as such`(): Unit = runBlocking {
        val (response, anchor) = fixture()
        val transcript = file("transcript.cbor", hexBytes("d81846d8184301020348"))
        val key = file("key.bin", ByteArray(10))
        val result = Cli.run(
            arrayOf(
                "--response", response, "--anchor", anchor, "--at", "2020-09-01T00:00:00Z",
                "--transcript", transcript, "--reader-key", key,
            ),
        )
        assertEquals(Cli.EXIT_USAGE, result.exitCode)
        assertTrue(result.output.contains("96"))
    }

    @Test
    fun `a file past its bound is refused, and never held in memory whole`(): Unit = runBlocking {
        val (response, _) = fixture()
        val huge = file("huge.der", ByteArray(TrustAnchors.MAX_ANCHOR_BYTES + 1))
        val result = Cli.run(arrayOf("--response", response, "--anchor", huge, "--at", "2020-09-01T00:00:00Z"))
        assertEquals(Cli.EXIT_USAGE, result.exitCode)
        assertTrue(result.output.contains("anchor"))
    }

    @Test
    fun `the file door reads a whole file and nothing more`() {
        val bytes = ByteArray(1000) { (it % 251).toByte() }
        val path = file("exact.bin", bytes)
        assertTrue(FileInput.readBounded(path, 1000, "test").contentEquals(bytes))
        val e = kotlin.test.assertFailsWith<Refusal> { FileInput.readBounded(path, 999, "test") }
        assertEquals("e.input.range.cli.file.f", e.error.code)
        // Exactly at the bound is fine; one byte past it is not. The bound is on what we read,
        // not on what the filesystem claims, so a file that grows under us is still bounded.
        assertEquals(1000, FileInput.readBounded(path, 1000, "test").size)
        kotlin.test.assertFailsWith<Refusal> { FileInput.readBounded(path, 500, "test") }
    }

    private fun hexBytes(s: String) = ByteArray(s.length / 2) {
        ((Character.digit(s[it * 2], 16) shl 4) or Character.digit(s[it * 2 + 1], 16)).toByte()
    }
}
