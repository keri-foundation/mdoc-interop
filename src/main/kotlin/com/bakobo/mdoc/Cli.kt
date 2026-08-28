package com.bakobo.mdoc

import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPrivateKeyDoubleCoordinate

/**
 * The process boundary, and the integration seam rather than a convenience (`this.i` @ue3o4e).
 *
 * Kotlin puts a permanent process boundary between this and the Python side that holds the KERI
 * material, and for a one-shot "verify these bytes against these anchors" a subprocess carries that
 * boundary with no network surface to bound. The contract is therefore: arguments in, one JSON
 * evidence record on standard output, and an exit code the caller can branch on without parsing
 * anything.
 *
 * This is also the only place in the library that blocks. `runBlocking` is honest here — the
 * process has nothing else to do — and dishonest anywhere a caller's thread could be borrowed.
 */
object Cli {

    /** Exit codes, deliberately few and stable. */
    const val EXIT_VERIFIED = 0
    const val EXIT_REFUSED = 1
    const val EXIT_USAGE = 2

    /**
     * Taken from the decoder rather than restated, so the two cannot drift. A CLI that read a file
     * the decoder would then refuse for being too large would be reporting our own inconsistency as
     * the caller's problem.
     */
    private val MAX_RESPONSE_BYTES = DecodeLimits.DEFAULT.maxBytes

    private const val MAX_KEY_BYTES = 4 * 1024

    val USAGE = """
        Usage: mdoc-verify --response FILE --anchor FILE [--anchor FILE ...] --at INSTANT
                           [--transcript FILE] [--reader-key FILE]

          --response    the DeviceResponse, as raw CBOR bytes
          --anchor      one IACA certificate in DER; repeat for each anchor
          --at          the moment to judge against, as RFC 3339, e.g. 2021-01-01T00:00:00Z
          --transcript  SessionTranscriptBytes, if device authentication is to be checked
          --reader-key  the reader's ephemeral private key, as 96 raw bytes of d||x||y (P-256)

        Exit codes: $EXIT_VERIFIED verified, $EXIT_REFUSED refused, $EXIT_USAGE usage error.
        The evidence record is written to standard output in every case except a usage error.
    """.trimIndent()

    /** Runs a verification and returns the output to write and the code to exit with. */
    fun run(args: Array<String>): Result {
        val parsed = try {
            Arguments.parse(args)
        } catch (e: Refusal) {
            return Result("${e.error.title}\n${e.message}\n\n$USAGE\n", EXIT_USAGE)
        }

        val verdict = try {
            runBlocking { MdocVerifier.verify(parsed.toRequest()) }
        } catch (e: Refusal) {
            // A refusal raised while assembling the request -- an unreadable anchor, a malformed
            // transcript -- never reached the sequence, so it has no evidence record behind it.
            return Result("${e.error.title}\n${e.message}\n", EXIT_USAGE)
        }
        return Result(Evidence.render(verdict) + "\n", if (verdict.verified) EXIT_VERIFIED else EXIT_REFUSED)
    }

    class Result(val output: String, val exitCode: Int)

    internal class Arguments(
        val response: String,
        val anchors: List<String>,
        val at: Instant,
        val transcript: String?,
        val readerKey: String?,
    ) {
        fun toRequest(): VerificationRequest {
            val session = transcript?.let {
                SessionContext.of(
                    FileInput.readBounded(it, SessionContext.MAX_TRANSCRIPT_BYTES, "session transcript"),
                    readerKey?.let { path -> readReaderKey(path) },
                )
            }
            return VerificationRequest(
                deviceResponse = FileInput.readBounded(response, MAX_RESPONSE_BYTES, "device response"),
                anchors = TrustAnchors.of(
                    anchors.map { FileInput.readBounded(it, TrustAnchors.MAX_ANCHOR_BYTES, "anchor") },
                ),
                at = at,
                session = session,
            )
        }

        private fun readReaderKey(path: String): EcPrivateKey {
            val bytes = FileInput.readBounded(path, MAX_KEY_BYTES, "reader key")
            if (bytes.size != 96) throw MdocCodes.READER_KEY_MALFORMED("actual" to bytes.size)
            // Ninety-six bytes of the right length can still be ninety-six bytes that are not a
            // point on P-256. Multipaz may validate at construction and the exception type is not
            // part of its contract, so anything that is not a clean return becomes our refusal --
            // otherwise it escapes Cli.run's catch and the process prints a stack trace instead of
            // the evidence record the contract promises.
            return try {
                EcPrivateKeyDoubleCoordinate(
                    EcCurve.P256,
                    bytes.copyOfRange(0, 32),
                    bytes.copyOfRange(32, 64),
                    bytes.copyOfRange(64, 96),
                )
            } catch (e: Throwable) {
                throw MdocCodes.READER_KEY_UNUSABLE()
            }
        }

        companion object {
            fun parse(args: Array<String>): Arguments {
                var response: String? = null
                val anchors = mutableListOf<String>()
                var at: String? = null
                var transcript: String? = null
                var readerKey: String? = null

                var index = 0
                while (index < args.size) {
                    val flag = args[index]
                    val value = args.getOrNull(index + 1)
                        ?: throw MdocCodes.ARGUMENT_MISSING_VALUE("flag" to flag)
                    when (flag) {
                        "--response" -> response = value
                        "--anchor" -> anchors += value
                        "--at" -> at = value
                        "--transcript" -> transcript = value
                        "--reader-key" -> readerKey = value
                        else -> throw MdocCodes.ARGUMENT_UNKNOWN("flag" to flag)
                    }
                    index += 2
                }

                if (response == null) throw MdocCodes.ARGUMENT_REQUIRED("flag" to "--response")
                if (anchors.isEmpty()) throw MdocCodes.ARGUMENT_REQUIRED("flag" to "--anchor")
                // No default, ever: @rv424m. A caller who does not say which moment they mean has
                // not been given "now", they have been told to say.
                if (at == null) throw MdocCodes.ARGUMENT_REQUIRED("flag" to "--at")
                if (readerKey != null && transcript == null) {
                    throw MdocCodes.ARGUMENT_REQUIRED("flag" to "--transcript")
                }

                val instant = try {
                    Instant.parse(at)
                } catch (e: IllegalArgumentException) {
                    throw MdocCodes.ARGUMENT_NOT_AN_INSTANT("value" to at)
                }
                return Arguments(response, anchors, instant, transcript, readerKey)
            }
        }
    }
}

fun main(args: Array<String>) {
    val result = Cli.run(args)
    print(result.output)
    kotlin.system.exitProcess(result.exitCode)
}
