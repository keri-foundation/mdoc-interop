package com.bakobo.mdoc

import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcSignature
import org.multipaz.crypto.Hkdf

/**
 * M6: did the device holding this credential take part in *this* exchange?
 *
 * Without it, everything above amounts to "an issuer signed these attributes once", which anyone
 * who obtained a copy of the response could present. Device authentication is what binds the
 * credential to a live holder, and it is the only check here that depends on the session rather
 * than on the document.
 *
 * Both paths ship and only one is provable against the standard. Annex D exercises `deviceMac`, so
 * the MAC derivation below reproduces ISO's own tag byte for byte — confirmed 2026-08-28. The
 * `deviceSignature` path has no ISO known-answer vector at all, so it is proved against minted
 * material and against walt.id instead, and the test says which is which rather than letting the
 * two look equally well founded.
 */
object DeviceAuthVerifier {

    private const val DEVICE_AUTHENTICATION = "DeviceAuthentication"
    private const val MAC0 = "MAC0"
    private const val SIGNATURE1 = "Signature1"
    private const val CBOR_TAG_ENCODED = 24L

    /** ISO 18013-5's HKDF info string for the ephemeral MAC key. */
    private val EMAC_KEY_INFO = "EMacKey".encodeToByteArray()

    private val SIGNATURE_ALGORITHMS = mapOf(
        -7L to Algorithm.ES256,
        -35L to Algorithm.ES384,
        -36L to Algorithm.ES512,
    )

    suspend fun verify(
        document: DecodedDocument,
        mso: Mso,
        session: SessionContext,
    ): DeviceAuthentication {
        val signed = document.deviceSigned ?: throw MdocCodes.DEVICE_AUTH_MISSING()
        val deviceKey = deviceKey(mso)

        // What both paths authenticate: this document, in this session, with these device-signed
        // namespaces. The session transcript is what makes a captured response useless elsewhere.
        val payload = Cbor.encode(
            Tagged(
                CBOR_TAG_ENCODED,
                Bstr(
                    Cbor.encode(
                        CborArray(
                            mutableListOf(
                                Tstr(DEVICE_AUTHENTICATION),
                                session.transcript,
                                Tstr(document.docType),
                                Tagged(CBOR_TAG_ENCODED, Bstr(signed.nameSpacesBytes)),
                            ),
                            false,
                        ),
                    ),
                ),
            ),
        )

        val mac = signed.deviceMac
        val signature = signed.deviceSignature
        return when {
            mac != null -> verifyMac(mac, payload, deviceKey, session)
            signature != null -> verifySignature(signature, payload, deviceKey)
            else -> throw MdocCodes.DEVICE_AUTH_MISSING()
        }
    }

    private suspend fun verifyMac(
        mac: DataItem,
        payload: ByteArray,
        deviceKey: EcPublicKey,
        session: SessionContext,
    ): DeviceAuthentication {
        val readerKey = session.readerEphemeralKey ?: throw MdocCodes.READER_KEY_MISSING()
        val structure = coseStructure(MAC0, mac, payload)

        // The shared secret is the reader's ephemeral key against the device's, so only the two
        // parties to this session can compute the tag. The salt binds it to the transcript.
        val sharedSecret = try {
            Crypto.keyAgreement(readerKey, deviceKey)
        } catch (e: Throwable) {
            // Broad for the same reason as the signature check below: a key agreement that does not
            // return cleanly has not produced a shared secret, whatever it threw.
            throw MdocCodes.DEVICE_MAC_INVALID()
        }
        val salt = Crypto.digest(Algorithm.SHA256, session.transcriptBytes)
        val macKey = Hkdf.deriveKey(Algorithm.HMAC_SHA256, sharedSecret, salt, EMAC_KEY_INFO, 32)

        val expected = coseTagOrSignature(mac)
        val actual = Crypto.mac(Algorithm.HMAC_SHA256, macKey, structure)
        // MessageDigest.isEqual rather than contentEquals: the JDK's is documented constant-time,
        // and contentEquals returns at the first differing byte. The timing channel here is narrow
        // -- the key is session-bound, so an attacker gets one session to measure -- but a tag
        // comparison is the textbook place for it and the fix costs nothing.
        if (!java.security.MessageDigest.isEqual(actual, expected)) throw MdocCodes.DEVICE_MAC_INVALID()
        return DeviceAuthentication(DeviceAuthMethod.MAC)
    }

    private suspend fun verifySignature(
        signature: DataItem,
        payload: ByteArray,
        deviceKey: EcPublicKey,
    ): DeviceAuthentication {
        val structure = coseStructure(SIGNATURE1, signature, payload)
        val declared = protectedAlgorithm(signature)
        val algorithm = SIGNATURE_ALGORITHMS[declared]
            ?: throw MdocCodes.ALGORITHM_UNSUPPORTED("alg" to (declared ?: "none"))
        val parsed = try {
            EcSignature.fromCoseEncoded(coseTagOrSignature(signature))
        } catch (e: IllegalArgumentException) {
            throw MdocCodes.DEVICE_SIGNATURE_INVALID()
        }
        try {
            Crypto.checkSignature(deviceKey, structure, algorithm, parsed)
        } catch (e: Throwable) {
            // Broad on purpose, for the reason IssuerAuthVerifier gives at its own call: Multipaz
            // reports a bad signature by throwing and the exception type is not part of its
            // published contract, so anything other than a clean return means it did not verify.
            // A narrower catch would let an unexpected type escape as something else -- failing open.
            throw MdocCodes.DEVICE_SIGNATURE_INVALID()
        }
        return DeviceAuthentication(DeviceAuthMethod.SIGNATURE)
    }

    private fun deviceKey(mso: Mso): EcPublicKey {
        val item = mso.deviceKey ?: throw MdocCodes.DEVICE_KEY_MISSING()
        return try {
            item.asCoseKey.ecPublicKey
        } catch (e: Throwable) {
            throw MdocCodes.DEVICE_KEY_UNREADABLE()
        }
    }

    /** `["MAC0"|"Signature1", protected, external_aad, payload]`, with an empty external AAD. */
    private fun coseStructure(context: String, cose: DataItem, payload: ByteArray): ByteArray =
        Cbor.encode(
            CborArray(
                mutableListOf(
                    Tstr(context),
                    Bstr(protectedHeader(cose)),
                    Bstr(ByteArray(0)),
                    Bstr(payload),
                ),
                false,
            ),
        )

    private fun coseArray(cose: DataItem): List<DataItem> {
        if (cose !is CborArray) throw MdocCodes.DEVICE_AUTH_MALFORMED("reason" to "it is not an array")
        if (cose.items.size != 4) {
            throw MdocCodes.DEVICE_AUTH_MALFORMED("reason" to "it is not a four-element COSE structure")
        }
        return cose.items
    }

    private fun protectedHeader(cose: DataItem): ByteArray {
        val item = coseArray(cose)[0]
        if (item !is Bstr) {
            throw MdocCodes.DEVICE_AUTH_MALFORMED("reason" to "its protected header is not a byte string")
        }
        return item.value
    }

    private fun coseTagOrSignature(cose: DataItem): ByteArray {
        val item = coseArray(cose)[3]
        if (item !is Bstr) {
            throw MdocCodes.DEVICE_AUTH_MALFORMED("reason" to "its tag is not a byte string")
        }
        return item.value
    }

    private fun protectedAlgorithm(cose: DataItem): Long? {
        val header = protectedHeader(cose)
        if (header.isEmpty()) return null
        val decoded = CborScan.decodeNested(header)
            ?: throw MdocCodes.DEVICE_AUTH_MALFORMED("reason" to "its protected header is not CBOR")
        val alg = (decoded as? org.multipaz.cbor.CborMap)?.getOrNull(1L) ?: return null
        return if (alg is org.multipaz.cbor.CborInt) alg.asNumber else null
    }
}

/**
 * The session a presentation happened in, and the third named door.
 *
 * The transcript is what stops a captured response being replayed to someone else, so it is an
 * input rather than something this library could reconstruct. For a bridge receiving over
 * OpenID4VP or the Digital Credentials API it is built per ISO 18013-7, which is a later concern
 * and not this repo's.
 */
class SessionContext private constructor(
    val transcriptBytes: ByteArray,
    internal val transcript: DataItem,
    internal val readerEphemeralKey: EcPrivateKey?,
) {
    companion object {
        /** A flood guard. A real session transcript is a few hundred bytes. */
        const val MAX_TRANSCRIPT_BYTES = 64 * 1024

        /**
         * @param transcriptBytes the `SessionTranscriptBytes`, i.e. `#6.24(bstr .cbor
         *   SessionTranscript)` — the tagged form, because that is what the MAC salt digests.
         * @param readerEphemeralKey the reader's ephemeral private key, needed only by the MAC path
         *   and deliberately not defaulted to null at the call site of a MAC verification.
         */
        fun of(transcriptBytes: ByteArray, readerEphemeralKey: EcPrivateKey? = null): SessionContext {
            if (transcriptBytes.isEmpty()) throw MdocCodes.TRANSCRIPT_MISSING()
            if (transcriptBytes.size > MAX_TRANSCRIPT_BYTES) {
                throw MdocCodes.TRANSCRIPT_TOO_LARGE(
                    "actual" to transcriptBytes.size,
                    "limit" to MAX_TRANSCRIPT_BYTES,
                )
            }
            // Size-capped above and depth-scanned here. The cap alone was not a bound: 64 KiB is
            // six times the nesting it takes to overflow Multipaz's decoder.
            val decoded = CborScan.decodeNested(transcriptBytes)
                ?: throw MdocCodes.TRANSCRIPT_MALFORMED("reason" to "it is not CBOR")
            if (decoded !is Tagged || decoded.tagNumber != 24L) {
                throw MdocCodes.TRANSCRIPT_MALFORMED("reason" to "it is not tagged as encoded CBOR")
            }
            val inner = decoded.taggedItem
            if (inner !is Bstr) {
                throw MdocCodes.TRANSCRIPT_MALFORMED("reason" to "its tagged content is not a byte string")
            }
            val transcript = CborScan.decodeNested(inner.value)
                ?: throw MdocCodes.TRANSCRIPT_MALFORMED("reason" to "its content is not CBOR")
            return SessionContext(transcriptBytes, transcript, readerEphemeralKey)
        }
    }
}

/** Which of the two device-authentication paths carried this presentation. */
enum class DeviceAuthMethod { MAC, SIGNATURE }

/**
 * How the device authenticated.
 *
 * One field rather than a pair of booleans: the two paths are mutually exclusive, and a pair makes
 * `(true, true)` and `(false, false)` representable states that mean nothing. A reader should not
 * have to know which combinations are real.
 */
class DeviceAuthentication internal constructor(val method: DeviceAuthMethod)
