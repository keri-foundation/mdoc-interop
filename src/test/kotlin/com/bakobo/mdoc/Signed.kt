package com.bakobo.mdoc

import kotlin.time.Instant
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.toDataItem
import org.multipaz.cbor.toDataItemDateTimeString
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509KeyUsage

/**
 * Material we mint ourselves, for the checks Annex D cannot reach.
 *
 * Annex D is one document, one docType, one happy path, and one certificate with no root above it
 * (`this.i` @a7dett names that limit). Everything past a bad signature — a malformed security
 * object *under a good signature*, a certificate chain, an expired document signer, a device
 * signature rather than a MAC — needs material only a holder of a signing key can produce.
 *
 * What this must never be used for is the positive case. A verifier that accepts what this file
 * produced has shown that two halves of this repo agree, which is the thing the Annex D oracle
 * exists to make unnecessary.
 */
internal object Signed {

    /**
     * Multipaz's signing interface over a key we hold in memory. `AsymmetricKey` is sealed, so this
     * uses the one concrete variant that needs no secure area rather than subclassing it.
     */
    fun localKey(key: EcPrivateKey): AsymmetricKey =
        AsymmetricKey.AnonymousExplicit(key, Algorithm.ES256)

    /** The ISO 18013-5 extended key usage that marks a certificate as a document signer. */
    const val DOCUMENT_SIGNER_EKU = "1.0.18013.5.1.2"

    /**
     * The ceilings ISO 18013-5 Annex B puts on certificate lifetimes, in days. Taken from walt.id's
     * `IsoConstants.kt`, checked 2026-08-28, which enforces them as constants where Multipaz
     * carries them only as comments. M4 enforces them; the builders here can violate them on
     * purpose, which is the point.
     */
    const val DS_MAX_VALIDITY_DAYS = 457L
    const val IACA_MAX_VALIDITY_DAYS = 20L * 365

    suspend fun key(): EcPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)

    /** A certificate authority: CA basic constraints, key-cert-sign usage, no document-signer EKU. */
    suspend fun iaca(
        signer: EcPrivateKey,
        name: String = "CN=bakobo test iaca,C=US",
        notBefore: Instant = Instant.parse("2020-01-01T00:00:00Z"),
        notAfter: Instant = notBefore.plus(kotlin.time.Duration.parse("${IACA_MAX_VALIDITY_DAYS}d")),
        serial: Long = 1,
    ): X509Cert = X509Cert.Builder(
        signer.publicKey,
        localKey(signer),
        ASN1Integer(serial),
        X500Name.fromName(name),
        X500Name.fromName(name),
        notBefore,
        notAfter,
    )
        .includeSubjectKeyIdentifier(true)
        .setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN, X509KeyUsage.CRL_SIGN))
        .setBasicConstraints(true, 0)
        .build()

    /** A document signer, issued by an IACA, carrying the EKU M4 enforces. */
    suspend fun documentSigner(
        subject: EcPrivateKey,
        issuerKey: EcPrivateKey,
        issuerCert: X509Cert,
        name: String = "CN=bakobo test ds,C=US",
        notBefore: Instant = Instant.parse("2020-01-01T00:00:00Z"),
        notAfter: Instant = notBefore.plus(kotlin.time.Duration.parse("365d")),
        eku: String? = DOCUMENT_SIGNER_EKU,
        serial: Long = 2,
        rawEkuExtension: ByteArray? = null,
    ): X509Cert {
        var builder = X509Cert.Builder(
            subject.publicKey,
            localKey(issuerKey),
            ASN1Integer(serial),
            X500Name.fromName(name),
            issuerCert.subject,
            notBefore,
            notAfter,
        )
            .includeSubjectKeyIdentifier(true)
            .setAuthorityKeyIdentifierToCertificate(issuerCert)
            .setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        if (rawEkuExtension != null) {
            builder = builder.addExtension(EKU_OID, true, rawEkuExtension)
        } else if (eku != null) {
            builder = builder.addExtension(EKU_OID, true, ekuExtension(eku))
        }
        return builder.build()
    }

    /** A whole chain, minted together, with a document signed under its leaf. */
    class Minted(
        val rootKey: EcPrivateKey,
        val root: X509Cert,
        val signerKey: EcPrivateKey,
        val signer: X509Cert,
    )

    suspend fun chain(
        signerNotBefore: Instant = Instant.parse("2020-01-01T00:00:00Z"),
        signerNotAfter: Instant = signerNotBefore.plus(kotlin.time.Duration.parse("365d")),
        eku: String? = DOCUMENT_SIGNER_EKU,
        rootNotBefore: Instant = Instant.parse("2020-01-01T00:00:00Z"),
        rootNotAfter: Instant = rootNotBefore.plus(kotlin.time.Duration.parse("7300d")),
    ): Minted {
        val rootKey = key()
        val root = iaca(rootKey, notBefore = rootNotBefore, notAfter = rootNotAfter)
        val signerKey = key()
        val signer = documentSigner(
            signerKey, rootKey, root,
            notBefore = signerNotBefore, notAfter = signerNotAfter, eku = eku,
        )
        return Minted(rootKey, root, signerKey, signer)
    }

    /**
     * A `DecodedDocument` whose issuerAuth signature genuinely verifies over [payload].
     *
     * This is what makes the security-object parse failures reachable: without a real signature,
     * every branch past the signature check could only be entered by someone who could forge one.
     */
    suspend fun document(
        payload: ByteArray,
        docType: String = "org.iso.18013.5.1.mDL",
        minted: Minted? = null,
        nameSpaces: Map<String, List<IssuerSignedItem>> = emptyMap(),
        deviceSigned: DeviceSigned? = null,
    ): DecodedDocument {
        val material = minted ?: chain()
        val protectedHeader = Cbor.encode(
            CborMap(mutableMapOf(1L.toDataItem() as DataItem to (-7L).toDataItem()), false),
        )
        val signature = Crypto.sign(
            material.signerKey,
            Algorithm.ES256,
            sigStructure(protectedHeader, payload),
        ).toCoseEncoded()
        return DecodedDocument(
            docType = docType,
            issuerSigned = IssuerSigned(
                nameSpaces = nameSpaces,
                issuerAuth = IssuerAuth(
                    algorithm = -7L,
                    x5Chain = listOf(material.signer.encoded.toByteArray()),
                    protectedHeader = protectedHeader,
                    payload = payload,
                    signature = signature,
                ),
            ),
            deviceSigned = deviceSigned,
        )
    }

    /** The bytes COSE_Sign1 signs. Duplicated from the verifier on purpose: see the note in M2. */
    fun sigStructure(protectedHeader: ByteArray, payload: ByteArray): ByteArray = Cbor.encode(
        CborArray(
            mutableListOf(
                Tstr("Signature1"),
                Bstr(protectedHeader),
                Bstr(ByteArray(0)),
                Bstr(payload),
            ),
            false,
        ),
    )

    /**
     * A well-formed security object, with every member replaceable.
     *
     * Mirrors the Annex D one in shape -- SHA-256 digests, one namespace, a validity window -- so a
     * test that breaks one member is testing that member and not the fixture.
     */
    fun mso(
        version: DataItem = "1.0".toDataItem(),
        digestAlgorithm: DataItem = "SHA-256".toDataItem(),
        valueDigests: DataItem? = cborMap(
            "org.iso.18013.5.1" to cborMapOfLong(1L to Bstr(ByteArray(32))),
        ),
        deviceKeyInfo: DataItem? = null,
        docType: DataItem = "org.iso.18013.5.1.mDL".toDataItem(),
        validityInfo: DataItem? = validity(),
    ): DataItem {
        val entries = mutableListOf(
            "version" to version,
            "digestAlgorithm" to digestAlgorithm,
            "docType" to docType,
        )
        if (valueDigests != null) entries += "valueDigests" to valueDigests
        if (deviceKeyInfo != null) entries += "deviceKeyInfo" to deviceKeyInfo
        if (validityInfo != null) entries += "validityInfo" to validityInfo
        return cborMap(*entries.toTypedArray())
    }

    fun validity(
        signed: DataItem = dateTime("2020-10-01T13:30:02Z"),
        validFrom: DataItem? = dateTime("2020-10-01T13:30:02Z"),
        validUntil: DataItem? = dateTime("2021-10-01T13:30:02Z"),
        expectedUpdate: DataItem? = null,
    ): DataItem {
        val entries = mutableListOf("signed" to signed)
        if (validFrom != null) entries += "validFrom" to validFrom
        if (validUntil != null) entries += "validUntil" to validUntil
        if (expectedUpdate != null) entries += "expectedUpdate" to expectedUpdate
        return cborMap(*entries.toTypedArray())
    }

    fun dateTime(iso: String): DataItem = Instant.parse(iso).toDataItemDateTimeString()

    fun cborMap(vararg entries: Pair<String, DataItem>): DataItem =
        CborMap(entries.associate { (k, v) -> k.toDataItem() as DataItem to v }.toMutableMap(), false)

    fun cborMapOfLong(vararg entries: Pair<Long, DataItem>): DataItem =
        CborMap(entries.associate { (k, v) -> k.toDataItem() as DataItem to v }.toMutableMap(), false)

    /** Wraps a security object as the `#6.24(bstr .cbor …)` the COSE payload carries. */
    fun payloadOf(mso: DataItem): ByteArray = Cbor.encode(Tagged(24, Bstr(Cbor.encode(mso))))

    private const val EKU_OID = "2.5.29.37"

    /** DER for `ExtKeyUsageSyntax ::= SEQUENCE OF OBJECT IDENTIFIER`, holding exactly one OID. */
    private fun ekuExtension(oid: String): ByteArray {
        val encodedOid = derObjectIdentifier(oid)
        return byteArrayOf(0x30, encodedOid.size.toByte()) + encodedOid
    }

    private fun derObjectIdentifier(oid: String): ByteArray {
        val parts = oid.split('.').map { it.toLong() }
        val body = mutableListOf<Byte>()
        body += (parts[0] * 40 + parts[1]).toByte()
        for (part in parts.drop(2)) {
            val chunks = mutableListOf<Byte>()
            var value = part
            do {
                chunks.add(0, (value and 0x7F).toByte())
                value = value shr 7
            } while (value > 0)
            for (i in 0 until chunks.size - 1) chunks[i] = (chunks[i].toInt() or 0x80).toByte()
            body += chunks
        }
        return byteArrayOf(0x06, body.size.toByte()) + body.toByteArray()
    }
}
