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
import org.multipaz.crypto.Hkdf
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

    /**
     * The ISO 18013-5 extended key usage that marks a certificate as a document signer.
     *
     * Written out rather than imported from `SignerTrustVerifier`, deliberately. A fixture that
     * takes its expected value from the code under test cannot detect a change to that value: edit
     * the constant in one place and the test that should fail follows it. The cost is that the two
     * can drift, which is why `ISO's own document signer satisfies the profile this milestone
     * enforces` checks both against the Annex D certificate rather than against each other.
     */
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
        ekuCritical: Boolean = true,
        includeAuthorityKeyId: Boolean = true,
        authorityKeyIdOverride: X509Cert? = null,
        /** An extra extension, so a certificate can carry something critical we do not read. */
        extraExtension: Triple<String, Boolean, ByteArray>? = null,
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
            .setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        // Which authority the certificate *points at*, which need not be the one that signed it --
        // that divergence is what the AKI/SKI fallback tests provoke.
        if (includeAuthorityKeyId) {
            builder = builder.setAuthorityKeyIdentifierToCertificate(authorityKeyIdOverride ?: issuerCert)
        }
        builder = builder
        if (rawEkuExtension != null) {
            builder = builder.addExtension(EKU_OID, true, rawEkuExtension)
        } else if (eku != null) {
            builder = builder.addExtension(EKU_OID, ekuCritical, ekuExtension(eku))
        }
        if (extraExtension != null) {
            builder = builder.addExtension(extraExtension.first, extraExtension.second, extraExtension.third)
        }
        return builder.build()
    }

    /** `keyAuthorizations`, as the issuer would write it into deviceKeyInfo. */
    fun authorizations(
        nameSpaces: List<String> = emptyList(),
        dataElements: Map<String, List<String>> = emptyMap(),
    ): DataItem {
        val entries = mutableListOf<Pair<String, DataItem>>()
        if (nameSpaces.isNotEmpty()) {
            entries += "nameSpaces" to CborArray(nameSpaces.map { it.toDataItem() as DataItem }.toMutableList(), false)
        }
        if (dataElements.isNotEmpty()) {
            entries += "dataElements" to cborMap(*dataElements.map { (ns, ids) ->
                ns to CborArray(ids.map { it.toDataItem() as DataItem }.toMutableList(), false) as DataItem
            }.toTypedArray())
        }
        return cborMap(*entries.toTypedArray())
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
        // The Annex B ceiling, so a chain built for an end-to-end test does not expire before the
        // credential it signs and send a test looking at the wrong check.
        signerNotAfter: Instant = signerNotBefore.plus(kotlin.time.Duration.parse("${DS_MAX_VALIDITY_DAYS}d")),
        eku: String? = DOCUMENT_SIGNER_EKU,
        ekuCritical: Boolean = true,
        rootName: String = "CN=bakobo test iaca,C=US",
        rootNotBefore: Instant = Instant.parse("2020-01-01T00:00:00Z"),
        rootNotAfter: Instant = rootNotBefore.plus(kotlin.time.Duration.parse("7300d")),
    ): Minted {
        val rootKey = key()
        val root = iaca(rootKey, name = rootName, notBefore = rootNotBefore, notAfter = rootNotAfter)
        val signerKey = key()
        val signer = documentSigner(
            signerKey, rootKey, root,
            notBefore = signerNotBefore, notAfter = signerNotAfter, eku = eku,
            ekuCritical = ekuCritical,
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
        status: DataItem? = null,
    ): DataItem {
        val entries = mutableListOf(
            "version" to version,
            "digestAlgorithm" to digestAlgorithm,
            "docType" to docType,
        )
        if (valueDigests != null) entries += "valueDigests" to valueDigests
        if (deviceKeyInfo != null) entries += "deviceKeyInfo" to deviceKeyInfo
        if (validityInfo != null) entries += "validityInfo" to validityInfo
        if (status != null) entries += "status" to status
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

    /**
     * A whole `DeviceResponse`, encoded, whose digests and signature genuinely agree.
     *
     * This is what M7's end-to-end tests need and it is still a negative-side tool in the sense
     * @a7dett means: it proves the pieces compose, never that any single piece is correct. Every
     * cryptographic claim in this repo is anchored to Annex D somewhere upstream of here.
     */
    suspend fun responseBytes(
        minted: Minted? = null,
        docType: String = "org.iso.18013.5.1.mDL",
        namespace: String = "org.iso.18013.5.1",
        elements: Map<String, DataItem> = mapOf(
            "family_name" to "Doe".toDataItem(),
            "given_name" to "Jane".toDataItem(),
        ),
        withheld: Int = 3,
        signedAt: String = "2020-06-01T00:00:00Z",
        validFrom: String = "2020-06-01T00:00:00Z",
        validUntil: String = "2020-12-01T00:00:00Z",
        status: Long = 0,
        documentCount: Int = 1,
        deviceKeyInfo: DataItem? = null,
        corruptFirstDigest: Boolean = false,
        corruptSignature: Boolean = false,
    ): ByteArray {
        val material = minted ?: chain()
        val items = elements.entries.mapIndexed { index, (identifier, value) ->
            val content = Cbor.encode(
                cborMap(
                    "digestID" to index.toLong().toDataItem(),
                    "random" to Bstr(ByteArray(16) { (index + 1).toByte() }),
                    "elementIdentifier" to identifier.toDataItem(),
                    "elementValue" to value,
                ),
            )
            Tagged(24, Bstr(content))
        }
        val digests = items.mapIndexed { index, item ->
            index.toLong() to Bstr(Crypto.digest(Algorithm.SHA256, Cbor.encode(item)))
        } + (0 until withheld).map { offset ->
            // Attested and not disclosed, so the verdict has something real to count as withheld.
            (items.size + offset).toLong() to Bstr(ByteArray(32) { (offset + 100).toByte() })
        }

        val committed = if (corruptFirstDigest) {
            listOf(digests.first().first to Bstr(ByteArray(32))) + digests.drop(1)
        } else {
            digests
        }
        val mso = mso(
            docType = docType.toDataItem(),
            deviceKeyInfo = deviceKeyInfo,
            valueDigests = cborMap(namespace to cborMapOfLong(*committed.toTypedArray())),
            validityInfo = validity(
                signed = dateTime(signedAt),
                validFrom = dateTime(validFrom),
                validUntil = dateTime(validUntil),
            ),
        )
        val protectedHeader = Cbor.encode(
            CborMap(mutableMapOf(1L.toDataItem() as DataItem to (-7L).toDataItem()), false),
        )
        val payload = payloadOf(mso)
        val signature = if (corruptSignature) ByteArray(64) else Crypto.sign(
            material.signerKey, Algorithm.ES256, sigStructure(protectedHeader, payload),
        ).toCoseEncoded()

        val document = cborMap(
            "docType" to docType.toDataItem(),
            "issuerSigned" to cborMap(
                "nameSpaces" to cborMap(namespace to CborArray(items.toMutableList(), false)),
                "issuerAuth" to CborArray(
                    mutableListOf(
                        Bstr(protectedHeader),
                        cborMapOfLong(33L to Bstr(material.signer.encoded.toByteArray())),
                        Bstr(payload),
                        Bstr(signature),
                    ),
                    false,
                ),
            ),
        )
        return Cbor.encode(
            cborMap(
                "version" to "1.0".toDataItem(),
                "documents" to CborArray(MutableList(documentCount) { document }, false),
                "status" to status.toDataItem(),
            ),
        )
    }

    /** A response, a session transcript, and the reader key whose MAC over them verifies. */
    class Presented(val response: ByteArray, val transcript: ByteArray, val readerKey: EcPrivateKey)

    /**
     * A response carrying a device MAC that genuinely verifies, for the end-to-end tests.
     *
     * The derivation here mirrors the verifier's, which would be circular if it were the *only*
     * evidence for it. It is not: the same derivation reproduces ISO's published tag in
     * `DeviceAuthVerifierTest`, and this exists to compose the pieces rather than to prove any of
     * them (@a7dett, @we2svj).
     */
    suspend fun presented(
        minted: Minted? = null,
        transcriptBytes: ByteArray = Cbor.encode(Tagged(24, Bstr(Cbor.encode("a test session".toDataItem())))),
        useSignature: Boolean = false,
        deviceAsserts: Map<String, Map<String, DataItem>> = emptyMap(),
        keyAuthorizations: DataItem? = null,
        /**
         * Raw `DeviceNameSpaces` bytes, signed as given.
         *
         * The device authentication covers these, so a malformed value cannot be produced by
         * mutating a finished response — the MAC fails first, which is the right order and makes
         * the shape checks unreachable from outside. Supplying them here signs the malformed
         * content, which is the only way a real device could ever present it.
         */
        deviceNameSpacesOverride: ByteArray? = null,
    ): Presented {
        val material = minted ?: chain()
        val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val deviceNameSpaces = deviceNameSpacesOverride ?: Cbor.encode(
            cborMap(*deviceAsserts.map { (ns, elements) ->
                ns to cborMap(*elements.map { it.key to it.value }.toTypedArray())
            }.toTypedArray()),
        )

        val deviceKeyInfo = if (keyAuthorizations == null) {
            cborMap("deviceKey" to deviceKey.publicKey.toCoseKey().toDataItem())
        } else {
            cborMap(
                "deviceKey" to deviceKey.publicKey.toCoseKey().toDataItem(),
                "keyAuthorizations" to keyAuthorizations,
            )
        }
        val base = responseBytes(material, deviceKeyInfo = deviceKeyInfo)
        val decoded = Cbor.decode(base)
        val document = decoded["documents"].asArray.single()

        val payload = Cbor.encode(
            Tagged(24, Bstr(Cbor.encode(CborArray(mutableListOf(
                Tstr("DeviceAuthentication"),
                Cbor.decode(transcriptBytes).asTaggedEncodedCbor,
                Tstr(document["docType"].asTstr),
                Tagged(24, Bstr(deviceNameSpaces)),
            ), false)))),
        )
        val protectedHeader = Cbor.encode(
            CborMap(
                mutableMapOf(1L.toDataItem() as DataItem to (if (useSignature) -7L else 5L).toDataItem()),
                false,
            ),
        )
        val context = if (useSignature) "Signature1" else "MAC0"
        val structure = Cbor.encode(CborArray(mutableListOf(
            Tstr(context), Bstr(protectedHeader), Bstr(ByteArray(0)), Bstr(payload),
        ), false))
        val tag = if (useSignature) {
            Crypto.sign(deviceKey, Algorithm.ES256, structure).toCoseEncoded()
        } else {
            val zab = Crypto.keyAgreement(readerKey, deviceKey.publicKey)
            val salt = Crypto.digest(Algorithm.SHA256, transcriptBytes)
            val macKey = Hkdf.deriveKey(Algorithm.HMAC_SHA256, zab, salt, "EMacKey".encodeToByteArray(), 32)
            Crypto.mac(Algorithm.HMAC_SHA256, macKey, structure)
        }

        val withDevice = cborMap(
            "docType" to document["docType"],
            "issuerSigned" to document["issuerSigned"],
            "deviceSigned" to cborMap(
                "nameSpaces" to Tagged(24, Bstr(deviceNameSpaces)),
                "deviceAuth" to cborMap((if (useSignature) "deviceSignature" else "deviceMac") to CborArray(mutableListOf(
                    Bstr(protectedHeader), cborMap(), Bstr(ByteArray(0)), Bstr(tag),
                ), false)),
            ),
        )
        val response = Cbor.encode(cborMap(
            "version" to "1.0".toDataItem(),
            "documents" to CborArray(mutableListOf(withDevice), false),
            "status" to 0L.toDataItem(),
        ))
        return Presented(response, transcriptBytes, readerKey)
    }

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
