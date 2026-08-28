package com.bakobo.mdoc

import kotlin.time.Instant
import org.multipaz.cbor.DataItem

/**
 * The Mobile Security Object: what the issuer actually signed.
 *
 * Reached only after the signature over it verifies (`this.i` @lhzg44), so every field here is
 * attributable to whoever holds the signing key. Whether that party is anyone we trust is a
 * different question, and one M2 does not answer (@omrpvk).
 */
class Mso internal constructor(
    val version: String,
    val digestAlgorithm: String,
    /** namespace to (digestID to digest). The issuer's commitment to every attested element. */
    val valueDigests: Map<String, Map<Long, ByteArray>>,
    /**
     * Internal on purpose (@k2zruo): it is a Multipaz `DataItem`, it exists for
     * [DeviceAuthVerifier] to turn into a public key, and no consumer of this library has a use for
     * it that would not be better served by asking whether device authentication succeeded.
     */
    internal val deviceKey: DataItem?,
    /**
     * What the issuer scoped the device key to assert, or null when it said nothing.
     *
     * Null and empty are different: null means the issuer set no scope, which @jwzp2s refuses to
     * read as a permissive one.
     */
    val keyAuthorizations: KeyAuthorizations?,
    val docType: String,
    val validity: ValidityInfo,
    /**
     * Revocation mechanisms the security object declares, by name, or empty when it declares none.
     *
     * Reported and never consulted (@mra4yp). `"unreadable"` appears here when a `status` member is
     * present but not shaped like one — a second-edition field a first-edition verifier should note
     * rather than refuse a credential over.
     */
    val statusMechanisms: Set<String> = emptySet(),
) {
    /** How many elements the issuer attested, disclosed or not. */
    val attestedElementCount: Int get() = valueDigests.values.sumOf { it.size }
}

/**
 * The namespaces and elements a device key may speak for.
 *
 * A whole namespace in [nameSpaces] authorizes every element in it; [dataElements] authorizes named
 * elements within a namespace. An element is authorized if either says so.
 */
class KeyAuthorizations internal constructor(
    val nameSpaces: Set<String>,
    val dataElements: Map<String, Set<String>>,
) {
    internal fun authorizes(namespace: String, element: String): Boolean =
        namespace in nameSpaces || element in dataElements[namespace].orEmpty()
}

/**
 * The window the issuer put on its own attestation.
 *
 * [expectedUpdate] is the issuer's advice about when a fresher credential should exist. It is
 * advice: a credential past it has not expired, and treating it as expiry would refuse credentials
 * the issuer still stands behind.
 */
class ValidityInfo internal constructor(
    val signed: Instant,
    val validFrom: Instant,
    val validUntil: Instant,
    val expectedUpdate: Instant?,
)
