package com.bakobo.mdoc

import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import org.multipaz.cbor.toDataItem
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Authenticated is not authorized (`this.i` @jwzp2s).
 *
 * Device authentication proves the device holds the key the issuer named. It says nothing about
 * whether the issuer let that key speak for what the device just said — and without this check a
 * key scoped to one namespace could sign content in another while the verdict reported
 * `authenticated: true` and mentioned nothing.
 */
class KeyAuthorizationTest {

    private val judged = Instant.parse("2020-09-01T00:00:00Z")

    private suspend fun verify(presented: Signed.Presented, minted: Signed.Minted) =
        DeviceAuthVerifier.verify(
            MdocDecoder.decode(presented.response).documents.single(),
            IssuerAuthVerifier.verify(MdocDecoder.decode(presented.response).documents.single()).mso,
            SessionContext.of(presented.transcript, presented.readerKey),
        )

    private fun refuse(presented: Signed.Presented, minted: Signed.Minted): Refusal =
        assertFailsWith { runBlocking { verify(presented, minted) } }

    @Test
    fun `an element the issuer scoped the key to is accepted, and reported as the device's word`(): Unit =
        runBlocking {
            val minted = Signed.chain()
            val presented = Signed.presented(
                minted,
                deviceAsserts = mapOf("com.example.device" to mapOf("intent_to_retain" to false.toDataItem())),
                keyAuthorizations = Signed.authorizations(nameSpaces = listOf("com.example.device")),
            )
            val result = verify(presented, minted)
            assertEquals(DeviceAuthMethod.MAC, result.method)
            assertEquals(
                false,
                result.asserted.getValue("com.example.device").getValue("intent_to_retain").asBooleanOrNull(),
            )
        }

    @Test
    fun `a whole namespace may be authorized, or named elements within one`(): Unit = runBlocking {
        val minted = Signed.chain()
        // By element rather than by namespace: the narrower of the two forms.
        val presented = Signed.presented(
            minted,
            deviceAsserts = mapOf("ns" to mapOf("allowed" to 1L.toDataItem())),
            keyAuthorizations = Signed.authorizations(dataElements = mapOf("ns" to listOf("allowed"))),
        )
        assertEquals(1, verify(presented, minted).asserted.getValue("ns").size)
    }

    @Test
    fun `an element outside the scope refuses the verdict, naming it`(): Unit = runBlocking {
        val minted = Signed.chain()
        val presented = Signed.presented(
            minted,
            deviceAsserts = mapOf("ns" to mapOf("sneaked_in" to "yes".toDataItem())),
            keyAuthorizations = Signed.authorizations(dataElements = mapOf("ns" to listOf("something_else"))),
        )
        val e = refuse(presented, minted)
        assertEquals("e.proof.device-signed.unauthorized.f", e.error.code)
        assertTrue(e.message!!.contains("sneaked_in"))
    }

    @Test
    fun `a namespace outside the scope refuses too, even when another namespace is authorized`(): Unit =
        runBlocking {
            val minted = Signed.chain()
            val presented = Signed.presented(
                minted,
                deviceAsserts = mapOf("other.namespace" to mapOf("x" to 1L.toDataItem())),
                keyAuthorizations = Signed.authorizations(nameSpaces = listOf("the.authorized.one")),
            )
            assertEquals("e.proof.device-signed.unauthorized.f", refuse(presented, minted).error.code)
        }

    @Test
    fun `device-signed content with no authorizations at all is refused`(): Unit = runBlocking {
        // The rule that needed the most thought. A scope the issuer never set is not a permissive
        // scope -- following walt.id, and knowingly stricter than Multipaz, which parses the field
        // and checks nothing.
        val minted = Signed.chain()
        val presented = Signed.presented(
            minted,
            deviceAsserts = mapOf("ns" to mapOf("x" to 1L.toDataItem(), "y" to 2L.toDataItem())),
            keyAuthorizations = null,
        )
        val e = refuse(presented, minted)
        assertEquals("e.proof.device-signed.unscoped.f", e.error.code)
        assertTrue(e.message!!.contains("2"), "it says how many elements were asserted")
    }

    @Test
    fun `a device that asserts nothing needs no authorizations, which is what Annex D does`(): Unit =
        runBlocking {
            // ISO's own vector device-signs an empty map and carries no keyAuthorizations, so the
            // rule above must not touch it -- confirmed against the vector itself in
            // DeviceAuthVerifierTest, and here against minted material for the same shape.
            val minted = Signed.chain()
            val presented = Signed.presented(minted, deviceAsserts = emptyMap(), keyAuthorizations = null)
            assertTrue(verify(presented, minted).asserted.isEmpty())
        }

    @Test
    fun `an empty authorizations map authorizes nothing, rather than everything`(): Unit = runBlocking {
        val minted = Signed.chain()
        val presented = Signed.presented(
            minted,
            deviceAsserts = mapOf("ns" to mapOf("x" to 1L.toDataItem())),
            keyAuthorizations = Signed.authorizations(),
        )
        assertEquals("e.proof.device-signed.unauthorized.f", refuse(presented, minted).error.code)
    }

    // ---------- the authorizations themselves are input, and are bounded like any other ----------

    @Test
    fun `key authorizations of the wrong shape are refused`(): Unit = runBlocking {
        for ((authorizations, fragment) in listOf(
            "not a map".toDataItem() to "keyAuthorizations is not a map",
            Signed.cborMap("nameSpaces" to "not an array".toDataItem()) to "nameSpaces is not an array",
            Signed.cborMap("nameSpaces" to Build.array(1L.toDataItem())) to "namespace is not a text string",
            Signed.cborMap("dataElements" to "not a map".toDataItem()) to "dataElements is not a map",
            Signed.cborMap("dataElements" to Signed.cborMapOfLong(1L to Build.array())) to
                "dataElements key is not a namespace",
            Signed.cborMap("dataElements" to Signed.cborMap("ns" to "no".toDataItem())) to
                "dataElements for ns is not an array",
            Signed.cborMap("dataElements" to Signed.cborMap("ns" to Build.array(1L.toDataItem()))) to
                "element identifier is not text",
        )) {
            val info = Signed.cborMap(
                "deviceKey" to Signed.cborMapOfLong(1L to 2L.toDataItem()),
                "keyAuthorizations" to authorizations,
            )
            val doc = Signed.document(Signed.payloadOf(Signed.mso(deviceKeyInfo = info)))
            val e = assertFailsWith<Refusal> { IssuerAuthVerifier.verify(doc) }
            assertEquals("e.input.format.mdoc.mso.f", e.error.code)
            assertTrue(e.message!!.contains(fragment), "expected '$fragment' in: ${e.message}")
        }
    }

    @Test
    fun `device-signed namespaces of the wrong shape are refused`(): Unit = runBlocking {
        // Signed as given rather than mutated afterwards. The device authentication covers these
        // bytes, so a mutation fails the MAC first -- the right order, and it means these branches
        // are reachable only the way a real device would reach them: by signing the malformed
        // content itself.
        for ((bytes, fragment) in listOf(
            byteArrayOf(0x1C) to "not CBOR I will decode",
            org.multipaz.cbor.Cbor.encode(1L.toDataItem()) to "they are not a map",
            org.multipaz.cbor.Cbor.encode(Signed.cborMapOfLong(1L to Signed.cborMap())) to
                "namespace is not a text string",
            org.multipaz.cbor.Cbor.encode(Signed.cborMap("ns" to 1L.toDataItem())) to
                "elements of ns are not a map",
            org.multipaz.cbor.Cbor.encode(Signed.cborMap("ns" to Signed.cborMapOfLong(1L to 1L.toDataItem()))) to
                "element identifier in ns is not text",
        )) {
            val minted = Signed.chain()
            val presented = Signed.presented(minted, deviceNameSpacesOverride = bytes)
            val e = refuse(presented, minted)
            assertEquals("e.input.format.mdoc.device-namespaces.f", e.error.code)
            assertTrue(e.message!!.contains(fragment), "expected '$fragment' in: ${e.message}")
        }
    }
}
