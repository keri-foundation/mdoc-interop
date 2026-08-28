package com.bakobo.mdoc

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
/**
 * The verdict, rendered for the other side of the process boundary (`this.i` @ue3o4e).
 *
 * This is the external contract, so it is written to be read by a person as well as parsed by a
 * program: every check is named, its outcome is one of three words, and a refusal carries the code
 * a caller branches on rather than only prose. The moment the verdict was rendered against is
 * always present, because a verification judged at an unusual instant should not look like every
 * other one (@rv424m).
 *
 * What it deliberately does not carry: the credential's bytes, or any element value the holder did
 * not disclose. An evidence record that echoed its input back would make every log of it a copy of
 * the credential.
 */
object Evidence {

    // prettyPrintIndent is still an opt-in experimental API, and a two-space indent is not
    // worth an opt-in annotation on a wire format.
    private val json = Json { prettyPrint = true }

    fun render(verdict: Verdict): String = json.encodeToString(JsonObject.serializer(), of(verdict))

    fun of(verdict: Verdict): JsonObject = buildJsonObject {
        put("verified", verdict.verified)
        put("judgedAt", verdict.request.at.toString())

        putJsonArrayOf("checks", verdict.checks.map { check ->
            buildJsonObject {
                put("name", check.name)
                put("outcome", check.outcome.name.lowercase().replace('_', '-'))
                check.refusal?.let { refusal ->
                    put("code", refusal.error.code)
                    put("title", refusal.error.title)
                    put("detail", refusal.message)
                    put("retryable", refusal.error.retryable)
                    put("hint", refusal.error.hint)
                }
            }
        })

        verdict.document?.let { put("docType", it.docType) }

        verdict.mso?.let { mso ->
            put("issuer", buildJsonObject {
                put("digestAlgorithm", mso.digestAlgorithm)
                put("attestedElements", mso.attestedElementCount)
                putJsonArrayOf("namespaces", mso.valueDigests.keys.sorted().map { JsonPrimitive(it) })
                // Declared, not consulted (@mra4yp). Saying "nothing to check" and "something, and
                // I did not check it" with the same silence is what this exists to stop.
                put("revocation", buildJsonObject {
                    putJsonArrayOf("declared", mso.statusMechanisms.sorted().map { JsonPrimitive(it) })
                    put("checked", false)
                })
            })
        }

        verdict.signer?.let { signer ->
            put("signer", buildJsonObject {
                put("subject", signer.certificate.subject.name)
                put("anchor", signer.anchor.subject.name)
                put("pathLength", signer.path.size)
            })
        }

        verdict.validity?.let { validity ->
            put("validity", buildJsonObject {
                put("validFrom", validity.window.validFrom.toString())
                put("validUntil", validity.window.validUntil.toString())
                put("signed", validity.window.signed.toString())
                put("pastExpectedUpdate", validity.pastExpectedUpdate)
            })
        }

        verdict.disclosures?.let { disclosures ->
            put("disclosure", buildJsonObject {
                put("verified", disclosures.verifiedCount)
                put("withheld", disclosures.withheldCount)
                put("unaccounted", disclosures.unaccountedCount)
                put("attested", disclosures.attestedCount)
                putJsonArrayOf("elements", disclosures.verified.map { element ->
                    buildJsonObject {
                        put("namespace", element.namespace)
                        put("identifier", element.identifier)
                        // CBOR diagnostic notation rather than a JSON transcription: an mdoc element
                        // can be a tagged date, a byte string, or a nested structure, and quietly
                        // flattening those into JSON would lose the distinction the issuer signed.
                        put("value", element.value.diagnostic)
                    }
                })
                putJsonArrayOf("withheldByNamespace", disclosures.withheld.entries.sortedBy { it.key }.map {
                    buildJsonObject {
                        put("namespace", it.key)
                        put("count", it.value)
                    }
                })
            })
        }

        // Under a heading that says whose word it is (@gysltj). Deliberately not folded into the
        // disclosure counts above, where a reader would take it for something the issuer said.
        verdict.walletReported?.let { reported ->
            put("walletReported", buildJsonObject {
                putJsonArrayOf("documentErrors", reported.documentErrors.map { entry ->
                    buildJsonObject { entry.forEach { (docType, code) -> put(docType, code) } }
                })
                putJsonArrayOf("elementErrors", reported.elementErrors.entries.sortedBy { it.key }.map { ns ->
                    buildJsonObject {
                        put("namespace", ns.key)
                        putJsonArrayOf("elements", ns.value.entries.sortedBy { it.key }.map {
                            buildJsonObject {
                                put("identifier", it.key)
                                put("code", it.value)
                            }
                        })
                    }
                })
            })
        }

        put("device", buildJsonObject {
            val device = verdict.device
            put("authenticated", device != null)
            put("method", if (device == null) "not-checked" else device.method.name.lowercase())
            // Device-asserted elements sit under `device`, never under `disclosure`. The issuer
            // attested those; the device merely said these, with the issuer's permission (@jwzp2s).
            putJsonArrayOf("asserted", device?.asserted.orEmpty().entries.sortedBy { it.key }.map { ns ->
                buildJsonObject {
                    put("namespace", ns.key)
                    putJsonArrayOf("elements", ns.value.entries.sortedBy { it.key }.map {
                        buildJsonObject {
                            put("identifier", it.key)
                            put("value", it.value.diagnostic)
                        }
                    })
                }
            })
        })
    }

    private fun kotlinx.serialization.json.JsonObjectBuilder.putJsonArrayOf(
        key: String,
        values: List<kotlinx.serialization.json.JsonElement>,
    ) {
        put(key, buildJsonArray { values.forEach { add(it) } })
    }
}
