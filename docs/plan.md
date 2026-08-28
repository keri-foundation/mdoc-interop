# The build plan: from an ISO mdoc to a verdict a relying party can sign its name to

*Status: M1-M7 are built, at 237 tests and 100% branch coverage. What each milestone actually
required, and where it differed from this plan, is recorded in the commit for it. Four things the
plan predicted turned out to be true and load-bearing: the credential's expiry forced the clock out
of the library, the missing IACA forced minted chains at M4, the `deviceMac` path meant only one of
the two device-authentication routes has an ISO answer, and 6-of-17 gave selective disclosure for
free. One thing it got wrong is corrected below.*

*Written 2026-08-28. The repo's own reasoning is in [`this.i`](../this.i).
This file is the sequence, the oracles, and what counts as done.*

---

## What is being built, in one paragraph

A Kotlin library, and a CLI over it, that takes ISO 18013-5 mdoc bytes plus a caller-supplied set
of IACA trust anchors and a verification instant, and returns a verdict together with an evidence
record naming every check that ran and what each one concluded. It is the inbound half of the ISO
axis: the thing that lets a relying party say "we verified this mdoc on date X per
policy Y" and be able to show what that meant. It knows nothing about KERI (`this.i` @opsn52); the
governance of the anchors it is handed, and the wrapping of its verdict into an ACDC, happen on the
Python side of a process boundary.

## Three decisions already made, so they are not re-litigated per milestone

**We own the check sequence; Multipaz owns the primitives** (@lggyhp). CBOR decoding, COSE_Sign1
primitives, and X.509 handling come from Multipaz. Which checks run, in what order, what each one
refuses, and what the evidence record says are ours. The reason is that `this.i` @xh5ezh's whole
claim is an enumeration of what was checked, and an enumeration cannot be delegated to a dependency
that may change its refusals in a minor release.

**Correctness is proved against the standard's own answers** (@a7dett). The oracle is the ISO
18013-5 Annex D test-vector set, transcribed verbatim under Apache-2.0 in Multipaz's
`TestVectors.kt`, with walt.id as a second independent implementation where a vector does not
reach. ISO 18013-5:2021 is paywalled at CHF 227 and unpurchased (`interop` tick `54cy`), so the
vectors are also the closest thing to normative text this repo can legally hold.

**Every refusal has its own symbolic code** (@evqikj). Not one "verification failed." The check
sequence and the error namespace grow together, and the branch coverage of the sequence *is* the
coverage of the policy.

---

## The fixture, decoded

The Annex D `DEVICE_RESPONSE` was decoded on 2026-08-28 to check that it can carry the plan.
Everything below is observed, not assumed:

| | |
|---|---|
| Structure | `DeviceResponse` v1.0, `status` 0, one document |
| docType | `org.iso.18013.5.1.mDL` |
| Disclosed | 6 `IssuerSignedItem`s, all in namespace `org.iso.18013.5.1` |
| Digested | 13 digests in `org.iso.18013.5.1` + 4 in `org.iso.18013.5.1.US` |
| issuerAuth | `COSE_Sign1`, protected `{1: -7}` (ES256), unprotected label 33 (`x5chain`) |
| MSO | version 1.0, `SHA-256`, `validityInfo` signed and valid from 2020-10-01T13:30:02Z, valid until 2021-10-01T13:30:02Z |
| deviceKeyInfo | `deviceKey` only — no `keyAuthorizations` |
| deviceAuth | **`deviceMac`**, not `deviceSignature` |
| DS certificate | `CN=utopia ds, C=US`, issued by `CN=utopia iaca, C=US`, valid 2020-10-01 → 2021-10-01, EKU `1.0.18013.5.1.2` marked **critical** |

Four consequences fall straight out of that table, and they shape the milestones more than any
design preference does.

**6 disclosed against 17 digested is the selective-disclosure case, free.** The fixture already
distinguishes *withheld* from *absent*, which is the distinction a relying party must never blur:
an element the holder chose not to reveal is not an element the issuer failed to attest. No
synthetic fixture needed.

**The credential expired on 2021-10-01, and so did its DS certificate.** Every known-answer test
would fail today for the wrong reason if the verifier read a real clock. The verification instant
is therefore an *input*, supplied by the caller, from M1 onward. That is also the sharpest design
problem in this repo: a clock you can inject is a testing seam that must not become a production
bypass, and the answer cannot be "the caller is trusted" when the caller is the reason the check
exists. Resolved at M5, but the shape is fixed at M1.

**There is no IACA root in the vector set.** The DS certificate names an issuer, `CN=utopia iaca`,
whose certificate ISO did not publish alongside it. So chain-to-anchor cannot be exercised by Annex
D at all. M2 and M3 pin the Annex D DS certificate as a directly-trusted anchor — which is honest
about what is being tested, namely signature and digest logic, not path building — and M4 mints its
own IACA/DS chain as a fixture for the chain and profile work. Naming that gap here rather than
discovering it in M4 is the point of decoding the fixture first.

**Corrected 2026-08-28, after M3: the digest covers the wrapper.** The table above says the
elements are digested; it does not say over what. Measured: the digest is over the whole
`#6.24(bstr .cbor IssuerSignedItem)` — tag and length header included — and SHA-256 over the byte
string's *content* matches nothing. A verifier with that backwards rejects every real credential
while passing its own round-trip tests. Recorded as `this.i` @hqkuhi.

**Device authentication in Annex D is the MAC path, not the signature path.** `deviceMac` is an
ECDH-derived HMAC over `DeviceAuthentication`, so verifying it requires the reader's *ephemeral
private* key — which Annex D does supply (`..._EPHEMERAL_READER_KEY_D`), along with
`..._SESSION_TRANSCRIPT_BYTES`. The `deviceSignature` path has no ISO known-answer vector, so it
gets minted material and walt.id as its oracle instead. Both paths ship; only one is provable
against the standard.

---

## Milestones

Each ends in something demonstrable, and is gated by tests before it counts. TDD throughout at 100%
branch coverage of new code, with the gate wired into the build so it fires on every local run and
not only in CI.

### M1 — It parses, and it refuses

A bounded decode of `DeviceResponse` bytes into typed structures, and nothing else. No crypto, no
trust, no time.

This is the named door of `dev/standards/input-handling.md`: size before shape before meaning. An
mdoc arrives as attacker-controlled CBOR, and CBOR is a format with sharp edges — indefinite-length
items, deeply nested arrays, duplicate map keys, tag confusion. The decoder is bounded before it is
trusted, and the request type carries the verification instant and the anchor set from the start,
so no later milestone has to widen the contract to admit them.

*Success:* the Annex D vector decodes to exactly the shape in the table above, asserted field by
field. Oversized input, truncated input, a non-`DeviceResponse` CBOR document, and a duplicate map
key are each refused by their own code.

### M2 — The issuer signed it

`issuerAuth` verified as an ES256 `COSE_Sign1` under the public key in the leaf of `x5chain`, the
MSO extracted from the tagged payload, and the MSO's `docType` checked to agree with the document's.

The DS certificate is pinned directly as the anchor here, per the gap above; path building is M4's
job. The `docType` agreement check looks trivial and is not: an MSO that attests one document type
attached to a document claiming another is precisely the substitution a lazy verifier waves through.

*Success:* the Annex D vector verifies. A bit-flipped signature, a re-signed payload under a
different key, and a mismatched `docType` each fail with distinct codes.

### M3 — The digests hold, and withheld is not absent

For every disclosed `IssuerSignedItem`, recompute the digest over its tagged bytes with the MSO's
declared `digestAlgorithm` and match it against `valueDigests[namespace][digestID]`. Every disclosed
element must have a matching digest; an element with no digest is a refusal, not an omission.

The evidence record gains its most useful field here: 6 elements disclosed and verified, 11 attested
but withheld, 0 unaccounted for. A relying party reading that can tell what it was not shown.

*Success:* the six Annex D elements verify by digest. A tampered `elementValue`, a tampered
`random` salt, a disclosed element absent from `valueDigests`, and a `digestAlgorithm` we do not
accept each fail distinctly. Property test: the count of disclosed-and-verified plus withheld
always equals the digest count, for any subset of the fixture.

### M4 — It chains to an anchor, and the certificate is profile-conformant

Path validation from the DS certificate to an injected IACA anchor, plus the ISO Annex B
certificate profile. Three constraints are enforced, all verified against walt.id's
`IsoConstants.kt` on 2026-08-28:

- Document signer EKU `1.0.18013.5.1.2`, which the Annex D certificate marks critical.
- DS certificate validity window at most **457 days**.
- IACA certificate validity window at most **20 years** — walt.id quotes the specification's own
  rationale, that the ceiling exists because an IACA may also issue under ISO 18013-3.

This is where the choice in @lggyhp earns itself: walt.id enforces these as constants, Multipaz
carries them as comments and defaults. A wallet SDK may reasonably accept a certificate that is out
of profile; a party about to sign an attestation about it may not.

Requires a locally minted IACA/DS chain as a fixture, since Annex D has no root. Mint the negative
cases too: an expired DS certificate, one missing the EKU, one with a 500-day window, one chaining
to an anchor that was not supplied.

*Success:* the minted chain validates against its own root and every negative case fails with its
own code. The Annex D document continues to verify under the pinned-anchor path from M2, and the
tests say plainly which of the two paths each is exercising.

### M5 — Time is an input, and it cannot be a bypass

The `validityInfo` window checked against the caller-supplied instant: `validFrom` ≤ instant ≤
`validUntil`, and `signed` inside the DS certificate's own validity.

The design problem stated at the top gets answered here. The requirement is that the seam that lets
a test verify a 2020 credential must not let a production caller verify an expired one by accident
or by omission. The shape I intend to propose: the instant is mandatory and unvalued — no default,
no "now" fallback — so a caller cannot get a lenient answer by not thinking about it, and the
evidence record always states the instant the verdict was rendered against, so a verdict that was
evaluated at an odd time says so on its face. That is a proposal, not a settled decision; it gets a
`this.i` node of its own before the code lands.

*Success:* the Annex D credential verifies at an instant inside its window and is refused, by
distinct codes, before `validFrom` and after `validUntil`. A `signed` timestamp outside the DS
certificate's validity is refused even when the MSO window itself is open.

### M6 — The device authenticated too

`DeviceAuthentication` over the session transcript: the MAC path against the Annex D vectors, the
signature path against minted material.

Without this the verifier accepts an issuer-signed blob that anyone who obtained a copy could
replay, which is a materially weaker claim than the one @xh5ezh promises. The session transcript is
an input like the anchors and the clock; for a bridge receiving over OpenID4VP or the DC API it is
constructed per ISO 18013-7, which is a later concern and not this repo's.

*Success:* the Annex D `deviceMac` verifies using the supplied ephemeral reader key and session
transcript, and fails on a mutated transcript. The `deviceSignature` path verifies on minted
material and is cross-checked against walt.id.

### M7 — The evidence record, and the CLI as the seam

The external contract: bytes and parameters in, verdict and evidence out, with an exit code the
Python side can branch on and every check named in the output.

This is @ue3o4e and @evqikj made concrete, and it is the milestone the rest of the bridge actually
consumes. Once it lands, the interop program's verification contract has one real implementation to be
designed against rather than imagined against.

*Success:* the CLI verifies the Annex D vector from files on disk and emits an evidence record that
enumerates all of M1-M6's checks; a golden-file test pins the output shape; the error codes are
registered per `dev/standards/error-codes.md`.

---

## What comes next

[`tranche-2-2026-08-28.md`](tranche-2-2026-08-28.md) records what two other open-source verifiers
check that this one does not, and what vendorable test material exists beyond Annex D. Seven items,
each carrying a tick; the largest is that `deviceKeyInfo.keyAuthorizations` is not enforced.

## What this plan does not cover

- **Outbound minting of ephemeral mdocs**. It needs an IACA, and `interop`'s
  `this.i` @tjaay4 puts the CA in a repo of its own for its distinct security and ops profile.
- **ISO 18013-7 transports** — Annex C (mdoc over the DC API) and Annex D (OpenID4VP over it). That
  is a stateful long-lived server, and it consumes this library rather than
  living in it (@ue3o4e).
- **Trust-anchor sourcing.** Where the IACA anchors come from — AAMVA's VICAL, Austroads', or a self-published one — is `interop` ticks `2tdj` and `3dsq`. This repo takes anchors as input and
  has no opinion about their provenance.
- **Revocation.** The second edition adds an Attestation Status List and a Revocation List and is at
  DIS with a target of 2026-11-30 that has already slipped more than once (`interop` tick `54cy`).
  ⚠ This plan previously said the first edition has no revocation mechanism at all; that claim is
  withdrawn. `spruceid/isomdl` cites ISO 18013-5 **Table B.10** for a CRL-distribution-point profile
  on IACA and DS certificates in the first edition. Nobody here has read Annex B — it is the
  paywalled text — so that is one implementation's citation and not a fact, but it is enough to stop
  asserting the negative. Tick `6my2`; settle it on the same read of Annex B that settles `47qf`.
  Either way, short validity windows remain what this verifier relies on.
