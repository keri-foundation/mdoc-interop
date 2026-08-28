# mdoc-interop — Intent Tree (this.i)

Verify ISO mdocs to an evidentiary standard a relying party can attest to = goal:
  id: xh5ezh
  why: >
    A verification claim — "this mdoc was verified on date X per policy Y" — is only worth what the verifier can enumerate about what it checked.
    So this repo produces a verdict plus an evidence record naming every check that ran, not a
    boolean. Chose that over the cheaper reading of the same goal, "a mainstream implementation
    accepted it," which would have let us call Multipaz's DeviceResponse.verify() and be done:
    rejected because Multipaz is a wallet SDK built to make credentials work, our fail-closed
    claim would then be exactly as good as a dependency that can change its checks in a minor
    release, and policy Y would describe someone else's code. Tradeoff accepted: several
    milestones instead of one, and we carry the maintenance of a check sequence against a
    standard we do not control. Inbound only for now — minting ephemeral mdocs needs
    an IACA, and interop's this.i @tjaay4 already puts the CA in its own repo.
  children:
    Nothing here knows about KERI = constraint:
      id: opsn52
      why: >
        Trust material enters as an injected anchor set and a policy, the same way every mdoc
        library takes its trust anchors from the caller; no KEL, AID, or ACDC is parsed in this
        repo. Chose this over resolving anchors natively, which would mean porting KERI
        verification to Kotlin — quarters of work to reimplement keripy badly, and a second
        implementation of the KERI verification everything else here rests on. The driving
        constraint is that heti is Python, so KERI-native work cannot happen in a
        JVM process anyway. Consequence a challenger might dispute: the KERI-governed IACA
        pattern (interop tick 3dsq) is therefore invisible from inside this repo, and its
        correctness cannot be tested here.
    Kotlin on the JVM, for Multipaz = decision:
      id: 2uwh6n
      why: >
        Chose Kotlin over Python-beside-keripy because Multipaz (Apache-2.0, OWF-hosted,
        releasing every 4-8 weeks) already carries the CBOR/COSE/X.509 primitives, the 18013-7
        Annex C and D transports, and the ISO 18013-5 Annex D test vectors, while Python's only
        option, pyMDOC-CBOR, does not validate the X.509 chain and so cannot be the substrate of
        a fail-closed verifier. Rejected the alternative even though it costs the estate its
        first JVM repo — 14 Python, 3 TypeScript, zero JVM before this — with no house precedent
        for Gradle, the JDK toolchain in CI, or how the 100%-branch-coverage standard is
        enforced. Tradeoff accepted: that precedent gets set here, and a process boundary
        between mdoc verification and the ACDC side becomes permanent.
      children:
        The JVM baseline this repo sets for the estate = decision:
          id: oxixis
          why: >
            Gradle 9.7.1 with the Kotlin DSL and a committed wrapper, a JDK 25 toolchain, Kotlin
            2.4.10, kotlin.test on JUnit 5, and Kover enforcing 100% branch coverage from the
            `check` task so the gate fires locally and not only in CI. Recorded because @2uwh6n
            makes this the estate's first JVM repo, so these are precedents rather than local
            choices, and a later JVM repo that disagrees should have to say why. Chose JDK 25 over
            the safer-sounding 21 because the only real constraint was toolchain support and it no
            longer binds — Kotlin 2.3.0 added jvmTarget 25 and Gradle 9.7.1 targets up to 26 —
            while the usual argument for a lower target, consumer compatibility, does not apply to
            a library whose only consumer crosses a CLI boundary (@ue3o4e). Chose Gradle over
            Maven for Kotlin-first tooling, and kotlin.test over Kotest because a first-of-its-kind
            repo should spend its novelty budget on the domain rather than on the test DSL.
            Tradeoff accepted: CI must provision a JDK, and Multipaz drags ktor, coroutines and
            kotlinx-serialization into a dependency tree far larger than the Python repos carry.
        Multipaz supplies primitives; the check sequence is ours = decision:
          id: lggyhp
          why: >
            The dependency line is drawn under the verdict, not over it: Multipaz for CBOR
            decoding, COSE_Sign1 primitives, and X.509 handling; our code for which checks run,
            in what order, what each one refuses, and what the evidence record says. Chose this
            over wrapping DeviceResponse.verify() because @xh5ezh's evidentiary standard cannot
            be met by a dependency whose refusals we do not enumerate, and over a from-scratch
            CBOR/COSE implementation because reimplementing primitives buys no evidentiary
            ground and adds a class of bug we would own. Concrete evidence the line is in the
            right place: walt.id hard-codes the DS EKU OID 1.0.18013.5.1.2 and the 457-day DS
            certificate validity ceiling as enforced constants, where Multipaz carries them as
            comments and defaults — a cert-profile constraint that a wallet SDK can reasonably
            leave unenforced and a relying party cannot.
    Correctness is proved against the standard, not against ourselves = decision:
      id: a7dett
      why: >
        The oracle is the ISO 18013-5 Annex D test-vector set, transcribed verbatim under
        Apache-2.0 in Multipaz's TestVectors.kt, backed by a second independent implementation
        (walt.id) where a vector does not reach. Chose known-answer vectors authored by the
        standard's own committee over round-tripping our own artifacts, because a verifier that
        accepts what our minter produced has demonstrated only that two halves of one repo agree
        — the same rule arf-interop records at @olymsor. Driving constraint: ISO 18013-5:2021 is
        paywalled at CHF 227 and unpurchased, so the vectors are also the closest thing to
        normative text we can legally hold. Tradeoff: Annex D covers one docType and one happy
        path, so every negative case is our own construction and inherits our reading of a
        standard we have not read in full.
    A library with a CLI, not a service = decision:
      id: ue3o4e
      why: >
        Ships as a Kotlin library plus a CLI, and the CLI is the integration seam rather than a
        convenience: @2uwh6n makes the boundary with the Python/ACDC side a process boundary,
        and for a one-shot "verify these bytes against these anchors" a subprocess carries it
        with no network surface to bound. Chose this over shipping an HTTP service now, because
        the program defines one internal verify(artifact, policy) -> verdict + evidence
        contract for all foreign formats, and a sidecar that invents its own wire format ahead
        of that contract forces the bridge core to normalize N of them. Rejected also because a
        service means bounding HTTP input under dev/standards/input-handling.md before there is
        anything to serve. A server does arrive eventually — the OpenID4VP + DC API
        relying-party endpoint, which is stateful and long-lived — but it consumes this library
        rather than living inside it.
    A refusal names what was refused = decision:
      id: evqikj
      why: >
        Every check in the sequence fails with its own symbolic error code per
        dev/standards/error-codes.md, rather than collapsing into one "verification failed."
        Chose per-check codes because they are what makes @xh5ezh's evidence record auditable —
        a relying party that receives a refusal can tell an expired MSO from an untrusted anchor
        from a tampered digest — and because the test discipline needs each check individually
        falsifiable to claim branch coverage of the policy. Tradeoff: the code namespace grows
        with the check sequence, and codes are permanent once published.
