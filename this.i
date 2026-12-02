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
    One door, and it bounds size before it reads shape = decision:
      id: kx57aw
      why: >
        Every byte of a DeviceResponse enters through `MdocDecoder.decode`, which applies a size
        bound, then a nesting bound, then a shape check, in that order — the named-door discipline
        of dev/standards/input-handling.md, whose whole point is that a semantic check is only
        trustworthy if a quantitative one ran first. The bounds are 2 MiB and 32 levels, and both
        are flood guards rather than opinions about legitimate payloads: the Annex D response is
        3562 bytes and nests about ten levels, so a real mdoc carrying a portrait sits two orders
        of magnitude under the byte bound. Chose bounds owned by this repo over trusting Multipaz's
        decoder to be safe on hostile input, because a decoder written for a wallet parsing its own
        credential faces a different adversary than one parsing a stranger's. Rejected making the
        bounds configurable per call at this stage — a caller who can raise a flood guard is a
        caller who can remove it, and no requirement yet argues for that.
    Four doors, four bounds, and none of them a dial = decision:
      id: zbdjuu
      why: >
        Everything from outside enters through one of four named functions, each with a stated
        ceiling: the response at 2 MiB and 32 levels (@kx57aw), the anchor set at 1000 certificates
        of 64 KiB each, the session transcript at 64 KiB, and any file the CLI opens at the bound its
        caller names. Every one of those numbers is a flood guard rather than an opinion about a
        legitimate payload, and none is raisable by a caller — `DecodeLimits` refuses a value above
        its own ceiling, so a caller may tighten and may not widen. Chose that over configurability
        because a bound a caller can raise is a bound a caller can remove, and the party best placed
        to want it removed is the one sending the payload. Recorded now, after the review panel
        pointed out (CON-F2) that only the first of the four had a node, which made the other three
        look like implementation detail rather than the same decision taken four times. Tradeoff: a
        legitimate payload larger than a ceiling cannot be verified at all without changing this
        library, and the honest answer if that ever happens is to change the number here in the open
        rather than to add a parameter.
    The evidence record and the CLI flags are a contract, not an output format = decision:
      id: ycx7po
      why: >
        The JSON `Evidence` renders and the flags `Cli` accepts are the whole of what the Python
        side sees (@ue3o4e), so they are an external contract in the sense
        dev/methodology.md §3 means: renaming a field, dropping one, or changing what an outcome
        string says is a breaking change to a consumer in another language that no compiler will
        catch. Three properties are load-bearing and are what a future edit must preserve rather
        than merely avoid breaking by accident. Every check in the sequence appears in `checks`,
        always, including the ones that did not run (@2pwkap) — a consumer must never have to infer
        a check's absence from its absence. `verified` is a boolean that means what it says and is
        not implied by anything else in the document. And a refusal always carries `code`, which is
        what a caller branches on; `title`, `detail` and `hint` are prose and may be reworded, the
        code may not. Recorded after the panel noted (CON-F3) that the contract existed only as
        code. Tradeoff accepted: this pins the shape before a second consumer has ever read it, so
        the first real integration may want something we have now promised not to change casually.
    Error codes are declared here because the enforcement package cannot reach us = tension:
      id: bi533d
      nature: >
        dev/standards/error-codes.md places the grammar's enforcement, the prefix matcher, and the
        catalog pipeline in bakobo/errors, a Python package, and says plainly that a per-repo
        reimplementation "will disagree with its siblings at exactly the edge cases that matter."
        A JVM repo cannot import it. Two halves of the problem separate cleanly and only one is a
        real conflict. Matching is not needed here at all — this library raises codes and the
        Python side consumes them, so the matcher stays where the standard put it. Declaration is
        the conflict: a code has to be minted and grammar-checked at the point it is written, so
        this repo carries a small Kotlin ErrorCode that validates sorter, closed descriptor set,
        and disposition. That copy can drift from taxonomy.py, and the catalog pipeline scans
        Python source, so codes minted here will be absent from the published catalog until it
        learns to read Kotlin. Accepted rather than resolved, because the alternatives are worse:
        shelling out to Python from a JVM build, or leaving codes unvalidated at their mint site.
      resolution: >
        Narrow the copy to the smallest thing that can be wrong — the closed first-descriptor set
        and the grammar — and pin it with a test rather than a comment. Tracked for the estate as a
        tick against publishing the taxonomy as language-neutral data.
    The decoder keeps the bytes it was given = constraint:
      id: zx4iht
      why: >
        Every structure whose digest will later be recomputed retains its original encoded bytes
        rather than being re-encoded from the parsed form. CBOR admits multiple valid encodings of
        the same value — indefinite-length items, non-preferred integer widths, unordered map keys
        — so a digest taken over a re-encoding is a digest of our serializer's opinion rather than
        of what the issuer signed. This is the difference between a verifier that works on the
        Annex D vector and one that works on every issuer's output, and it is invisible until it
        is not: a round-trip through a well-behaved encoder will agree often enough to pass a
        careless test suite. The cost is that the decoded model is larger than it looks and cannot
        be reconstructed from its own fields.
    Device authentication may be declined, and a verdict then says so rather than implying it = decision:
      id: 65inqe
      why: >
        A caller may supply no session, in which case device authentication does not run and the
        verdict can still be `verified: true` — a positive result that establishes the issuer signed
        these attributes and *not* that the holder was present. Chose to allow that over requiring a
        session on every call, because verifying a stored response after the fact is a real thing a
        relying party does and refusing it would be refusing a question we can actually answer.
        What is rejected is letting the two look alike: the check is recorded as `not-run` rather
        than omitted, and the evidence record's `device.method` says `not-checked` in as many words,
        so the weaker claim is legible on its face. Recorded here after the review panel pointed out
        (CON-F1) that a security-relevant why-not of this size was living in a code comment —
        @we2svj covers which device path is proved, and @2pwkap covers not-run only after a refusal,
        so neither reached this. Tradeoff, and it is real: a consumer that reads only `verified` and
        never looks at `checks` will treat an issuer-only verification as a holder-present one. The
        answer to that is the record's shape, not a refusal, and if it proves insufficient the
        remedy is a required argument rather than a quieter default.
    A refused verdict keeps everything established before the refusal = decision:
      id: 2pwkap
      why: >
        The sequence stops at the first refusal, and the verdict still carries the security object,
        the disclosure counts, the signer and the validity window if those had been reached — plus
        every check that never ran, named as not-run. Chose that over returning a bare refusal,
        because "six of seventeen elements verified, then refused because the signer is not one we
        trust" and "refused" are different accounts, and only the first tells a relying party
        whether it is looking at a credential it declines to accept or at something it knows nothing
        about. Recording the not-run checks is the other half and matters more: absence of a failure
        is not evidence of a pass, and a record that silently omitted the checks it never reached
        would read as though they had all held. Tradeoff: a refused verdict exposes fields derived
        from material that did not pass every check, so a careless reader could quote a disclosure
        count from a credential we refused — which is why `verified` is the first field in the
        rendered record and every field below it is under it.
    One document at a time, and more than one is refused = decision:
      id: ftdgqj
      why: >
        A DeviceResponse may legally carry several documents; this verifier refuses any response
        that does. Chose refusal over verifying the first, because an evidence record that says
        "verified" about a response containing two documents has quietly picked one of them for the
        reader, and the reader has no way to know which. Chose it over verifying all of them because
        the verdict would then need an outcome per document and a rule for what "verified" means
        when they disagree, which is a design question no current requirement asks. Rejected
        silently ignoring the extras, which is the option that looks like it works. Tradeoff: a
        wallet that answers a two-credential request in one response is refused until this grows a
        per-document verdict, and the code says `e.feature.unsupported.` rather than `e.input.` for
        exactly that reason — nothing is wrong with the response.
    A device may only assert what the issuer scoped its key to = decision:
      id: jwzp2s
      why: >
        Device-signed elements are checked against `deviceKeyInfo.keyAuthorizations` in the security
        object, and an element outside that scope refuses the verdict. Without it a device key the
        issuer authorized for one namespace could sign content in another, and this repo would have
        reported `authenticated: true` while saying nothing about whether the device was *entitled*
        to assert what it asserted — the gap between "the holder was present" and "the holder was
        allowed to say that", which is @r2p4g3's blur moved from the issuer's side to the device's.
        Adopted on one source rather than two, which is a departure from @26tgnu and deliberate:
        walt.id enforces it and Multipaz parses the field without checking it, so the count is one,
        but the asymmetry runs the right way — a wallet SDK has no reason to police a device it is
        acting for, and a relying party has every reason. The rule that needed the most thought is
        the empty one: device-signed content present with no `keyAuthorizations` at all is refused,
        following walt.id, because a scope the issuer never set is not a permissive scope. It costs
        nothing today — ISO's own Annex D vector device-signs nothing and carries no authorizations,
        so it is unaffected — and it will refuse a wallet that signs elements under an issuer who
        forgot to authorize them. That is the intended outcome and the likeliest source of a
        false refusal, so it is the first thing to look at if a real credential is ever rejected here.
    Both device-authentication paths ship, and only one of them is proved = decision:
      id: we2svj
      why: >
        `deviceMac` and `deviceSignature` are both implemented, and the suite is explicit that they
        rest on different evidence. The MAC path reproduces ISO's own tag byte for byte from ISO's
        ephemeral reader key and session transcript — a genuine known-answer test, and the strongest
        single piece of evidence in this repo that the ECDH-and-HKDF derivation, the `EMacKey` info
        string, the transcript-digest salt and the `MAC0` structure are all correct. The signature
        path has no ISO vector at all, so it can only be shown self-consistent against material we
        minted. Chose to ship it anyway rather than refuse it, because refusing a conformant
        presentation for lacking a test vector is a worse failure than shipping one that is only
        structurally checked. What is rejected is letting the two look equally well founded: the
        tests say which is which, so nobody later reads a green suite as meaning more than it does.
        The gap closes if a second independent implementation's signature-path fixtures turn up.
    The verification instant is mandatory, and it is never read from a clock = decision:
      id: rv424m
      why: >
        Every check that depends on time takes the instant from the caller, there is no default,
        and this library never calls a clock. That is forced by the oracle: the Annex D credential
        and its document signer both expired on 2021-10-01, so a verifier reading a real clock
        fails every known-answer test for a reason that has nothing to do with what it is testing.
        The obvious way to have both — read the clock, and let a test override it — is the one
        rejected, because a seam that a test can use to make an expired credential verify is a seam
        a production caller can use by accident, and the accident is silent. Making the parameter
        mandatory and unvalued means the leniency cannot be reached by *omission*: a caller must
        write down which moment they are judging against, and the evidence record then carries it,
        so a verdict rendered against an odd instant says so on its face. This does not make the
        caller trustworthy — a caller who wants to backdate a verification still can — and it is
        not meant to. It moves that from something nobody notices to something written down.
        Tradeoff: every call site is one argument longer, forever, including the ones that only
        ever want the present moment.
    An anchor is found by key identifier, and a name is only the fallback = decision:
      id: 7hthtc
      why: >
        Candidate anchors are selected by matching the top certificate's authority key identifier
        against an anchor's subject key identifier, and the distinguished-name match @s34u7x
        describes is what happens only when the certificate carries no authority key identifier at
        all. Two independent implementations already do this — Multipaz's
        TrustManagerUtil.findCaCertificate and isomdl's key_identifier_check, the latter citing
        Annex B — which is the two-source bar @26tgnu sets, and the real data supports it: ISO's own
        Annex D document signer carries both identifiers, all 21 IACAs in the AAMVA trust list carry
        a subject key identifier, and the VICAL format publishes `ski` as a member of every entry.
        What this is *not* is a security fix, and saying so matters because the finding arrived
        framed as one. A wrongly-selected anchor was never accepted: full path validation runs for
        every candidate, so a name collision cost a failed signature check and a misleading code
        rather than a false verdict. The gain is precision and diagnostics. Because the gain is that
        rather than safety, the name match is kept as a fallback instead of being removed: an issuer
        whose certificate omits the identifier, or stamps one that matches nothing, is still
        verified on its signature rather than refused on its metadata. Over-strictness is the error
        with no cheap way to discover it (@26tgnu), and there is no compensating risk here to trade
        against.
    A self-signed top reaches an anchor only by being one, byte for byte = decision:
      id: s34u7x
      why: >
        An anchor is selected by matching the top supplied certificate's *issuer* name against an
        anchor's subject name — except when the chain already ends in a self-signed certificate, in
        which case the anchor must be that certificate exactly, compared on its encoded bytes.
        Chose the byte comparison over the obvious name match because a name match alone lets a
        response carry its own self-signed root bearing a trusted authority's distinguished name and
        be believed: the names would agree, the chain would validate internally, and the anchor set
        would have contributed nothing. Distinguished names are chosen by whoever issues the
        certificate, so they are an index into the anchor set and never the decision. Tradeoff: two
        anchors that are the same authority with a re-issued root are two different anchors here,
        and a caller rotating a root must supply both during the overlap.
    A critical extension we do not understand refuses the certificate = decision:
      id: a2se7y
      why: >
        Every certificate in the path is refused if it marks critical an extension outside
        {keyUsage, basicConstraints, extendedKeyUsage} — the three this repo actually reads. RFC 5280
        §4.2 makes that a MUST for any certificate-using system, and it is a MUST with a plain
        meaning: a critical extension is one whose issuer says a relying party must understand it to
        use the certificate safely, so ignoring it is ignoring a constraint the issuer meant to bind
        us. Multipaz's chain validation does not do this, which is the sharpest available example of
        why @lggyhp draws the dependency line under the verdict — we delegate path mechanics
        precisely because its refusals are not ours to enumerate, and here is one it does not make.
        isomdl does. Adopted on RFC 5280 rather than on Annex B, which matters: unlike the profile
        questions parked at tick 47qf, the source here is one we can read, so this is not a rule
        taken second-hand. Over-strictness was the risk and it was measured before the rule was
        written rather than after: across the 21 IACAs in the archived AAMVA trust list, the three
        certificates of the VICAL's own signing chain, and ISO's Annex D document signer, every
        critical set observed is a subset of those three OIDs. Tradeoff: an issuer that marks
        something else critical is refused, which is the correct outcome and will read as our bug
        the first time it happens, so the refusal names the OID.
    The document-signer extended key usage must be marked critical = decision:
      id: zgoa4i
      why: >
        Settled 2026-08-28, and it settles what @26tgnu deliberately left open. ISO/IEC JTC1/SC17
        WG10 publishes its own working drafts free at github.com/ISOWG10, and the second-edition
        18013-5 draft's Annex B document-signer certificate profile gives the extended key usage a
        presence of M and a criticality of **C**. That is ISO's own text rather than an
        implementation's reading of it, which is what tick 47qf was waiting for and what nobody had
        gone and looked at — it cost one API call and the licence permits reading, not harvesting,
        so the draft is not in this repository. Every real document signer available agrees: ISO's
        Annex D certificate, OpenWallet Foundation Multipaz's, and AAMVA's own VICAL signer all mark
        it critical. So the strictness risk that stopped @26tgnu adopting it is now measured at zero
        across every sample anyone has. Note what changed and what did not: the *evidence* changed,
        not the standard @26tgnu set. It required two sources and got one; this has the normative
        text and three conforming certificates, which clears the same bar rather than lowering it.
    We enforce the profile constraints two sources agree on, and no more = decision:
      id: 26tgnu
      why: >
        The document signer must carry extended key usage 1.0.18013.5.1.2 and must not be valid for
        more than 457 days; an anchor must not be valid for more than 20 years. Those come from
        walt.id's IsoConstants.kt, which enforces them as constants, and the 457-day and 20-year
        figures are corroborated by walt.id quoting the specification's own rationale. Deliberately
        *not* enforced: that the extension be marked critical. Annex D's certificate does mark it
        critical, but one conforming sample plus one implementation that does not check is not
        enough to refuse a real credential on, and the costs are asymmetric — an over-strict
        verifier rejects mDLs from issuers we want to accept, and the only way to find out is in
        production. Recorded rather than left as an oversight because the gap is deliberate and
        someone will otherwise close it as a bug; tick 47qf carries what would settle it, which is
        Annex B and costs CHF 227 or a read of the WG10 working draft.
    An element's digest covers its wrapper, and we prove we can reproduce it = decision:
      id: hqkuhi
      why: >
        The digest in `valueDigests` is taken over the whole `#6.24(bstr .cbor IssuerSignedItem)` —
        tag, length header and all — not over the byte string's content. Established empirically
        against the Annex D vector on 2026-08-28 rather than read off a specification we do not
        own: SHA-256 over the tagged encoding reproduces `valueDigests` exactly and SHA-256 over
        the content does not, for every disclosed element. Getting it the other way round yields a
        verifier that rejects every real credential while passing its own round-trip tests.
        Multipaz's decoder hands back a parsed item rather than the byte range it came from, so the
        wrapper is re-encoded from the retained content, and — because @zx4iht forbids trusting a
        re-encoding — the decoder then requires the re-encoded bytes to appear verbatim in the
        response before anything digests them. An element that fails that check is refused rather
        than guessed at. The structural CBOR pass records the byte ranges of tag-24-wrapped byte
        strings once, and the decoder compares each reconstructed wrapper against that bounded set.
        This retains the refusal for a non-preferred CBOR length encoding while removing a repeated
        whole-response search that took 13 seconds for a two-megabyte periodic input before any
        signature check. The accepted tradeoff is memory proportional to the number and combined
        length of wrapped byte strings, already bounded by the two-megabyte response limit.
    COSE algorithm authority is protected and certificate locations must agree = decision:
      nid: 6szr7gmv
      why: >
        An algorithm in the unprotected COSE header is attacker-controlled metadata and cannot
        authorize signature verification. Refuse it even if a protected algorithm is also present:
        otherwise conflicting declarations could be interpreted differently by two verifiers. A
        certificate chain may appear in either header under RFC 9360. Accept a protected-only or
        unprotected-only chain, and accept identical copies in both locations, but refuse copies
        with different certificate bytes before cryptographic work. Requiring unprotected-only
        placement would reject a compliant issuer without improving verification; silently picking
        one of two different chains would let the attacker choose which key a verifier uses.
    COSE header maps must keep every declared entry = decision:
      nid: 8fyp030h
      why: >
        Accepting a non-map unprotected header as empty gives a protected-chain credential an
        invalid COSE shape that can pass verification. Likewise, Multipaz collapses duplicate
        keys inside a protected-header byte string, so comparing only the resulting maps can miss
        two different x5chain values. Require the unprotected header to be a map and compare the
        protected map's declared entry count with its decoded count before choosing a certificate.
        This costs one bounded scan of the protected bytes, but it prevents header ambiguity at
        the precise point where those bytes select the verification key.
    A signed MSO cannot hide duplicate digest keys in a decoder collapse = decision:
      nid: 3n7j9zjy
      why: >
        Multipaz decodes a map with two equal keys into one entry, so a signed valueDigests map
        with a repeated digest ID would let a verifier silently choose one of two commitments.
        Compare the structural scan's declared entry count with the decoded tree after the issuer
        signature verifies, and refuse a mismatch with its own code. Doing this before signature
        verification would spend work interpreting untrusted MSO bytes and violate @lhzg44; doing
        it after digest verification would already have trusted the collapsed commitment.
    Unsupported COSE algorithms refuse before certificate parsing = decision:
      nid: 95smkfn2
      why: >
        A protected algorithm outside the allowlist can be refused from its numeric label alone.
        Parsing an attacker-supplied X.509 certificate first does unnecessary work and can replace
        the meaningful algorithm refusal with a certificate-format refusal. Check the allowlist
        before touching the certificate; a supported algorithm still requires that certificate and
        a signature check. This is the cheap-authenticity-gate rule from the verification-cost
        papers applied to the one check we can move without reading the untrusted MSO.
    A declared revocation mechanism is reported and not consulted = decision:
      id: mra4yp
      why: >
        Where a security object carries the second edition's `status` member, the verdict records
        which mechanism it names and states plainly that nothing was checked. It is not fetched.
        Fetching a status list would put a network call inside a synchronous verifier, make every
        verification depend on someone else's uptime, and — the reason that actually decides it —
        tell the list's host that this credential was just presented, which is a disclosure the
        holder did not agree to and the correlation hazard the interop programme already gates on.
        But *reporting* it is cheap and different in kind. Without it the record cannot distinguish
        "there is nothing to check" from "there is something and I did not check it", which is the
        not-checked-versus-nothing-to-check distinction the record already draws for device
        authentication, and the one @r2p4g3 draws for withheld elements. A malformed `status` is
        recorded as unreadable rather than refusing the credential, following Multipaz: this is a
        second-edition field, and a first-edition verifier that rejected a credential for carrying
        something newer than itself would be refusing the future.
    A wallet's own account of what it could not return is reported, never acted on = decision:
      id: gysltj
      why: >
        `DeviceResponse.documentErrors` and a document's `errors` map are decoded and carried into
        the evidence record, and neither changes a verdict. They are the wallet's statement about
        what it could not supply — a whole document type it does not hold, or an element it could
        not produce — and that is testimony rather than evidence: unsigned, outside everything the
        issuer committed to, and chosen by the same party that chose what to send. Reporting it is
        worth doing because it is the only thing that distinguishes an element a holder declined to
        reveal from one the wallet says it could not provide, which is @r2p4g3's own distinction one
        level up; acting on it would be letting an unauthenticated field steer a verdict. Chose to
        make the difference structural rather than a matter of care: the errors sit in their own
        section of the record, under a heading that says whose word it is, instead of being folded
        into the disclosure counts where a reader would take them for something the issuer said.
        Recorded because both Multipaz and its own deprecated parser carry these fields as data
        without cross-checking them, so "we parse them and do nothing" looks like an unfinished
        implementation unless the doing-nothing is written down as the decision it is.
    Withheld is not absent, and the verdict must be able to tell them apart = constraint:
      id: r2p4g3
      why: >
        An element the holder chose not to disclose and an element the issuer never attested are
        different facts, and a relying party that blurs them is attesting to something it did not
        check. So the result of digest verification is three numbers that must account for every
        attested element — verified, withheld, and unaccounted-for — rather than a boolean. A
        disclosed element with no digest behind it is a refusal, not an omission: it is content
        arriving under an issuer's signature that the issuer never committed to. Chose making the
        count total over reporting only what verified, because "six elements verified" is true of
        both a credential attesting six and one attesting seventeen, and only one of those is what
        a relying party thinks it is being told.
    Nothing is published as an artifact, and that is a decision rather than an omission = decision:
      id: fbjawo
      why: >
        No Maven coordinate, no repository, no version that means anything — a consumer builds from
        source or, far more likely, calls the CLI. Chose that over publishing because there is no
        JVM consumer to publish for: the only integration this library has is across a process
        boundary (@ue3o4e), where nothing sees a Kotlin type at all. Publishing would mean a
        coordinate, credentials in CI, and a compatibility promise, all for nobody. The stronger
        reason is that a published coordinate is a promise, and the surface is not finished being
        wrong: @k2zruo replaced the element value type after the review panel found Multipaz leaking
        through it, and @ycx7po pinned a wire contract that had until then existed only as code. Both
        landed the same day. Freezing that would have been freezing a mistake. Revisit when the OpenID4VP relying-party endpoint is built on the JVM — that is the first
        thing that would link this directly rather than call it — and treat the version number as
        beginning then, not retroactively. Recorded rather than left implicit because the review
        panel raised it (DX-F4) and an unrecorded "not yet" is indistinguishable from an oversight.
    Multipaz appears nowhere in our public surface = decision:
      id: k2zruo
      why: >
        A disclosed element's value is an `MdocValue` of ours rather than Multipaz's `DataItem`, and
        the security object's device key is internal. Chose that over the cheaper alternative of
        re-exporting the parsed types, because @lggyhp says Multipaz supplies primitives and does not
        appear in what we promise — and it was appearing: reading a verified element required
        depending on Multipaz's CBOR classes, so a minor release of a wallet SDK could have broken a
        consumer of ours. The review panel found this (DX-F5) while the only consumer was the CLI,
        which crosses a process boundary and never sees a Kotlin type at all, so the leak cost
        nothing yet and would have cost a great deal the first time anything on the JVM linked us
        directly. `MdocValue` carries the CBOR bytes and the diagnostic rendering, plus accessors
        for the shapes an mdoc element actually takes — text, number, boolean, byte string, full
        date. Rejected converting values to JSON-ish Kotlin types instead: an element can be a
        tagged date or a nested structure, and flattening those would lose the distinction the
        issuer signed, which is the same reason the evidence record emits diagnostic notation.
        Tradeoff: a consumer wanting something we did not anticipate must decode `encoded` itself,
        and we now own a type whose accessor set will grow.
    Verification is suspend, because the primitives are = decision:
      id: 2aimcr
      why: >
        Every entry point that touches crypto is a `suspend` function, because Multipaz's whole
        Crypto surface is — `checkSignature`, `digest`, `mac`, `keyAgreement` all take a
        continuation. Chose to let that reach the public API rather than hide it behind
        `runBlocking` inside the library, because a library that blocks a caller's thread without
        saying so is the kind of cost-shifting this estate refuses, and because the alternative
        crypto source — using the JDK's own `Signature` and `MessageDigest` to stay
        non-suspend — would mean converting COSE's raw r||s signatures to DER ourselves, which is
        hand-written ASN.1 in the one place a bug is silent. Tradeoff accepted: the CLI wraps the
        whole verification in one `runBlocking` at the process boundary, which is where blocking
        is honest, and a future in-process JVM consumer inherits coroutines from us.
    Nothing inside the signature is read before the signature verifies = constraint:
      id: lhzg44
      why: >
        The Mobile Security Object arrives inside the COSE_Sign1 payload, so the check order is:
        take the payload as bytes, verify the signature over it, and only then parse what it says.
        Chose that over the cheaper order — parse the MSO, then verify — even though parsing first
        would give better error messages on a corrupt credential, because a verifier that reads an
        attacker's structure before authenticating it has made every subsequent parser bug
        reachable by an unauthenticated party. The cost is real and accepted: a malformed MSO under
        a bad signature is reported as a signature failure, which is the less informative of the
        two true statements.
    Verifying under the certificate the response supplied is not trust = constraint:
      id: omrpvk
      why: >
        M2 verifies the issuer signature under the public key in the leaf of the response's own
        `x5chain`, which establishes only that the response is internally consistent — anyone can
        mint a certificate and sign with it. Recorded as a constraint rather than left implicit
        because it is the single easiest thing here to mistake for a verdict, and because the
        Annex D vector cannot close the gap: it ships a document signer issued by `CN=utopia iaca`
        and no root above it, so chain-to-anchor has no known answer to be tested against and
        arrives at M4 on a locally minted chain. Until then the evidence record must say which of
        the two it has, and never imply the other.
    A test that does not run is worse than a test that fails = constraint:
      id: 6v2kkb
      why: >
        Every `@Test` declares an explicit `: Unit` return, enforced by a test over the test sources
        rather than by review. Kotlin infers an expression-bodied function's return type from its
        last expression, and JUnit 5 declines to run a test method that returns a value — with no
        failure, no skip, and no warning. Three tests were silently absent for a day before the
        count was reconciled against the source, and they were the *acceptance* tests: exactly-457
        days accepted, a calendar-twenty-year anchor accepted, a security object signed inside its
        certificate's window accepted. That is not a coincidence — an acceptance test ends by
        calling the thing under test and returning its result, while a refusal test ends in an
        assertion returning Unit. So the failure mode selects precisely for the tests that guard
        against over-strictness, which is the error @26tgnu says only production reveals. Branch
        coverage did not notice, because refusal tests reach the same lines from the other side.
        Chose a syntactic rule over vigilance because the whole class is then impossible rather than
        three instances of it being fixed.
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
