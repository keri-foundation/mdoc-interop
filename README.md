# mdoc-interop

[![CI](https://github.com/keri-foundation/mdoc-interop/actions/workflows/ci.yml/badge.svg)](https://github.com/keri-foundation/mdoc-interop/actions/workflows/ci.yml)
[![CodeQL](https://github.com/keri-foundation/mdoc-interop/actions/workflows/codeql.yml/badge.svg)](https://github.com/keri-foundation/mdoc-interop/actions/workflows/codeql.yml)

Verify ISO 18013-5 mdocs to a standard a relying party can sign its name to.

> **Status: pre-release.** mdoc-interop is published under Apache-2.0 for the KERI and verifiable-credential community. Interfaces, error codes and the evidence record's shape may still change. To contribute, see [`CONTRIBUTING.md`](CONTRIBUTING.md); to report a vulnerability, [`SECURITY.md`](SECURITY.md).

Given mdoc bytes, a set of IACA trust anchors, and the instant to judge them against, this returns
a verdict **and an evidence record naming every check that ran**. That second half is the point: the claim "this was verified on date X per policy Y" is worth exactly what the verifier can enumerate about what it meant. It is the inbound half of the ISO side of an interoperability program.

## Where things stand

**M1-M7 are built** — the whole inbound sequence, at 289 tests and 100% branch coverage.
[`docs/plan.md`](docs/plan.md) is the sequence, the oracles, and what counts as done; what each
milestone actually required, and where it differed from the plan, is in the commit for it.

```
$ mdoc-verify --response device-response.cbor --anchor iaca.der --at 2021-01-01T00:00:00Z
# exit 0 verified, 1 refused, 2 usage error
{
    "verified": false,
    "judgedAt": "2021-01-01T00:00:00Z",
    "checks": [
        { "name": "response.decoded",          "outcome": "passed"  },
        { "name": "response.single-document",  "outcome": "passed"  },
        { "name": "issuer.signature",          "outcome": "passed"  },
        { "name": "elements.digests",          "outcome": "passed"  },
        { "name": "signer.trusted",            "outcome": "refused",
          "code": "e.party.signer.untrusted.f", "retryable": false, ... },
        { "name": "credential.in-force",       "outcome": "not-run" },
        { "name": "device.authenticated",      "outcome": "not-run" }
    ],
    "disclosure": { "verified": 6, "withheld": 11, "unaccounted": 0, "attested": 17 },
    ...
}
```

That is the point of the repo in one artifact: not a boolean, but a record saying which checks ran,
which one declined, which never ran, and how many attested elements were never shown.

## What decided the shape of this

- **It knows nothing about KERI.** Trust anchors arrive from the caller, the way every mdoc library
  takes them; no KEL or ACDC is parsed here. The alternative meant porting KERI verification to the
  JVM. See [`this.i`](this.i) @opsn52.
- **Multipaz supplies primitives; the check sequence is ours.** Calling
  `DeviceResponse.verify()` and layering policy on top would make our fail-closed claim exactly as
  good as a wallet SDK that can change its refusals in a minor release. See @lggyhp.
- **Correctness is proved against ISO's own answers**, not against our own code agreeing with
  itself — the ISO 18013-5 Annex D known-answer vectors, with walt.id as a second independent
  implementation where a vector does not reach. See @a7dett.
- **A library with a CLI, not a service.** Kotlin puts a process boundary between this and the
  Python/ACDC side, and for a one-shot verification a subprocess carries that boundary with no
  network surface to bound. See @ue3o4e.
- **Multipaz appears nowhere in the public surface.** A disclosed element's value is an `MdocValue`
  of ours, not a Multipaz `DataItem`, so reading one does not make a wallet SDK's minor release your
  problem. See @k2zruo.
- **A device may only assert what the issuer scoped its key to.** Device authentication proves the
  holder was present; `keyAuthorizations` decides whether they were allowed to say it. See @jwzp2s.
- **Every refusal has its own error code.** An expired MSO, an untrusted anchor and a tampered
  digest are three different facts, and a relying party is owed the difference. See @evqikj.

## From a fresh clone to passing tests

Requires a **JDK 25**. Nothing else — the Gradle wrapper fetches a checksum-pinned Gradle 9.7.1 on
first use.

```sh
./gradlew check          # tests, plus koverVerify at 100% branch coverage
./gradlew installDist    # build/install/mdoc-verify/bin/mdoc-verify
```

`check` runs the tests and `koverVerify`, which enforces 100% branch coverage. The gate is wired
into `check` rather than into CI alone, so it fires on every local run.

**Nothing is published as an artifact**, deliberately — see [`this.i`](this.i) @fbjawo. Call the
CLI, which is the integration this library is built for; a JVM consumer builds from source until
something on the JVM actually needs to link it.

If `gradlew` reports that it cannot find a Java installation matching `languageVersion=25`, you
have a JRE rather than a JDK — `java` alone is not enough, the toolchain needs `javac`:

```sh
sudo apt install openjdk-25-jdk     # Debian/Ubuntu
```

## License

Apache-2.0; see [`LICENSE`](LICENSE). Two kinds of third-party test material are vendored under their own terms: the ISO 18013-5 Annex D vectors in `src/test/kotlin/com/bakobo/mdoc/vectors/AnnexD.kt`, copied from Multipaz under Apache-2.0 with their original header, and two certificates described in `src/test/resources/vendor/PROVENANCE.md`.
