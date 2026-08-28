# Vendored certificate fixtures

## `owf_multipaz_ds_p384.pem`, `owf_multipaz_iaca_p384.pem`

Retrieved 2026-08-28 from [`spruceid/isomdl`](https://github.com/spruceid/isomdl),
`test/presentation/`, at branch `main`. That repository is dual-licensed **Apache-2.0 OR MIT**
(both `LICENSE-APACHE` and `LICENSE-MIT` are present at its root), which covers redistribution here.

These are **not** isomdl's own material, and that is why they are worth having: they were issued by
**OpenWallet Foundation Multipaz** and are consumed by isomdl's certificate-validation tests. So one
implementation minted them and a second verifies them, and this repository is the third — which is
the closest thing to independent corroboration available for the chain-validation path, where ISO's
Annex D gives us nothing at all (it publishes a document signer and no root above it).

What they exercise that nothing else here does:

- **A P-384 issuing authority signing a P-256 document signer**, with `ecdsa-with-SHA384`. Every
  chain this repository mints is P-256 throughout, so the case where the signature algorithm differs
  from the leaf's key type was previously untested.
- **A real 455-day document signer**, two days inside the 457-day ceiling, issued by somebody else.

Neither carries a private key, so nothing here can sign; they are verification material only.
