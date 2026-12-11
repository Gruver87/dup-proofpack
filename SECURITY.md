# Security

## What ProofPack claims

Integrity of sealed **bytes** (and optional signatures / temporal rails) under stated
assumptions. Verify always emits `proves` / `does_not_prove` / `still_attackable[]`.

## What ProofPack does **not** claim

- Authorship, authenticity, “human-made”, or truth of content
- PASS / mainnet / soak / audit readiness from a green verify
- Global key revocation (lifecycle notices are **machine-local**)
- That missing evidence is “ok” — use the triad (`unavailable ≠ satisfied`)

## Reporting

Open a GitHub issue on https://github.com/Gruver87/dup-proofpack/issues  
Do not file “this pack says authentic” — that vocabulary is refused by design.

For compromised local signing keys: `proofpack key-burn` / `key-rotate`, then
publish the burn out-of-band if peers must learn.

## Supply chain (this repo’s releases)

Tag `v*` builds use **Release Honesty** OIDC attestations (not SLSA Build theatre).
Verify wheels with `gh attestation verify` — see [`docs/RELEASE_HONESTY.md`](docs/RELEASE_HONESTY.md).
