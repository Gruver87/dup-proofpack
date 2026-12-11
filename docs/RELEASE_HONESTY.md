# DUP Release Honesty (exclusive)

Industry peers ship **SLSA Build provenance** and market it as supply-chain trust.

DUP ProofPack uses the **same physical rail** (GitHub Actions OIDC → Sigstore
keyless → GitHub Attestations API / Rekor) with the **opposite claim surface**:

| | Peers (typical) | DUP ProofPack |
|--|-----------------|---------------|
| Predicate | `https://slsa.dev/provenance/v1` | `https://github.com/Gruver87/dup-proofpack/predicate/release-honesty/v1` |
| Tone | “builder good / SLSA L2–L3” | `proves` / `does_not_prove` / `still_attackable` |
| Scope | Often implies trust in the release | Binds **digests ↔ workflow identity** only |
| Verify | `gh attestation verify` (default SLSA) | Same CLI **+** `--predicate-type` + pinned `--signer-workflow` |

## What a green verify proves

- The wheel/sdist digest was attested in a GitHub Actions run for `Gruver87/dup-proofpack`
- The Sigstore certificate identity is the pinned release workflow
- The attestation is publicly fetchable (public-good Sigstore for public repos)

## What it does **not** prove

- SLSA Build level (we refuse SLSA-as-trust-theatre)
- Authorship / authentic / human-made / PASS / soak
- Content truth of any sealed ProofPack produced with the tool
- L1 inclusion / `confirmed_depth` / `finalized` / `quorum_live`
- OTS / TSA / Rekor **pack** anchors (separate optional rails)

## Verify

```bash
gh attestation verify path/to/dup_proofpack-*.whl \
  --repo Gruver87/dup-proofpack \
  --signer-workflow Gruver87/dup-proofpack/.github/workflows/release.yml \
  --predicate-type https://github.com/Gruver87/dup-proofpack/predicate/release-honesty/v1
```

Hint generator (no network):

```bash
proofpack release-honesty --hint path/to/artifact.whl
```

## CI

Tag `v*` → `.github/workflows/release.yml` builds sdist+wheel, writes the honesty
predicate, calls `actions/attest@v2` (custom predicate — **not**
`attest-build-provenance`), publishes to **PyPI** via Trusted Publishing (OIDC),
then uploads assets + honesty JSON to the GitHub Release.

PyPI setup + honesty limits: [`PYPI.md`](PYPI.md).  
`pip install` alone is **not** attestation verify.

## Layer map (do not collapse)

```
Release Honesty (this doc)  →  tool distribution digests ↔ GitHub OIDC
Pack seal / RAS             →  local content integrity + honesty ladder
OTS / TSA / Rekor pack      →  optional temporal / transparency rails
L1 dup-commit ladder        →  mempool → included → confirmed_depth → finalized
```
