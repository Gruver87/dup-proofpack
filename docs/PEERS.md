# Peers vs DUP ProofPack — what we borrow (mechanics only)

Honesty rule: take **verification mechanics**, refuse **marketing claims**
(`authentic`, `human-made`, PASS, SLSA-as-trust-theatre).

| Peer | What it is good at | What it does *not* prove | What ProofPack takes |
|------|--------------------|---------------------------|----------------------|
| **C2PA / CAWG** | Media manifests, claim-generator + optional identity assertion | Copyright, truth, “not AI”, legal attribution | Nothing of the identity theatre. We keep **claim ≠ proof** and RAS instead of identity badges |
| **OpenTimestamps** | Trust-minimized “existed by Bitcoin time T” | Authorship, content truth, earliest existence | Already: `--anchor-ots`, hybrid require submit |
| **RFC 3161 TSA** | Precise wall-clock from a named authority | Anything if TSA key/chain ages out or lies | **Strategy only for now:** dual rails that *fail differently* (OTS + tip + registry). Optional TSA later as third rail with honest trust_assumptions |
| **Sigstore / Rekor** | Public transparency log + **offline inclusion proofs** | Delivery of attestation (missing evidence ≠ valid) | **Registry inclusion** (`registry_inclusion.json`) — local Merkle inclusion + checkpoint, Rekor-shaped, machine-local |
| **in-toto / SLSA** | Statement envelope + subject digest + predicate types; verify fail-closed | “Builder good” without policy roots of trust | **`export-intoto`** honesty predicate (not SLSA Build level) |
| **Attestation verifiers** | Triad: satisfied / contradicted / **unavailable** | Collapsing missing into “ok when absent” | **`evidence_triad`** on every verify |
| **Witness quorum nets** | m-of-n distinct Ed25519 keys over a digest | Byzantine consensus / anonymity | **`--witness-threshold` + `--witness-allowlist`** (Sybil-resistant count) |
| **minisign / GPG** | Detached signatures | Set completeness, filenames, time | Hash + merkle + anti-rewrite; signatures optional |

## Our differentiators (keep)

1. **Residual Attack Surface** — green verify still emits `still_attackable[]`
2. **Honesty ladder** — `proves` / `does_not_prove` / `trust_assumptions`
3. **Hybrid fail-closed** — OTS + DUP tip 2-of-3 or abort pack
4. **Local anti-backdate registry** + inclusion proof
5. **Evidence triad** — never treat unavailable as satisfied

## Optional rails landed in v0.8 (still not required for local/hybrid)

- **RFC 3161 TSA** — `proofpack anchor-tsa` / `--anchor-tsa` (`PROOFPACK_TSA_URL`, default FreeTSA). Trust = TSA key/chain; fails differently from OTS. OpenSSL verify when available.
- **Public Rekor** — `proofpack anchor-rekor` / `--anchor-rekor`. Dedicated **ECDSA P-256** key (not Ed25519 seal key). Never required for local.
- **DUP commit client** — `proofpack dup-commit` / `--dup-commit` + `PROOFPACK_DUP_COMMIT_URL`. Stores submission receipt only — **on-chain/mesh inclusion is L1 work**, not rewritten into ProofPack (and not a Rust rewrite of the seal tool).

## Still not in ProofPack (correct boundary)

- Full Sigstore trusted-root offline inclusion verifier against every Rekor shard format
- L1 consensus commit of `commitment.bin` inside `dup-protocol` itself
- Rewriting ProofPack core to Rust (orchestration stays Python; L1 hot path stays where it is)
