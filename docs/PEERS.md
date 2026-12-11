# Peers vs DUP ProofPack — what we borrow (mechanics only)

Honesty rule: take **verification mechanics**, refuse **marketing claims**
(`authentic`, `human-made`, PASS, SLSA-as-trust-theatre).

| Peer | What it is good at | What it does *not* prove | What ProofPack takes |
|------|--------------------|---------------------------|----------------------|
| **C2PA / CAWG** | Media manifests, claim-generator + optional identity assertion | Copyright, truth, "not AI", legal attribution | Nothing of the identity theatre. We keep **claim != proof** and RAS instead of identity badges |
| **OpenTimestamps** | Trust-minimized "existed by Bitcoin time T" | Authorship, content truth, earliest existence | Already: `--anchor-ots`, hybrid require submit |
| **RFC 3161 TSA** | Precise wall-clock from a named authority | Anything if TSA key/chain ages out or lies | **Landed v0.8 (optional):** `anchor-tsa` / `--anchor-tsa` (default FreeTSA). Third rail that fails differently from OTS; trust = TSA key/chain. Never required for local/hybrid |
| **Sigstore / Rekor** | Public transparency log + **offline inclusion proofs** | Delivery of attestation (missing evidence != valid) | **Local:** `registry_inclusion.json` (Rekor-shaped, machine-local). **Optional public:** `anchor-rekor` ECDSA P-256 → Rekor **v1** on `rekor.sigstore.dev` (v2 only if URL has `/api/v2/`). Full trusted-root offline inclusion still deferred |
| **in-toto / SLSA** | Statement envelope + subject digest + predicate types; verify fail-closed | “Builder good” without policy roots of trust | **`export-intoto`** honesty predicate (not SLSA Build level) |
| **GitHub Artifact Attestations / Cosign keyless** | OIDC short-lived cert + Rekor; `gh attestation verify` | SLSA marketing, “release is safe”, authorship | **Exclusive:** Release Honesty predicate (`release-honesty/v1`) on wheel/sdist — same rail, opposite claim surface. See [`RELEASE_HONESTY.md`](RELEASE_HONESTY.md). **Not** on every sealed pack |
| **Attestation verifiers** | Triad: satisfied / contradicted / **unavailable** | Collapsing missing into “ok when absent” | **`evidence_triad`** on every verify |
| **Witness quorum nets** | m-of-n distinct Ed25519 keys over a digest | Byzantine consensus / anonymity | **`--witness-threshold` + `--witness-allowlist`** (Sybil-resistant count) |
| **minisign / GPG** | Detached signatures | Set completeness, filenames, time | Hash + merkle + anti-rewrite; signatures optional |

## Our differentiators (keep)

1. **Residual Attack Surface** — green verify still emits `still_attackable[]`
2. **Honesty ladder** — `proves` / `does_not_prove` / `trust_assumptions`
3. **Hybrid fail-closed** — OTS + DUP tip 2-of-3 or abort pack
4. **Local anti-backdate registry** + inclusion proof
5. **Evidence triad** — never treat unavailable as satisfied
6. **Release Honesty** — GitHub OIDC attest with `does_not_prove[]` (refuse SLSA theatre)
7. **Fail-closed Rail Scorecard** — one operator artifact mapping all rails + RAS;
   we do **not** give a green score — we give a map of holes. See [`SCORECARD.md`](SCORECARD.md)
8. **Operator Policy Gate** — required rails contract (`require`) without PASS/score.
   See [`POLICY_GATE.md`](POLICY_GATE.md)
9. **Key lifecycle notices** — local burn/rotate rail (answer to C2PA revocation lag
   without trust-list theatre). See [`KEY_LIFECYCLE.md`](KEY_LIFECYCLE.md)
10. **Lineage audit** — walk `--prev` chain as triad. See [`LINEAGE.md`](LINEAGE.md)

## Optional rails landed in v0.8 (still not required for local/hybrid)

- **RFC 3161 TSA** — `proofpack anchor-tsa` / `--anchor-tsa` (`PROOFPACK_TSA_URL`, default FreeTSA). Trust = TSA key/chain; fails differently from OTS. OpenSSL verify when available.
- **Public Rekor** — `proofpack anchor-rekor` / `--anchor-rekor`. Dedicated **ECDSA P-256** key (not Ed25519 seal key). Never required for local.
- **DUP commit client** — `proofpack dup-commit` / `--dup-commit`; default `http://127.0.0.1:18180/proofpack/commit`. Receipt + optional mempool enqueue; `dup-commit-upgrade` for live inclusion (never invents finality).

## L1 experimental intake (2026-12)

Experimental node exposes tip-bound **observation** journal:

- `POST /proofpack/commit` — accept `proofpack.dup_commit_request.v1`
- `GET /proofpack/commit?commitment_sha256=…` — lookup
- `GET /proofpack/journal` — verify hash chain

Honesty: **not consensus inclusion / not finality**.

Optional L1 mempool path (Experimental, 2026-12): `enqueue_tx:true` + JWT + `feature_proofpack_tx` → operator-sponsored zero-value tx, `tx_ref_status=mempool_pending` only.

Live inclusion lookup (2026-12): ladder `mempool_pending` → `included` → `confirmed_depth` → `finalized`.  
`finalized` **only** when L1 `FinalityView.quorum_live` and height under finalized floor. Otherwise `finality: not_claimed`.

Experimental mesh (2026-12-11): ADR 0007-D prevote QC live — e2e `-RequireFinalized` observed `finalized`/`quorum_live`. Still ≠ PASS / ≠ 48h soak / ≠ authorship.

## Still deferred (correct boundary)

- Full Sigstore trusted-root offline inclusion verifier against every Rekor shard format
- Distinct signed Precommit wire (beyond interim prevote-QC) on Experimental
- Rewriting ProofPack core to Rust
- ~~PyPI publish~~ → landed in release workflow (Trusted Publishing); still distribution-only — see [`PYPI.md`](PYPI.md)
- C2PA embed / SLSA Build provenance theatre (deliberate refusal — conflicts with Release Honesty)
