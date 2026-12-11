# Fail-closed Rail Scorecard

Operator map of residual lies after any combination of ProofPack rails.

Peers (C2PA Inspect, `gh attestation verify`, SLSA verifiers) sell **valid**.
ProofPack scorecard sells the **hole map**: every rail as
`satisfied | contradicted | unavailable` plus `still_attackable[]`.

## CLI

```text
proofpack scorecard PACK [--json] [--write] [-o scorecard.json]
  [--content PATH] [--mode offline|online] [--tip-quorum N]
  [--witness-threshold M] [--witness-allowlist FILE]
  [--release-artifact WHEEL_OR_SDIST]
```

- Default: human-readable text on stdout (not a green badge).
- `--json`: emit `scorecard.json` schema to stdout.
- `--write` / `-o`: persist `scorecard.json` (default path: `PACK/scorecard.json`).
- `--release-artifact`: optional Release Honesty OIDC check via `gh attestation verify`
  (tool-distribution rail — separate from pack seal).

## Schema (`proofpack.rail_scorecard.v1`)

Includes:

- `rails` — triad status per rail (bytes, manifest_hash, merkle, signature, witness,
  ots, dup_tip, registry, rfc3161_tsa, rekor, dup_commit, attack_surface,
  release_honesty, key_status, lineage)
- `rail_counts` — counts of satisfied / contradicted / unavailable
- `temporal_discord` — first-class list from `rail_matrix.discord`
- `lineage_audit` — hop walk when lineage rail is evaluated
- `still_attackable` + `residual_count` + `attack_surface_sha256`
- `proves` / `does_not_prove` / `trust_assumptions`

Related: [`POLICY_GATE.md`](POLICY_GATE.md) (`proofpack require`), [`KEY_LIFECYCLE.md`](KEY_LIFECYCLE.md),
[`LINEAGE.md`](LINEAGE.md).

## Forbidden fields (hard refuse)

Never emitted (and refused if ever present in construction):

`pass`, `ready`, `score`, `score_percent`, `grade`, `authentic`, `mainnet_ready`, `soak_pass`

We do **not** give a green score — we give a map of holes.

## Honesty

- Scorecard ≠ PASS ≠ authentic ≠ SLSA ≠ L1 readiness ≠ authorship.
- `unavailable != satisfied`.
- Green local bytes still leave RAS residuals.
- Do not mix scorecard language with Presenter / Radar / pin soak claims.

See also: [`PEERS.md`](PEERS.md), [`RELEASE_HONESTY.md`](RELEASE_HONESTY.md).
