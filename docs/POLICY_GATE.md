# Operator Policy Gate

Scorecard maps holes. **Require** asks whether *your* required rails came back `satisfied`.

Peers sell `valid`. DUP sells: `contract_met` + `failed_rails[]` — never `pass` / `score` / `ready`.

## CLI

```text
proofpack require PACK --policy policy.json [--json]
```

Exit `0` when every `required_rails` entry is `satisfied`. Exit `1` when any is `unavailable` or `contradicted`. Exit `2` on refuse/load errors.

## Policy schema (`proofpack.operator_policy.v1`)

```json
{
  "schema": "proofpack.operator_policy.v1",
  "required_rails": ["bytes", "signature", "ots"],
  "note": "Operator contract — unmet rails are holes, not a grade."
}
```

Known rails: `bytes`, `manifest_hash`, `merkle`, `signature`, `witness`, `ots`, `dup_tip`, `registry`, `rfc3161_tsa`, `rekor`, `dup_commit`, `attack_surface`, `release_honesty`, `key_status`, `lineage`.

Forbidden in policy files: `pass`, `ready`, `score`, `score_percent`, `grade`, `authentic`, …

Example: [`examples/operator_policy.bytes.json`](../examples/operator_policy.bytes.json).

## Honesty

- `contract_met=true` ≠ PASS ≠ authentic ≠ SLSA ≠ L1 readiness.
- `unavailable != satisfied`.
- Do not mix with Presenter / Radar / pin soak claims.

See [`SCORECARD.md`](SCORECARD.md), [`PEERS.md`](PEERS.md).
