# DUP ProofPack

**Local fail-closed content seal** — SHA-256 + honest claims (+ optional local/witness Ed25519).  
**Anti-backdate:** local seal registry (DUP tip-safety style) + optional OpenTimestamps + optional DUP `/status` tip bind.  
Not C2PA. Not “authentic” / “human-made”. `sealed_at` is a **clock claim** only.

[DUP Labs](https://github.com/Gruver87) · MIT · v0.9.0  
Repo: https://github.com/Gruver87/dup-proofpack

## Status & evidence (fail-closed)

| Field | Values |
|--------|--------|
| `status` | `sealed` \| `incomplete` \| `refused` |
| `evidence_class` | `hash_only` \| `signed_local` \| `signed_witness` |
| `temporal_status` | `unanchored` \| `pending` \| `anchored` |
| bytes | `ok` \| `mismatch` \| `missing` |

Every verify/share includes **`proves`**, **`does_not_prove`**, and hardcoded **`trust_assumptions`**.  
**Residual Attack Surface (фишка):** after green integrity, verify still emits deterministic **`still_attackable[]`** + **`rail_matrix`**. Snapshot: `attack_surface.json` (verify always recomputes).  
**Evidence triad:** each rail is `satisfied` | `contradicted` | `unavailable` (missing != green).  
**Registry inclusion:** Rekor-shaped Merkle proof in `registry_inclusion.json` (local log only).  
**Witness quorum:** `verify --witness-threshold N --witness-allowlist KEYS`.  
**in-toto export:** `export-intoto` → honesty predicate (not SLSA).  
**Release Honesty (exclusive):** tag `v*` → GitHub OIDC attest with
`predicate/release-honesty/v1` (same Sigstore rail as peers, **opposite** claim
surface — `does_not_prove` includes SLSA/PASS/L1). Verify:
[`docs/RELEASE_HONESTY.md`](docs/RELEASE_HONESTY.md). Peer map: [`docs/PEERS.md`](docs/PEERS.md).  
**Rail Scorecard / Policy Gate / Key lifecycle / Lineage:** map of holes, operator
contract (`require`), local burn/rotate notices, `--prev` walk — never a green score.
Docs: [`SCORECARD.md`](docs/SCORECARD.md), [`POLICY_GATE.md`](docs/POLICY_GATE.md),
[`KEY_LIFECYCLE.md`](docs/KEY_LIFECYCLE.md), [`LINEAGE.md`](docs/LINEAGE.md).  
Dishonest claim words (`PASS`, `authentic`, `human-made`, …) are **refused**.  
`capture=complete` without `--close` → `incomplete` + verify fails integrity.  
Existing pack overwrite is **refused** (anti-rewrite) unless `--allow-replace`.

### Profiles

| Profile | External | Behavior |
|---------|----------|----------|
| `local` (default) | optional | seal works offline |
| `hybrid` | **required** | OTS submit + DUP tip **2-of-3**; network fail → pack aborted (not green) |

### Anti-backdate stack (DUP tip/WS honesty + external)

1. **Immutable pack** — refuse overwrite without `--allow-replace`  
2. **Local registry** — backdated `sealed_at` without `--prev` → REFUSE  
3. **OpenTimestamps** — calendars + receipts in `temporal.json`  
4. **DUP tip 2-of-3** — mesh `:18180–18182` or `PROOFPACK_DUP_TIP_URL`  
5. **Verify `--mode online`** — live OTS inspect + tip quorum re-check

## Install (Windows)

1. `install.bat` → desktop shortcut → http://127.0.0.1:8799/  
2. Optional: `scripts/install_context_menu.ps1` (Explorer → Seal with ProofPack)

```bash
pip install -e ".[dev]"
proofpack doctor
```

## CLI highlights

```bash
proofpack seal PATH --claim model=local --gap LOG_DROP=missing-tool --close
proofpack seal PATH --profile hybrid       # OTS + tip 2-of-3 required
proofpack seal PATH --embed --sign --bind-dup-tip --anchor-ots
proofpack verify PACK --mode offline --json
proofpack verify PACK --mode online --json # live external re-check
proofpack redteam PACK                     # still_attackable + rail discord
proofpack export-intoto PACK               # honesty predicate Statement
proofpack release-honesty dist             # CI: Release Honesty predicate for wheel/sdist
proofpack release-honesty --hint ARTIFACT  # print gh attestation verify (OIDC, not SLSA)
proofpack scorecard PACK --json            # Rail Scorecard: triad + RAS (no pass/score)
proofpack require PACK --policy policy.json  # Operator contract (not PASS)
proofpack lineage PACK                     # Walk --prev chain (local index)
proofpack key-burn / key-rotate / key-status
proofpack verify PACK --witness-threshold 2 --witness-allowlist keys.json
proofpack anchor PACK                      # OpenTimestamps
proofpack anchor-tsa PACK                  # optional RFC 3161 (TSA trust root)
proofpack anchor-rekor PACK                # optional public Rekor (ECDSA key)
proofpack dup-commit PACK                  # tip-bound L1 observation (default :18180/proofpack/commit)
proofpack dup-commit PACK --enqueue-tx     # + mempool_pending tx_ref (JWT + feature_proofpack_tx)
proofpack dup-commit-upgrade PACK          # included|confirmed_depth|finalized (finalized only if L1 quorum_live)
proofpack registry --json
pip install 'dup-proofpack[anchor]'        # OpenTimestamps
# Live mesh e2e (observation only — not finality):
#   .\scripts\e2e_dup_commit_mesh.ps1
# Optional live FreeTSA + public Rekor (refuse is honest; not CI-required):
#   .\scripts\smoke_optional_rails.ps1
#   .\scripts\smoke_optional_rails.ps1 -RequireLive
```

## MCP

`proofpack_hash`, `proofpack_verify`, `proofpack_redteam`, `proofpack_diff`,  
`proofpack_journal_verify`, `proofpack_policy_check`, `proofpack_seal_dry_run`,  
`proofpack_seal` (**`confirm_write: true` required**), `proofpack_scorecard`,  
`proofpack_require`, `proofpack_lineage`.

## What this is not

C2PA · AI detection · SLSA-as-trust-theatre · OpenTimestamps-as-core · Presenter/L1/Radar mix-in.  
(Release Honesty = GitHub OIDC digest bind for tool wheels only — see docs/RELEASE_HONESTY.md.)

## License

MIT — see `LICENSE`.
