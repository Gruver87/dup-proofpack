# DUP ProofPack

**Local fail-closed content seal** — SHA-256 + honest claims (+ optional local/witness Ed25519).  
**Anti-backdate:** local seal registry (DUP tip-safety style) + optional OpenTimestamps + optional DUP `/status` tip bind.  
Not C2PA. Not “authentic” / “human-made”. `sealed_at` is a **clock claim** only.

[DUP Labs](https://github.com/Gruver87) · MIT · v0.4.0  
Repo: https://github.com/Gruver87/dup-proofpack

## Status & evidence (fail-closed)

| Field | Values |
|--------|--------|
| `status` | `sealed` \| `incomplete` \| `refused` |
| `evidence_class` | `hash_only` \| `signed_local` \| `signed_witness` |
| `temporal_status` | `unanchored` \| `pending` \| `anchored` |
| bytes | `ok` \| `mismatch` \| `missing` |

Every verify/share includes **`proves`**, **`does_not_prove`**, and hardcoded **`trust_assumptions`**.  
Dishonest claim words (`PASS`, `authentic`, `human-made`, …) are **refused**.  
`capture=complete` without `--close` → `incomplete` + verify fails integrity.  
Existing pack overwrite is **refused** (anti-rewrite) unless `--allow-replace`.

### Anti-backdate stack (borrowed honesty from DUP tip/WS)

1. **Immutable pack** — cannot silently overwrite `manifest.json`  
2. **Local registry** — same `content_sha256` cannot claim an earlier `sealed_at` without `--prev` lineage  
3. **OpenTimestamps** — `proofpack anchor PACK` / `--anchor-ots` (optional `[anchor]` extra)  
4. **DUP tip bind** — `--bind-dup-tip` observes mesh `/status` (ports 18180–18182 or `PROOFPACK_DUP_TIP_URL`)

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
proofpack seal PATH --embed --sign --bind-dup-tip --anchor-ots
proofpack seal PATH --prev OLD.proofpack   # lineage for re-seal
proofpack anchor PACK                      # OTS stamp commitment
proofpack anchor-upgrade PACK
proofpack registry --json
proofpack verify PACK --json               # includes temporal_status
proofpack diff A.proofpack B.proofpack
proofpack watch PACK --once
pip install 'dup-proofpack[anchor]'        # OpenTimestamps
```

## MCP

`proofpack_hash`, `proofpack_verify`, `proofpack_diff`, `proofpack_journal_verify`,  
`proofpack_policy_check`, `proofpack_seal_dry_run`,  
`proofpack_seal` (**`confirm_write: true` required**).

## What this is not

C2PA · AI detection · cloud attestation · OpenTimestamps-as-core · Presenter/L1/Radar mix-in.

## License

MIT — see `LICENSE`.
