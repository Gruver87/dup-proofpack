# DUP ProofPack

**Local fail-closed content seal** — SHA-256 + honest claims (+ optional local/witness Ed25519).  
Not C2PA. Not “authentic” / “human-made”. No API keys. No cloud.

[DUP Labs](https://github.com/Gruver87) · MIT · v0.3.0  
Repo: https://github.com/Gruver87/dup-proofpack

## Status & evidence (fail-closed)

| Field | Values |
|--------|--------|
| `status` | `sealed` \| `incomplete` \| `refused` |
| `evidence_class` | `hash_only` \| `signed_local` \| `signed_witness` |
| bytes | `ok` \| `mismatch` \| `missing` |

Every verify/share includes **`proves`**, **`does_not_prove`**, and hardcoded **`trust_assumptions`**.  
Dishonest claim words (`PASS`, `authentic`, `human-made`, …) are **refused**.  
`capture=complete` without `--close` → `incomplete` + verify fails integrity.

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
proofpack seal PATH --embed --sign --witness-key-dir D:\keys\witness --prev OLD.proofpack
proofpack seal PATH --prompt "..." --response "..." --session-id s1 --model local
proofpack close PACK --sign
proofpack verify PACK --json
proofpack diff A.proofpack B.proofpack
proofpack watch PACK --once
proofpack journal --verify
proofpack policy --claim "x=PASS"   # refuses
proofpack share PACK --format md
proofpack keygen --key-dir .\keys
proofpack witness PACK --key-dir .\witness-keys
```

## MCP

`proofpack_hash`, `proofpack_verify`, `proofpack_diff`, `proofpack_journal_verify`,  
`proofpack_policy_check`, `proofpack_seal_dry_run`,  
`proofpack_seal` (**`confirm_write: true` required**).

## What this is not

C2PA · AI detection · cloud attestation · OpenTimestamps-as-core · Presenter/L1/Radar mix-in.

## License

MIT — see `LICENSE`.
