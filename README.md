# DUP ProofPack

**Local fail-closed content seal** — SHA-256 + honest claims (+ optional local Ed25519).  
Not C2PA. Not “authentic” / “human-made”. No API keys. No cloud.

[DUP Labs](https://github.com/Gruver87) · MIT · v0.2.0  
Repo: https://github.com/Gruver87/dup-proofpack

Roomba cleans disk junk. **ProofPack** records *what was on disk when you sealed it*.

## Status vocabulary (fail-closed)

| Status | Meaning |
|--------|---------|
| `sealed` | Content hash recorded at `sealed_at` |
| `incomplete` | Pack missing required digest |
| `refused` | Seal rejected (missing/unsafe path) |

Verify ladder: `bytes` (`ok` \| `mismatch` \| `missing`) + optional `signature` (`unsigned` \| `valid` \| `invalid`).  
Report always includes **`proves`** / **`does_not_prove`**.  
`claims[]` / `steps[]` = **self-assertions**, not authorship proof.  
`manifest_sha256` covers the canonical manifest body (excludes itself + signature).

## Простая установка (Windows)

1. Double-click **`install.bat`**
2. Desktop shortcut **ProofPack** → http://127.0.0.1:8799/

## Install (pip)

```bash
pip install -e ".[dev]"
proofpack doctor
proofpack-ui
```

## CLI

```bash
proofpack seal PATH --claim model=local --step "rendered offline"
proofpack seal PATH --embed --sign --zip
proofpack seal PATH --preset agent
proofpack seal --stdin --name transcript.txt -o out.proofpack --preset transcript
proofpack seal a.txt b.txt -o batch.proofpack --embed
proofpack seal --dir ./shots --glob "*.png" -o shots.proofpack
proofpack verify PATH.proofpack --json
proofpack share PATH.proofpack --format md
proofpack zip PATH.proofpack
proofpack keygen
proofpack show PATH.proofpack
proofpack dashboard   # :8799 localhost
proofpack mcp
```

## MCP

```json
{
  "mcpServers": {
    "proofpack": {
      "command": "proofpack",
      "args": ["mcp"]
    }
  }
}
```

Tools: `proofpack_hash`, `proofpack_verify`, `proofpack_seal_dry_run`,  
`proofpack_seal` (**requires `confirm_write: true`**).

## What this is not

- Not Adobe Content Credentials / C2PA  
- Not AI detection  
- Not cloud attestation or blockchain anchors (OpenTimestamps stays out of core)  
- Not mixed with Presenter / L1 / Radar / Roomba packages

## License

MIT — see `LICENSE`.
