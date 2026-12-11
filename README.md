# DUP ProofPack

**Local fail-closed content seal** — SHA-256 + honest claims.  
Not C2PA. Not “authentic” / “human-made”. No API keys. No cloud.

[DUP Labs](https://github.com/Gruver87) · MIT · v0.1.0  
Repo: https://github.com/Gruver87/dup-proofpack

Roomba cleans disk junk. **ProofPack** records *what was on disk when you sealed it*.

## Status vocabulary (fail-closed)

| Status | Meaning |
|--------|---------|
| `sealed` | Content hash recorded at `sealed_at` |
| `incomplete` | Pack missing required digest |
| `refused` | Seal rejected (missing/unsafe path) |

Verify verdicts: `ok` | `mismatch` | `missing`.  
`claims[]` / `steps[]` = **self-assertions**, not authorship proof.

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
proofpack seal PATH --dry-run
proofpack verify PATH.proofpack
proofpack show PATH.proofpack --json
proofpack dashboard   # :8799 localhost
proofpack mcp         # dry-run / read tools only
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

Tools: `proofpack_hash`, `proofpack_verify`, `proofpack_seal_dry_run` (never writes).

## License

MIT — see `LICENSE`.
