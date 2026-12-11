# DUP ProofPack

**Local fail-closed content seal** — SHA-256 + honest claims.  
Not C2PA. Not “human-made”. Not authenticity theatre. No API keys.

[DUP Labs](https://github.com/Gruver87) · MIT · v0.1.0  
Repo: https://github.com/Gruver87/dup-proofpack

Roomba cleans disk junk. **ProofPack seals traces** (hashes + self-statements). Separate product.

## Statuses (honest)

| Status | Meaning |
|--------|---------|
| `sealed` | Content hash recorded at seal time |
| `incomplete` | Not enough useful data |
| `refused` | Missing/unsafe path |

`claims[]` = user self-statements (`model=…`) — **claim**, not proof.  
`verify ok` = hash matches — **not** authentic / human-made.

## Простая установка (Windows)

1. Double-click **`install.bat`**
2. Desktop shortcut **ProofPack** → http://127.0.0.1:8799/

Or:

```bash
pip install -e ".[dev]"
proofpack doctor
proofpack-ui
```

## Commands

```bash
proofpack seal PATH --claim model=local --step "exported"
proofpack seal PATH --dry-run --json
proofpack verify PATH.proofpack
proofpack show PATH.proofpack
proofpack doctor
proofpack dashboard   # 127.0.0.1:8799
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
