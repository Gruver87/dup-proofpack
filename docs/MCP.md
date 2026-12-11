# MCP tools (agent quick-ref)

Stdio server: `proofpack mcp`  
PyPI one-shot: `uvx --from dup-proofpack proofpack mcp`  
Docker / Glama: [`GLAMA.md`](GLAMA.md)

`tools/list` carries full TDQS schemas (titles, annotations, param descriptions).
This page is the **one-line** map for humans — do not strip the live schemas.

| Tool | One-liner | Example arguments |
|------|-----------|-------------------|
| `proofpack_hash` | SHA-256 a local file (read-only) | `{"path":"./doc.txt"}` |
| `proofpack_verify` | Verify pack honesty ladder | `{"pack":"./doc.txt.proofpack","mode":"offline"}` |
| `proofpack_redteam` | Residual Attack Surface after verify | `{"pack":"./doc.txt.proofpack"}` |
| `proofpack_scorecard` | Rail hole map (no score) | `{"pack":"./doc.txt.proofpack"}` |
| `proofpack_require` | Operator policy gate (`contract_met`) | `{"pack":"…","policy":"./policy.json"}` |
| `proofpack_lineage` | Walk `prev_manifest_sha256` locally | `{"pack":"./doc.txt.proofpack"}` |
| `proofpack_diff` | Compare two packs | `{"pack_a":"…","pack_b":"…"}` |
| `proofpack_journal_verify` | Local journal chain integrity | `{}` |
| `proofpack_policy_check` | Refuse dishonest claim words | `{"claims":["kind=agent-output"]}` |
| `proofpack_seal_dry_run` | Preview seal (no disk write) | `{"path":"./doc.txt"}` |
| `proofpack_seal` | Write pack — needs `confirm_write: true` | `{"path":"./doc.txt","confirm_write":true}` |

## Honesty

- Seal write is refused unless `confirm_write` is exactly `true`.
- Scorecard / redteam never emit PASS / score_percent.
- Glama TDQS grade ≠ PASS ≠ soak.

## Platform

Core MCP path uses only the `cryptography` dependency (plus stdlib). Optional
OpenTimestamps stays behind `pip install 'dup-proofpack[anchor]'`. No PowerShell
or batch scripts are required to run the server.

## Sibling: DUP Presenter

Run **alongside** Presenter MCP — do not merge. After a render, seal artifacts
and show the hole map. See [`PRESENTER_BRIDGE.md`](PRESENTER_BRIDGE.md) and
`examples/cursor-mcp.dup-labs.example.json`.
