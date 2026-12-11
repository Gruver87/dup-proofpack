# Glama MCP listing

ProofPack exposes an MCP stdio server (`proofpack mcp`) for agents.

## Repo files Glama expects

| File | Role |
|------|------|
| [`glama.json`](../glama.json) | Maintainers (`Gruver87`) — claim ownership |
| [`Dockerfile`](../Dockerfile) | Container that starts MCP with no secrets |
| `LICENSE` (MIT) | Recognized license |
| README | Describes MCP tools |

## Submit / claim (operator)

1. Sign in at https://glama.ai with GitHub (`Gruver87`).
2. https://glama.ai/mcp/servers → **Add MCP Server**
3. Repo: `https://github.com/Gruver87/dup-proofpack`
4. Display name: `DUP ProofPack`
5. Short description: `Fail-closed content seal MCP — RAS, scorecard, policy gate. Not C2PA. Not PASS.`
6. After index: open listing → **Claim ownership** (personal repo + `glama.json`).

Expected listing URL once indexed:

https://glama.ai/mcp/servers/Gruver87/dup-proofpack

## Local Docker smoke

```powershell
cd D:\DUP_Projects\dup-proofpack
docker build -t dup-proofpack-mcp .
# initialize smoke (one JSON-RPC line):
'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}' `
  | docker run --rm -i dup-proofpack-mcp
```

## TDQS (tool definitions)

Glama **TDQS** scores `tools/list` quality (purpose, when/when-not, annotations,
per-param descriptions, outputSchema) — not runtime correctness and not PASS.

After shipping schema improvements: pin the new commit SHA on the Glama build,
rebuild, wait for rescan. Discoverability % is a separate metric.

## Honesty

Glama score / badges ≠ PASS ≠ soak. Do not claim a Glama grade until a fresh scan is on the listing.
