# Presenter bridge (sibling — not a merge)

**DUP Presenter** (`Gruver87/dup-presenter`) renders decks → MP4 + Media QA.  
**DUP ProofPack** (this repo) seals bytes and maps residual lies.

They stay **two products / two MCP servers**. ProofPack does **not** gate Presenter CI,
does **not** override Media QA, and never turns a sealed trailer into PASS / authentic.

## Correct agent pattern (Cursor)

Enable both MCP servers side by side (see [`examples/cursor-mcp.dup-labs.example.json`](../examples/cursor-mcp.dup-labs.example.json)):

1. Presenter MCP: draft / render / `run_media_qa` / `build_publish_pack`.
2. After artifacts exist under Presenter `out/`: ProofPack MCP
   `proofpack_seal` (with `confirm_write: true`) on the MP4 and/or `_qa.json` /
   deck JSON, then `proofpack_scorecard` / `proofpack_redteam`.
3. Speak the hole map in the pitch — not “video verified authentic”.

Optional CLI from a Presenter checkout (soft dependency):

```powershell
python scripts/seal_render_with_proofpack.py --slug dup-proofpack-pitch-en
```

## What seal proves / does not

| After seal | Honest claim |
|------------|--------------|
| Hash match | These bytes are unchanged since seal |
| Media QA JSON sealed | That report file’s bytes are frozen — not that QA is eternal truth |
| Scorecard residuals | Clock / unsigned / no OTS / marketing claims still attackable |

## Operator policy (lab)

Minimal contract for sealed render artifacts:

[`examples/operator_policy.presenter_render.json`](../examples/operator_policy.presenter_render.json)

`contract_met` ≠ PASS. Media QA `hard_fails=0` ≠ ProofPack readiness.

## Refuse

- Merging MCP tool lists into one server.
- Auto-fail Presenter renders because ProofPack residuals exist (residuals are expected).
- Mixing Presenter Media QA PASS language into ProofPack scorecard.
