# Self-evidence (fail-closed)

ProofPack must not claim live mesh / FreeTSA / Rekor success in CHANGELOG without
either (a) a sealed pack here, or (b) an explicit **unavailable** note.

## What lives here

| Artifact | Proves | Does not prove |
|----------|--------|----------------|
| `unit_corpus_*.proofpack` | Listed unit/adversarial tests were run and their stdout sealed | Live mesh, FreeTSA, Rekor, soak, PASS |
| `presentation_complete_*.proofpack` | Presentation docs + dashboard gate + pytest count recorded | Soak / mainnet / authorship |
| `release_honesty_v090_verify.json` | `gh attestation verify` exit code for v0.9.0 wheel | Pack seal / L1 / PASS |
| `scorecard.json` inside pack | Rail map at seal time | Green score |

## Harness

```powershell
python scripts/seal_self_evidence.py
```

Honesty claims written into the pack:

- `evidence_kind=unit_corpus`
- `live_mesh=unavailable`
- `live_freetsa=unavailable`
- `live_rekor=unavailable`
- `soak=not_claimed`

Re-run after meaningful test changes. Do not invent PASS.
