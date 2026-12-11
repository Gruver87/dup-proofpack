# DUP ProofPack — presentation one-pager

**Status:** presentation-ready product brief (v0.9.1).  
**Not** PASS · **not** 48h soak · **not** public mainnet · **not** C2PA.

Tagline: **Peers sell valid. DUP sells the hole map.**

## One sentence

DUP ProofPack is a fail-closed content-integrity toolkit: seal bytes, emit residual attack surface after green verify, score rails without inventing a green score, and optionally bind time / L1 tip / Release Honesty — without identity theatre.

## Story arc (7 beats)

1. **Problem** — Provenance tools paint “valid” while missing evidence collapses into OK; C2PA academia shows soft timestamps + revocation lag.
2. **Refusal** — We refuse authentic / PASS / SLSA theatre / AI-made claims.
3. **Seal** — SHA-256 pack + honesty ladder (`proves` / `does_not_prove`).
4. **RAS** — After green integrity, still emit `still_attackable[]`.
5. **Scorecard + Policy Gate** — Map of holes; operator contract `contract_met` ≠ PASS.
6. **Cross-layer** — Optional OTS/TSA/Rekor + DUP L1 ladder to honest `finalized` + Release Honesty on wheels.
7. **Ask** — Review / partnership on honesty stack — not “token tomorrow”.

## Live demo (3 minutes)

See [`DEMO_SCRIPT.md`](DEMO_SCRIPT.md).

## Evidence on disk

| Artifact | Proves | Does not prove |
|----------|--------|----------------|
| GitHub tag `v0.9.0` / `v0.9.1` + Release Honesty | Wheel digest ↔ OIDC workflow | Pack seal / L1 / PASS |
| `evidence/unit_corpus_*.proofpack` | Listed unit tests ran | Live mesh / FreeTSA / soak |
| CI green on master | Pytest matrix | Soak |

## Presenter decks

| Deck | Repo path |
|------|-----------|
| EN pitch | `dup-presenter/decks/dup-proofpack-pitch-en.json` |
| RU pitch | `dup-presenter/decks/dup-proofpack-pitch-ru.json` |

Render (in Presenter repo): follow `docs/GETTING_STARTED.md` / deck_doctor for those slugs.

## Links

- https://github.com/Gruver87/dup-proofpack  
- https://github.com/Gruver87/dup-proofpack/releases/tag/v0.9.0  
- Peers map: [`PEERS.md`](PEERS.md)  
- Completion gate: [`PROJECT_COMPLETE.md`](PROJECT_COMPLETE.md)
