# Project completion gate — ProofPack

**Verdict:** product stack for presentation is **complete** as of v0.9.5.  
This is **not** a claim of PASS, mainnet, security audit, or 48h soak.

## Done (on disk / GitHub)

- [x] Core seal / verify / RAS / triad / hybrid profile
- [x] Optional rails: OTS, TSA, Rekor, dup-commit + L1 ladder honesty
- [x] Release Honesty OIDC on `v*` tags
- [x] Rail Scorecard + Policy Gate + key lifecycle + lineage
- [x] MCP + dashboard APIs including scorecard/require
- [x] Adversarial corpus + self-evidence unit packs
- [x] Discoverability (topics, CITATION, SECURITY, README hero)
- [x] Presentation one-pager + demo script + Presenter decks EN/RU
- [x] CI green on master; Release Honesty verified for `v0.9.0` wheel (exit 0)

## Explicitly out of scope (do not sell as missing USP)

- C2PA embed / SLSA Build provenance theatre
- Offline Rekor trusted-root for every shard format
- ~~PyPI publish~~ → Trusted Publishing in `release.yml` (operator must register publisher on pypi.org once — [`PYPI.md`](PYPI.md))
- Rust rewrite
- 48h soak / pin evidence / Presenter-Radar mix claims

## Operator checklist before a live pitch

1. Open [`PRESENTATION.md`](PRESENTATION.md) + run [`DEMO_SCRIPT.md`](DEMO_SCRIPT.md) once offline.
2. Confirm latest CI: Actions → CI → success.
3. Optional: render Presenter decks `dup-proofpack-pitch-en` / `-ru`.
4. Never say “soaked” or “mainnet ready” without a sealed pack that proves it.
