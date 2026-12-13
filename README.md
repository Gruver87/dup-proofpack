# DUP ProofPack

<p align="center">
  <a href="https://github.com/Gruver87/dup-proofpack">
    <img src="https://raw.githubusercontent.com/Gruver87/Gruver87/main/assets/card-dup-proofpack.png" alt="dup-proofpack — Cryptographic Seal & Residual Attack Surface" width="880" />
  </a>
</p>

[![CI](https://github.com/Gruver87/dup-proofpack/actions/workflows/ci.yml/badge.svg)](https://github.com/Gruver87/dup-proofpack/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Release](https://img.shields.io/github/v/release/Gruver87/dup-proofpack?include_prereleases)](https://github.com/Gruver87/dup-proofpack/releases)
[![PyPI](https://img.shields.io/pypi/v/dup-proofpack.svg)](https://pypi.org/project/dup-proofpack/)
[![DUP ProofPack MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/Gruver87/dup-proofpack/badges/score.svg)](https://glama.ai/mcp/servers/Gruver87/dup-proofpack)
[![DUP ProofPack MCP server – card on Glama](https://glama.ai/mcp/servers/Gruver87/dup-proofpack/badges/card.svg)](https://glama.ai/mcp/servers/Gruver87/dup-proofpack)
[![DUP ProofPack MCP on mcprush](https://mcprush.com/badge/dup-proofpack-mcp/score.svg)](https://mcprush.com/to/dup-proofpack-mcp?ref=badge)
[![DUP ProofPack — listed on Serverdex](https://serverdex.io/brand/badge.svg)](https://serverdex.io/server/io-github-gruver87-dup-proofpack?utm_source=badge)

**DUP ProofPack** is a cryptographic seal for files and AI-agent logs: it records
what was hashed and signed, and **honestly lists what an attacker can still claim**
after a green check. It refuses fake “all clear” grades.

> Not C2PA. Not “authentic”. Not PASS. Not SLSA theatre.

Repo: https://github.com/Gruver87/dup-proofpack · **v0.9.8**

### Cinema (Presenter)

[![Watch ProofPack cinema EN](https://raw.githubusercontent.com/Gruver87/dup-presenter/main/docs/media/dup-proofpack-cinema-en-thumb.jpg)](https://github.com/Gruver87/dup-presenter/releases/download/media-dup-proofpack-cinema/dup-proofpack-cinema-en.mp4)

Flagship trailer (EN/RU, 1080p, Media QA `hard_fails=0`) rendered by [`dup-presenter`](https://github.com/Gruver87/dup-presenter):  
[**`media-dup-proofpack-cinema`**](https://github.com/Gruver87/dup-presenter/releases/tag/media-dup-proofpack-cinema) · decks `dup-proofpack-cinema-en` / `-ru`.  

Longer Hole-Map cut (EN, `152.5 s`): [**`media-dup-proofpack-imax`**](https://github.com/Gruver87/dup-presenter/releases/tag/media-dup-proofpack-imax).  
**Honesty:** trailer ≠ PASS ≠ authentic ≠ soak. Optional seal after render: [`docs/PRESENTER_BRIDGE.md`](docs/PRESENTER_BRIDGE.md).

Sibling flight recorder for MCP agent runs: [`dup-blackbox`](https://github.com/Gruver87/dup-blackbox) (`blackbox proofpack` after local seal — soft dep, not MCP merge).

---

## Try it (3 commands)

```bash
pip install dup-proofpack
proofpack seal ./README.md --claim src=lab --close
proofpack verify ./README.md.proofpack
```

`verify` (without `--json`) prints a short plain-language summary: what the seal
protects, and which risks remain (for example local clock time). Use
`proofpack scorecard ./README.md.proofpack` for the full hole map, or
`proofpack export-html ./README.md.proofpack` for a browser page where a recipient
can drag the original file and check the SHA-256 — **hash only**, not full verify.

Optional: `uvx --from dup-proofpack proofpack mcp` · UI: `proofpack-ui` → http://127.0.0.1:8799/ · [`docs/CONSOLE.md`](docs/CONSOLE.md)

Honesty Console (localhost only). Observed integrity ≠ PASS. `ready` is always false.

| Русский | English |
|---------|---------|
| ![пульт RU](docs/console/console-ru.png) | ![console EN](docs/console/console-en.png) |

Wheel install is distribution only — see [`docs/PYPI.md`](docs/PYPI.md) /
[`docs/RELEASE_HONESTY.md`](docs/RELEASE_HONESTY.md).

---

## Why this exists

Most provenance tools answer: *“Is this attestation valid?”*  
ProofPack answers: *“What can an adversary still claim after green verify?”*

| Peer world | DUP ProofPack |
|------------|---------------|
| C2PA identity badges | **Refuse** — claim ≠ proof; residual risks instead |
| SLSA “builder good” | **Refuse** as trust theatre — honesty export + Release Honesty |
| `gh attestation verify` → valid | Same OIDC rail, **opposite** claim surface (`does_not_prove`) |
| Green score / grade | **Hard refuse** — Scorecard has no `pass` / `score_percent` |
| Missing evidence = ok | Triad: `unavailable ≠ satisfied` |

Author terms (RAS, triad, scorecard, …): [`docs/GLOSSARY.md`](docs/GLOSSARY.md).

---

## What you get

| Surface | Command / artifact | Honesty |
|---------|-------------------|---------|
| Seal | `proofpack seal` | bytes + claims; overwrite refused |
| Verify | `proofpack verify` | plain summary + `proves` / `does_not_prove` |
| Hole map | `proofpack scorecard` | rails + `still_attackable[]` — no score |
| Recipient HTML | `proofpack export-html` | browser SHA-256 vs seal — not signatures |
| Operator contract | `proofpack require --policy` | `contract_met` ≠ PASS |
| Key lifecycle | `key-burn` / `key-rotate` | local notices — not a CA CRL |
| Lineage | `proofpack lineage` | walk `--prev` (local index) |
| Release tool | `release-honesty` + tag `v*` | OIDC digest bind for wheel/sdist only |
| Agents | MCP tools | see [`docs/MCP.md`](docs/MCP.md) |
| Presenter sibling | optional seal after render | [`docs/PRESENTER_BRIDGE.md`](docs/PRESENTER_BRIDGE.md) — **two MCPs**, no merge |

Profiles: **`local`** (offline) · **`hybrid`** (OTS + DUP tip 2-of-3 or abort).

---

## Presentation

| Doc | Use |
|-----|-----|
| [`docs/PRESENTATION.md`](docs/PRESENTATION.md) | One-pager story arc |
| [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) | 3-minute live demo |
| [`docs/PROJECT_COMPLETE.md`](docs/PROJECT_COMPLETE.md) | Completion gate (honest) |
| Presenter EN/RU | `dup-presenter` decks `dup-proofpack-pitch-en` / `-ru` |

## Docs (start here)

| Doc | Topic |
|-----|--------|
| [`docs/GLOSSARY.md`](docs/GLOSSARY.md) | Plain terms for RAS / triad / rails |
| [`docs/MCP.md`](docs/MCP.md) | Agent tools quick-ref |
| [`docs/PRESENTER_BRIDGE.md`](docs/PRESENTER_BRIDGE.md) | Optional seal after Presenter render (sibling) |
| [`docs/PEERS.md`](docs/PEERS.md) | Us vs C2PA / Sigstore / SLSA / OTS |
| [`docs/SCORECARD.md`](docs/SCORECARD.md) | Rail Scorecard — map of holes |
| [`docs/POLICY_GATE.md`](docs/POLICY_GATE.md) | Operator Policy Gate |
| [`docs/KEY_LIFECYCLE.md`](docs/KEY_LIFECYCLE.md) | Burn / rotate |
| [`docs/LINEAGE.md`](docs/LINEAGE.md) | `--prev` chain audit |
| [`docs/RELEASE_HONESTY.md`](docs/RELEASE_HONESTY.md) | GitHub OIDC attest — not SLSA |
| [`docs/GLAMA.md`](docs/GLAMA.md) | MCP listing |
| [`evidence/README.md`](evidence/README.md) | Self-sealed unit corpus |

---

## CLI map

```bash
proofpack seal PATH --claim model=local --gap LOG_DROP=missing --close
proofpack seal PATH --profile hybrid          # OTS + tip 2-of-3 required
proofpack verify PACK                         # plain language + details
proofpack verify PACK --json                  # machine / MCP unchanged
proofpack scorecard PACK
proofpack redteam PACK
proofpack export-html PACK                    # recipient browser hash check
proofpack require PACK --policy examples/operator_policy.bytes.json
proofpack lineage PACK
proofpack key-burn / key-rotate / key-status
proofpack export-intoto PACK                  # honesty predicate (not SLSA Build)
proofpack release-honesty dist
pip install 'dup-proofpack[anchor]'           # OpenTimestamps extra
```

Live mesh e2e (observation — not soak): `.\scripts\e2e_dup_commit_mesh.ps1`  
Optional FreeTSA + Rekor: `.\scripts\smoke_optional_rails.ps1` (refuse is honest)

---

## Install notes

- **Core:** `pip install dup-proofpack` or `uvx --from dup-proofpack proofpack …` on
  Linux / macOS / Windows — no `.bat` / `.ps1` required for seal/verify/MCP.
- **Optional rails:** `[anchor]` (OpenTimestamps). Network refuse is honest.
- **Windows extras only:** `install.bat` / Explorer context menu scripts — convenience,
  not part of the seal path.

---

## DUP Labs family

| Product | Repo |
|---------|------|
| **ProofPack** (this) | https://github.com/Gruver87/dup-proofpack |
| DUP Protocol (industrial pin) | https://github.com/Gruver87/dup-protocol |
| DUP Protocol Experimental | https://github.com/Gruver87/dup-protocol-experimental |
| DUP Presenter | https://github.com/Gruver87/dup-presenter |

Author: **Uladzimir Dabranski (D.U.P.)** · Org: **DUP Labs**

---

## What this is not

C2PA · AI detection · SLSA-as-trust-theatre · “human-made” claims · Presenter/Radar/pin soak mix-in ·
green scores · invented finality · 48h soak without a sealed pack.

CI green ≠ soak. Optional rails ≠ required for local seal. Glama TDQS ≠ PASS.

---

## License & cite

MIT — [`LICENSE`](LICENSE). Cite: [`CITATION.cff`](CITATION.cff). Security: [`SECURITY.md`](SECURITY.md).
