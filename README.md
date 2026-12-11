# DUP ProofPack

[![CI](https://github.com/Gruver87/dup-proofpack/actions/workflows/ci.yml/badge.svg)](https://github.com/Gruver87/dup-proofpack/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Release](https://img.shields.io/github/v/release/Gruver87/dup-proofpack?include_prereleases)](https://github.com/Gruver87/dup-proofpack/releases)
[![PyPI](https://img.shields.io/pypi/v/dup-proofpack.svg)](https://pypi.org/project/dup-proofpack/)
[![Glama MCP](https://glama.ai/mcp/servers/Gruver87/dup-proofpack/badges/score.svg)](https://glama.ai/mcp/servers/Gruver87/dup-proofpack)

**DUP Labs** · content integrity that refuses green theatre · **v0.9.2** · [presentation-ready](docs/PRESENTATION.md) · [PyPI](https://pypi.org/project/dup-proofpack/)

> Peers sell **valid**. DUP sells the **hole map**.

Local + hybrid **fail-closed content seal**: SHA-256 packs, Residual Attack Surface,
evidence triad, Rail Scorecard, Operator Policy Gate, key burn/rotate, lineage.
Optional OpenTimestamps / RFC 3161 TSA / Rekor / DUP L1 tip-bind.

**Not C2PA. Not “authentic”. Not PASS. Not SLSA theatre.**

Repo: https://github.com/Gruver87/dup-proofpack

---

## Why this exists

Most provenance tools answer: *“Is this attestation valid?”*  
ProofPack answers: *“What can an adversary still claim after green verify?”*

| Peer world | DUP ProofPack |
|------------|---------------|
| C2PA identity badges | **Refuse** — claim ≠ proof; RAS instead |
| SLSA “builder good” | **Refuse** as trust theatre — honesty `export-intoto` + **Release Honesty** |
| `gh attestation verify` → valid | Same OIDC rail, **opposite** claim surface (`does_not_prove`) |
| Green score / grade | **Hard refuse** — Scorecard has no `pass` / `score_percent` |
| Missing evidence = ok | Triad: `unavailable ≠ satisfied` |

Exclusive stack: **RAS** · **honesty ladder** · **hybrid abort** · **Release Honesty** ·
**L1 ladder to honest `finalized`** · **Scorecard** · **Policy Gate** · **key lifecycle** · **lineage**.

---

## 60-second start

```bash
# from source (dev):
pip install -e ".[dev]"
# or from PyPI after a published tag (distribution only — then verify wheel):
# pip install dup-proofpack
# docs/PYPI.md · docs/RELEASE_HONESTY.md

proofpack doctor
proofpack seal ./README.md --claim src=lab --close
proofpack verify ./README.md.proofpack --json
proofpack scorecard ./README.md.proofpack --json
proofpack redteam ./README.md.proofpack
```

Windows desktop UI: `install.bat` → http://127.0.0.1:8799/  
Explorer: `scripts/install_context_menu.ps1`

---

## What you get

| Surface | Command / artifact | Honesty |
|---------|-------------------|---------|
| Seal | `proofpack seal` | bytes + claims; overwrite refused |
| Verify | `proofpack verify` | `proves` / `does_not_prove` / triad |
| Hole map | `proofpack scorecard` | rails + `still_attackable[]` — no score |
| Operator contract | `proofpack require --policy` | `contract_met` ≠ PASS |
| Key lifecycle | `key-burn` / `key-rotate` | local notices — not a CA CRL |
| Lineage | `proofpack lineage` | walk `--prev` (local index) |
| Release tool | `release-honesty` + tag `v*` | OIDC digest bind for wheel/sdist only |
| Agents | MCP tools | scorecard / require / lineage / seal |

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
| [`docs/PEERS.md`](docs/PEERS.md) | Us vs C2PA / Sigstore / SLSA / OTS — what we borrow vs refuse |
| [`docs/SCORECARD.md`](docs/SCORECARD.md) | Rail Scorecard — map of holes |
| [`docs/POLICY_GATE.md`](docs/POLICY_GATE.md) | Operator Policy Gate |
| [`docs/KEY_LIFECYCLE.md`](docs/KEY_LIFECYCLE.md) | Burn / rotate (answer to revocation lag) |
| [`docs/LINEAGE.md`](docs/LINEAGE.md) | `--prev` chain audit |
| [`docs/RELEASE_HONESTY.md`](docs/RELEASE_HONESTY.md) | GitHub OIDC attest — not SLSA |
| [`evidence/README.md`](evidence/README.md) | Self-sealed unit corpus (live rails = unavailable) |

---

## CLI map

```bash
proofpack seal PATH --claim model=local --gap LOG_DROP=missing --close
proofpack seal PATH --profile hybrid          # OTS + tip 2-of-3 required
proofpack seal PATH --embed --sign --bind-dup-tip --anchor-ots
proofpack verify PACK --mode offline|online --json
proofpack scorecard PACK --json               # hole map
proofpack require PACK --policy examples/operator_policy.bytes.json
proofpack lineage PACK
proofpack key-burn / key-rotate / key-status
proofpack redteam PACK
proofpack export-intoto PACK                  # honesty predicate (not SLSA Build)
proofpack release-honesty dist
proofpack release-honesty --hint ARTIFACT.whl
proofpack anchor / anchor-tsa / anchor-rekor / dup-commit / dup-commit-upgrade
pip install 'dup-proofpack[anchor]'           # OpenTimestamps extra
```

Live mesh e2e (observation — not soak): `.\scripts\e2e_dup_commit_mesh.ps1`  
Optional FreeTSA + Rekor: `.\scripts\smoke_optional_rails.ps1` (refuse is honest)

---

## MCP (agents)

Stdio: `proofpack mcp` · PyPI: `uvx --from dup-proofpack proofpack mcp` · Docker: [`docs/GLAMA.md`](docs/GLAMA.md).

`proofpack_hash` · `proofpack_verify` · `proofpack_redteam` · `proofpack_scorecard` ·
`proofpack_require` · `proofpack_lineage` · `proofpack_diff` · `proofpack_journal_verify` ·
`proofpack_policy_check` · `proofpack_seal_dry_run` · `proofpack_seal` (`confirm_write: true`)

Glama (after Add Server): https://glama.ai/mcp/servers/Gruver87/dup-proofpack · [`glama.json`](glama.json).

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

## Search keywords

`content integrity` · `provenance` · `attestation` · `fail-closed` · `residual attack surface` ·
`opentimestamps` · `sigstore` · `rekor` · `supply chain honesty` · `agent seal` · `MCP` ·
`not C2PA` · `release honesty` · `dup labs` · `proofpack`

Topics on GitHub (clickable): see repository **About → Topics**.

---

## What this is not

C2PA · AI detection · SLSA-as-trust-theatre · “human-made” claims · Presenter/Radar/pin soak mix-in ·
green scores · invented finality · 48h soak without a sealed pack.

CI green ≠ soak. Optional rails ≠ required for local seal.

---

## License & cite

MIT — [`LICENSE`](LICENSE). Cite: [`CITATION.cff`](CITATION.cff). Security: [`SECURITY.md`](SECURITY.md).
