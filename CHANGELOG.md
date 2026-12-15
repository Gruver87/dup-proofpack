# Changelog

Honesty: versions document shipped evidence only. Green CI ≠ soak. Optional rails ≠ local/hybrid requirement.

## Unreleased (master)

## 0.9.9 — 2026-12-15

Target release: v0.9.9

Product README: one-screen install / seal / verify / MCP / CLI. Repeated
disclaimer rhetoric and peer comparison tables moved out of the hero into
[`docs/PEERS.md`](docs/PEERS.md) / glossary. MCP surface unchanged (11 tools).

## 0.9.8 — 2026-12-14

Target release: v0.9.8

PyPI OIDC / Release Honesty run: https://github.com/Gruver87/dup-proofpack/actions/runs/49166010239

- **Console kit (ProofPack skills, not Faultline suite):** Open… file dialog,
  pack Folder…, policy Open…, RU/EN/ES/PT/DE chrome, dark/light/system, density,
  world clocks, Help, Scratch map. Loopback ``Host`` + CSRF ``X-ProofPack-Token``
  on POST. ``X-Frame-Options: DENY`` + ``CSP frame-ancestors 'none'``.
  ``/api/health`` and payloads keep ``ready=false``. Require wired in UI.
  Honesty copy: status ≠ Ready/Готово; hole map after Scorecard only; Verify
  button not pre-green. Screenshots ``docs/console/``. Deliberation
  ``docs/deliberation/*0.9.8*``. Version align README / server.json / CITATION.
  Docs: ``docs/CONSOLE.md``. Not PASS / not soak.

## 0.9.7 — 2026-12-13

Target release: v0.9.7

- Fix MCP TDQS hygiene: every tool description includes explicit ``Use `` guidance
  (CI gate). Continues Presenter-style TDQS from 0.9.6. Not PASS / not soak.

## 0.9.6 — 2026-12-13

Target release: v0.9.6

- **MCP TDQS Presenter-style** — denser Call first / Not X descriptions; `annotations.title`
  on every tool (Glama TDQS). Behavior unchanged. Not PASS / not soak.

## 0.9.5 — 2026-12-13

Target release: v0.9.5

- **P0 honesty (Qwen audit + disk verify, fail-closed — not PASS / not soak):**
  - **F01:** `_refuse_overwrite` before mkdir/embed/text write — refused re-seal
    must not clobber prior evidence bytes (`seal_path` / `seal_paths` / `seal_text`).
  - **F02:** hybrid requires `tip_quorum>=2`; tip fetch uses `max(2, tip_quorum)`.
  - **F03:** dashboard `/api/seal` requires `confirm_write is True` (non-dry-run),
    `Content-Type: application/json`, loopback `Origin` allow-list; UI sends confirm.
  - Tests: `tests/test_honesty_fixes.py` F01–F03. Suite: 116 passed locally.

## 0.9.4 — 2026-12-11

- **UX polish (fail-closed):** simpler README hero + 3-command start; glossary
  [`docs/GLOSSARY.md`](docs/GLOSSARY.md); MCP one-liners [`docs/MCP.md`](docs/MCP.md).
- **Human summaries** for `verify` / `scorecard` / `redteam` (console only) —
  derived from the same honesty fields; `--json` unchanged.
- **`proofpack export-html`** (+ dashboard `/api/export-html`): recipient HTML with
  Web Crypto SHA-256 drag-drop vs `content_sha256`. Explicitly **not** full verify /
  not signatures / not PASS.
- Tests: `tests/test_ux_polish.py`. Still ≠ soak / ≠ PASS.

## 0.9.3 — 2026-12-11

- **Glama TDQS:** MCP `TOOLS` enriched — `title`, when/when-not + sibling guidance, MCP
  `annotations`, per-parameter `description`s, documented `outputSchema`.
  Hygiene tests: `tests/test_mcp_tdqs.py`. Aim: raise Glama tool-definition score.
  Glama grade ≠ PASS ≠ soak.
- Prior Glama prep (`glama.json`, `Dockerfile`, `server.json`, [`docs/GLAMA.md`](docs/GLAMA.md)) remains.

## 0.9.2 — 2026-12-11

- First **PyPI** publish via Trusted Publishing (`dup-proofpack` pending publisher registered).
- Same Release Honesty OIDC attest as GitHub Release; `pip install` = distribution only — verify wheel with `gh attestation verify` ([`docs/PYPI.md`](docs/PYPI.md)).
- Still ≠ PASS / ≠ soak / ≠ authorship.

## 0.9.1 — 2026-12-11

- **Presentation-complete gate:** `docs/PRESENTATION.md`, `DEMO_SCRIPT.md`, `PROJECT_COMPLETE.md`.
- Dashboard: `/api/scorecard`, `/api/require` + Scorecard button (UI v0.9.1).
- Presenter decks (sister repo): `dup-proofpack-pitch-en` / `dup-proofpack-pitch-ru`.
- Release Honesty on `v0.9.0` wheel verified locally (`gh attestation verify` exit 0).
- Still ≠ soak / ≠ PASS / ≠ mainnet.

## 0.9.0 — 2026-12-11

Discoverability: README hero + peer table, CITATION.cff, SECURITY.md, CONTRIBUTING.md,
expanded PyPI/GitHub keywords & topics (search: provenance, fail-closed, RAS, not C2PA).

Operator honesty stack (exclusive — not peer clones):

- **Rail Scorecard** — `proofpack scorecard` (+ MCP `proofpack_scorecard`); triad + RAS +
  `temporal_discord`; rails include `key_status`, `lineage`, optional Release Honesty.
  Hard refuse of `pass` / `ready` / `score*` / grade.
- **Operator Policy Gate** — `proofpack require PACK --policy` (+ MCP); `contract_met` +
  `failed_rails` only — never a score. Docs: `docs/POLICY_GATE.md`.
- **Key lifecycle** — `key-burn` / `key-rotate` / `key-status`; local `key_lifecycle.jsonl`;
  triad `key_status`; RAS `unsigned_revocation_story` / `signing_key_burned`.
  Docs: `docs/KEY_LIFECYCLE.md`. Not a CA CRL.
- **Lineage audit** — `proofpack lineage` (+ MCP); walk `prev_manifest_sha256`.
  Docs: `docs/LINEAGE.md`.
- **Adversarial corpus** — `tests/test_adversarial_corpus.py` (offline mutate → contradicted).
- **Self-evidence harness** — `scripts/seal_self_evidence.py` + `evidence/README.md`
  (unit corpus sealed; live mesh/TSA/Rekor/soak deliberately `unavailable`/`not_claimed`).
- Still deferred: offline Rekor trusted-root inclusion, PyPI publish, C2PA/SLSA theatre, Rust core.

## 0.8.9 — 2026-12-11

- **Release Honesty (exclusive):** tag `v*` workflow attests wheel/sdist with
  `predicate/release-honesty/v1` via GitHub OIDC / Sigstore keyless — same rail
  as peers, **opposite** claim surface (`does_not_prove` includes SLSA/PASS/L1).
- CLI: `proofpack release-honesty` (+ `--hint` for `gh attestation verify`).
- Docs: `docs/RELEASE_HONESTY.md`. Deliberately **not** `attest-build-provenance` / SLSA theatre.
- Still ≠ pack seal / ≠ L1 finality / ≠ authorship / ≠ PASS.

## 0.8.8 — 2026-12-11

- Live Experimental mesh evidence: e2e `-Enqueue -RequireFinalized` reaches `status=finalized` / `finality=quorum_live` (ADR 0007-D prevote QC).
- PEERS honesty: Stage-2 mesh QC armed on Experimental; still ≠ PASS / ≠ soak / ≠ authorship.
- No schema change from 0.8.7 ladder.

## 0.8.7 — 2026-12-11

- Status ladder: `mempool_pending` → `included` → `confirmed_depth` → `finalized`.
- `finalized` only when L1 reports `finality=quorum_live` (never invented locally).
- RAS: `no_l1_finality_quorum` until finalized; `finality_not_authorship` residual after.
- e2e `-Enqueue` waits for `confirmed_depth` (accepts `finalized` if present; does not require it).

## 0.8.6 — 2026-12-11

- `dup-commit-upgrade`: live L1 GET resolves `tx` → included | mempool_pending | unavailable; writes `dup_commit_inclusion.json`.
- Always `finality: not_claimed`. Local receipt inspect relabeled `local_receipt_present` (not "satisfied" as inclusion).
- e2e `-Enqueue` can wait/upgrade for inclusion observation.
- Honesty: `dup_commit_submission_only` clears when inclusion observed; RAS residuals `no_l1_block_inclusion` / `no_l1_finality_quorum`.

## 0.8.5 — 2026-12-11

- DUP commit: optional `--enqueue-tx` / `PROOFPACK_DUP_COMMIT_ENQUEUE` + `PROOFPACK_DUP_COMMIT_JWT` for L1 mempool path.
- Stores `tx_ref` / `tx_ref_status=mempool_pending` when L1 returns them (not finality).
- e2e: `.\scripts\e2e_dup_commit_mesh.ps1 -Enqueue`.

## 0.8.4 — 2026-12-11

- Docs honesty: `docs/PEERS.md` TSA/Rekor rows match landed v0.8 rails (no "strategy only" drift).
- Rekor: default public endpoint is **v1** (`rekor.sigstore.dev/api/v1/log/entries` + PEM). v2 body only when URL contains `/api/v2/` (rekor-tiles). Fixes live 404 against public Rekor.
- Live smoke: `scripts/smoke_optional_rails.ps1` (FreeTSA + public Rekor). Network refuse is a valid outcome; `-RequireLive` for strict both-submitted.
- Live evidence (2026-12-11): Rekor v1 `submitted` (log_index observed); FreeTSA returned HTTP 500 → honest `refused` / smoke `RESULT: PARTIAL` (not silent green).
- README ASCII honesty markers (`!=` for Windows consoles).
- `CHANGELOG.md` + GitHub Release packaging.

## 0.8.3 — 2026-12-11

- Windows cp1251: `UnicodeEncodeError` on verify JSON fixed (`_configure_stdio` + `_emit_json` ASCII fallback; remove U+2260 from evidence notes).
- e2e: `PYTHONUTF8` / discard verify JSON safely.

## 0.8.2 — 2026-12-11

- Harden dup-commit readiness: live mesh e2e + RAS refresh.

## 0.8.1 — 2026-12-11

- Default dup-commit URL to mesh ProofPack intake (`http://127.0.0.1:18180/proofpack/commit`).

## 0.8.0 — 2026-12-11

- Optional deferred rails: RFC 3161 TSA, public Rekor (ECDSA P-256), DUP commit client.
- L1 Experimental tip-bound observation intake (not consensus / not finality).

## 0.7.x

- Peer mechanics: registry inclusion, witness quorum, in-toto honesty export, evidence triad.

## 0.6.x

- Residual Attack Surface (`still_attackable[]` + `rail_matrix`) after green verify.

## 0.5.x

- Hybrid profile: OTS submit + DUP tip 2-of-3 fail-closed.

## 0.1–0.4

- Seal / verify / registry anti-backdate / OTS temporal / tip bind / MCP / dashboard.
