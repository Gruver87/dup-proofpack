# Triple audit — ProofPack console kit 0.9.8

**Principal synthesis.** Date: 2026-12-14.  
Sources: [Qwen](qwen_full_audit_0.9.8.md), [DeepSeek](deepseek_full_audit_0.9.8.md).  
Local gates in this chat: `pytest` 119 passed (re-run after honesty copy fixes — see below). Not soak. Not PASS.

## Verdict

**Local console kit is shippable as honesty-labelled source after commit + CI green.**  
Not PASS. Not soak. Not PyPI until explicit «залей» with tag. `ready` stays false.

## Agreed (both auditors)

- Chrome kit matches ritual: Open / langs / theme / density / clocks / Help / Scratch / Host / CSRF token / `ready=false`.
- Product actions stay ProofPack (seal/preview/verify/scorecard/require/export-html/hash/share/journal) — not Faultline suite.
- CSRF covers POST-with-token class only; iframe/clickjacking was open until principal added `X-Frame-Options: DENY` + `CSP frame-ancestors 'none'`.
- Open dialogs = PowerShell WinForms; POSIX must paste path (docs updated).
- Hole-map **data** stays EN; ES/PT/DE are chrome.
- Uncommitted tree / no screenshots were blockers at audit time — screenshots and version alignment follow in this turn.

## Fixed after audit (before screenshots)

- Status line: removed Ready/Готово/Listo/Pronto/Bereit → «Консоль / Console».
- `hole_empty` + Help: Scorecard draws map; Verify does not.
- Verify button: removed pre-verdict green `ok` class.
- Version align: README, `server.json`, `CITATION.cff` → 0.9.8.
- `docs/CONSOLE.md`: Windows-only dialog, hole-map language honesty.
- Frame denial headers on HTTP responses.

## Still open (honest backlog — not soak)

- UI does not send `content=` for verify/scorecard/require.
- `export-html` writes without `confirm_write`.
- GET `/api/hash` + `/api/journal` without token (localhost process can read).
- Host `[::1]` bracket form vs bind `::1`.
- Full CLI surface stays CLI (documented).
- No browser E2E in CI.

## Refuse

PASS, soak, 48h, ops-ready, authentic, C2PA, «CI green for 0.9.8» before push, «five languages for hole-map data», «Open works on POSIX».

## Next ritual step

Screenshots RU/EN → user «залей» → commit/push → watch CI → (optional) tag/PyPI only if asked.
