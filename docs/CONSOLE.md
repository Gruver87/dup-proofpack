# ProofPack console — how to use

**Never PASS. Not soak. localhost only.** `proofpack-ui` → http://127.0.0.1:8799/

| Русский | English |
|---------|---------|
| ![пульт RU](console/console-ru.png) | ![console EN](console/console-en.png) |

## Order

1. **Open…** — native file dialog fills the real path (browser cannot give `D:\`).
   Windows only for the dialog; on POSIX paste the path by hand.
2. Optional: pack **Folder…**, policy **Open…** for Require.
3. **Preview** → **Seal** → **Verify** / **Scorecard** / **Require**.
4. Hole map draws after **Scorecard** (Verify alone does not draw it).
5. **Recipient HTML** — browser hash check only, not full verify / not PASS.
6. Chrome: RU/EN/ES/PT/DE, dark/light/system, regular/compact, world clocks.
   Hole-map data strings stay EN (and API notes RU/EN).
7. **Scratch** — journal under `~/.proofpack` (or AppData Local) — not `D:\DUP_Projects`.

Observed integrity ≠ PASS. `ready` is always false. Console ≠ full CLI.

Stays in CLI (not duplicated as Faultline suite chrome): anchor / OTS / Rekor / tip /
keygen / watch / diff / MCP / release-honesty.
