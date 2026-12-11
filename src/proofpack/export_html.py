"""Recipient honesty HTML — browser hash check only (not full verify).

Exports a self-contained HTML report embedding pack honesty fields.
The page uses Web Crypto SHA-256 so a recipient can drag the original file
and compare to content_sha256 without installing ProofPack.

Honesty limits (must stay visible in the page):
- Does NOT verify Ed25519 / witnesses / OTS / Rekor / DUP tip in the browser.
- Does NOT emit PASS / score / authentic.
- Matching hash = integrity since seal only.
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from proofpack import __version__
from proofpack.paths import find_pack_manifest
from proofpack.verify import VerifyError
from proofpack.verify_online import VERIFY_MODE_OFFLINE, verify_pack_modes

SCHEMA = "proofpack.recipient_html.v1"


class ExportHtmlError(Exception):
    pass


def build_recipient_payload(
    pack: Path,
    *,
    content_path: Path | None = None,
) -> dict[str, Any]:
    try:
        man_path = find_pack_manifest(pack)
    except FileNotFoundError as exc:
        raise ExportHtmlError(str(exc)) from exc
    try:
        hybrid = verify_pack_modes(
            pack,
            content_path=content_path,
            mode=VERIFY_MODE_OFFLINE,
            journal=False,
        )
    except VerifyError as exc:
        raise ExportHtmlError(str(exc)) from exc
    report = hybrid.offline_report or {}
    expected = report.get("expected_sha256")
    if not expected:
        from proofpack.manifest import load_manifest

        expected = load_manifest(man_path).content_sha256
    return {
        "schema": SCHEMA,
        "tool": "dup-proofpack",
        "tool_version": __version__,
        "pack": str(man_path.parent),
        "content_sha256": expected,
        "local_ok": bool(hybrid.local_ok),
        "evidence_class": report.get("evidence_class"),
        "temporal_status": report.get("temporal_status"),
        "manifest_status": report.get("manifest_status"),
        "proves": list(report.get("proves") or []),
        "does_not_prove": list(report.get("does_not_prove") or []),
        "still_attackable": list(report.get("still_attackable") or []),
        "residual_count": int(report.get("residual_count") or 0),
        "note": (
            "Browser check compares SHA-256 of a dragged file to content_sha256 only. "
            "Not full ProofPack verify. Not PASS. Not authorship."
        ),
        "_report_note": report.get("note"),
    }


def render_recipient_html(payload: dict[str, Any]) -> str:
    data = {k: v for k, v in payload.items() if not str(k).startswith("_")}
    # Strip any accidental forbidden keys
    for bad in ("pass", "score", "score_percent", "grade", "authentic"):
        data.pop(bad, None)
    blob = json.dumps(data, ensure_ascii=False)
    blob_js = json.dumps(blob)  # safely quoted for JS string
    title = html.escape(f"ProofPack recipient check — {data.get('pack', '')}")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{title}</title>
<style>
  :root {{
    --bg:#0f1419; --panel:#1a222c; --text:#e8eef4; --muted:#8b9bb0;
    --ok:#3ecf8e; --warn:#f0b429; --danger:#f07178; --line:#2c3a4a; --accent:#3d9cf0;
  }}
  * {{ box-sizing:border-box; }}
  body {{
    margin:0; font-family:"Segoe UI", system-ui, sans-serif; color:var(--text);
    background:radial-gradient(900px 420px at 8% -10%, #1a3050 0%, var(--bg) 55%);
    min-height:100vh; padding:1.25rem;
  }}
  main {{ max-width:720px; margin:0 auto; display:grid; gap:1rem; }}
  h1 {{ font-size:1.25rem; margin:0; }}
  .sub {{ color:var(--muted); font-size:0.92rem; line-height:1.45; }}
  .banner {{
    background:#3a3218; border:1px solid #6b5a22; color:#f5e6b8;
    border-radius:10px; padding:0.75rem 1rem; line-height:1.45;
  }}
  .panel {{
    background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:1rem;
  }}
  #drop {{
    border:2px dashed var(--line); border-radius:12px; padding:1.5rem; text-align:center;
    color:var(--muted); cursor:pointer;
  }}
  #drop.over {{ border-color:var(--accent); color:var(--text); }}
  #result {{ margin-top:0.75rem; font-weight:600; }}
  #result.ok {{ color:var(--ok); }}
  #result.bad {{ color:var(--danger); }}
  ul {{ margin:0.4rem 0 0; padding-left:1.2rem; color:var(--muted); }}
  li {{ margin:0.25rem 0; }}
  code {{ font-size:0.85rem; word-break:break-all; }}
  .tag {{ display:inline-block; margin-right:0.4rem; color:var(--warn); }}
</style>
</head>
<body>
<main>
  <header>
    <h1>ProofPack — recipient hash check</h1>
    <p class="sub">Offline HTML from dup-proofpack {html.escape(str(data.get("tool_version") or ""))}.
      Drag the original file to compare SHA-256 to the seal. This page does
      <strong>not</strong> verify signatures, timestamps, or chain tip.</p>
  </header>
  <div class="banner">
    Honesty: a matching hash means bytes match the seal — not authorship, not
    authenticity, not PASS, not readiness. Remaining risks are listed below on purpose.
  </div>
  <section class="panel">
    <div class="sub">Pack: <code id="packPath"></code></div>
    <div class="sub">Expected content SHA-256: <code id="expected"></code></div>
    <div class="sub">Evidence class: <span id="ev"></span> · Temporal: <span id="temp"></span>
      · local_ok (at export): <span id="lok"></span></div>
  </section>
  <section class="panel">
    <div id="drop" tabindex="0">Drop file here (or click) — hashed in your browser with Web Crypto</div>
    <input type="file" id="file" hidden/>
    <div id="result"></div>
    <div class="sub" id="actual"></div>
  </section>
  <section class="panel">
    <strong>What this seal claims to prove</strong>
    <ul id="proves"></ul>
  </section>
  <section class="panel">
    <strong>What it does <em>not</em> prove</strong>
    <ul id="dnp"></ul>
  </section>
  <section class="panel">
    <strong>Still attackable (<span id="rc"></span>)</strong>
    <ul id="still"></ul>
  </section>
</main>
<script>
const DATA = JSON.parse({blob_js});
function esc(s) {{
  return String(s ?? "").replace(/[&<>"']/g, c => ({{
    "&":"&amp;","<":"&lt;",">":"&gt;","\\"":"&quot;","'":"&#39;"
  }})[c]);
}}
document.getElementById("packPath").textContent = DATA.pack || "";
document.getElementById("expected").textContent = DATA.content_sha256 || "(missing)";
document.getElementById("ev").textContent = DATA.evidence_class || "?";
document.getElementById("temp").textContent = DATA.temporal_status || "?";
document.getElementById("lok").textContent = String(DATA.local_ok);
document.getElementById("rc").textContent = String(DATA.residual_count ?? 0);
function fillList(id, items, mapFn) {{
  const ul = document.getElementById(id);
  ul.innerHTML = "";
  (items || []).forEach(it => {{
    const li = document.createElement("li");
    li.innerHTML = mapFn(it);
    ul.appendChild(li);
  }});
  if (!(items || []).length) {{
    const li = document.createElement("li");
    li.textContent = "(none listed)";
    ul.appendChild(li);
  }}
}}
fillList("proves", DATA.proves, x => esc(x));
fillList("dnp", DATA.does_not_prove, x => esc(x));
fillList("still", DATA.still_attackable, t => {{
  const adv = esc(t.adversary_can || t.id || "");
  const next = t.mitigated_by ? ` <span class="tag">Next:</span> ${{esc(t.mitigated_by)}}` : "";
  return `! ${{adv}}${{next}}`;
}});

async function sha256Hex(buf) {{
  const dig = await crypto.subtle.digest("SHA-256", buf);
  return [...new Uint8Array(dig)].map(b => b.toString(16).padStart(2,"0")).join("");
}}
async function checkFile(file) {{
  const res = document.getElementById("result");
  const act = document.getElementById("actual");
  res.className = "";
  res.textContent = "Hashing…";
  act.textContent = "";
  const buf = await file.arrayBuffer();
  const hex = await sha256Hex(buf);
  act.innerHTML = "Actual: <code>" + esc(hex) + "</code>";
  const exp = (DATA.content_sha256 || "").toLowerCase();
  if (!exp) {{
    res.className = "bad";
    res.textContent = "No content_sha256 embedded — cannot compare.";
    return;
  }}
  if (hex === exp) {{
    res.className = "ok";
    res.textContent = "Hash match — bytes equal the seal. Still not authorship / not PASS.";
  }} else {{
    res.className = "bad";
    res.textContent = "Hash mismatch — file differs from sealed content_sha256.";
  }}
}}
const drop = document.getElementById("drop");
const input = document.getElementById("file");
drop.addEventListener("click", () => input.click());
drop.addEventListener("dragover", e => {{ e.preventDefault(); drop.classList.add("over"); }});
drop.addEventListener("dragleave", () => drop.classList.remove("over"));
drop.addEventListener("drop", e => {{
  e.preventDefault(); drop.classList.remove("over");
  const f = e.dataTransfer.files && e.dataTransfer.files[0];
  if (f) checkFile(f);
}});
input.addEventListener("change", () => {{
  const f = input.files && input.files[0];
  if (f) checkFile(f);
}});
</script>
</body>
</html>
"""


def write_recipient_html(
    pack: Path,
    out: Path | None = None,
    *,
    content_path: Path | None = None,
) -> tuple[Path, dict[str, Any]]:
    payload = build_recipient_payload(pack, content_path=content_path)
    man_path = find_pack_manifest(pack)
    dest = out or (man_path.parent / "recipient_check.html")
    dest.write_text(render_recipient_html(payload), encoding="utf-8")
    return dest, payload
