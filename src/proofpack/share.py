"""Share card export — honesty disclaimer always included."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from proofpack.manifest import load_manifest
from proofpack.paths import find_pack_manifest
from proofpack.report import HonestyReport, build_honesty_report
from proofpack.verify import verify_pack

DISCLAIMER_EN = (
    "This share card records a local hash seal and optional self-claims. "
    "It does NOT prove authorship, authenticity, human origin, or PASS status."
)
DISCLAIMER_RU = (
    "Эта карточка — локальный seal хеша и опциональные самозаявления. "
    "Это НЕ доказательство авторства, authentic, human-made или PASS."
)


def build_share_payload(
    pack: Path,
    *,
    content_path: Path | None = None,
) -> dict[str, Any]:
    man_path = find_pack_manifest(pack)
    manifest = load_manifest(man_path)
    try:
        result = verify_pack(pack, content_path=content_path)
        report = build_honesty_report(result)
    except Exception as exc:  # noqa: BLE001 — share still emits with note
        report = HonestyReport(
            bytes_verdict="missing",
            signature_verdict="unsigned",
            witness_verdict="unsigned",
            manifest_hash_ok=None,
            merkle_ok=None,
            evidence_class="hash_only",
            claims_kind="claim",
            claim_count=len(manifest.claims),
            gap_count=len(manifest.gaps),
            session_closed=bool(manifest.session_closed),
            proves=[],
            does_not_prove=[],
            note=f"verify unavailable: {exc}",
            expected_sha256=manifest.content_sha256,
            actual_sha256=None,
            manifest_status=manifest.status,
            embedded=manifest.embedded,
        )
    return {
        "schema": "proofpack.share.v1",
        "disclaimer_en": DISCLAIMER_EN,
        "disclaimer_ru": DISCLAIMER_RU,
        "manifest": manifest.to_dict(),
        "report": report.to_dict(),
    }


def share_markdown(payload: dict[str, Any]) -> str:
    m = payload.get("manifest") or {}
    r = payload.get("report") or {}
    lines = [
        "# ProofPack share card",
        "",
        f"> {payload.get('disclaimer_en')}",
        f"> {payload.get('disclaimer_ru')}",
        "",
        f"- **status:** `{m.get('status')}`",
        f"- **evidence_class:** `{r.get('evidence_class')}`",
        f"- **content_sha256:** `{m.get('content_sha256')}`",
        f"- **manifest_sha256:** `{m.get('manifest_sha256')}`",
        f"- **files_merkle_root:** `{m.get('files_merkle_root')}`",
        f"- **bytes_verdict:** `{r.get('bytes_verdict')}`",
        f"- **signature_verdict:** `{r.get('signature_verdict')}`",
        f"- **session_closed:** `{m.get('session_closed')}`",
        f"- **gaps:** `{len(m.get('gaps') or [])}`",
        f"- **sealed_at:** `{m.get('sealed_at')}`",
        f"- **source_name:** `{m.get('source_name')}`",
        "",
        "## Trust assumptions",
    ]
    for k, v in (r.get("trust_assumptions") or {}).items():
        lines.append(f"- `{k}`: `{v}`")
    lines.extend(["", "## Proves"])
    proves = r.get("proves") or []
    if proves:
        lines.extend(f"- {p}" for p in proves)
    else:
        lines.append("- _(nothing cryptographic beyond recorded digest — see verdict)_")
    lines.append("")
    lines.append("## Does not prove")
    for p in r.get("does_not_prove") or []:
        lines.append(f"- {p}")
    lines.append("")
    lines.append("## Residual Attack Surface (still_attackable)")
    lines.append(
        f"_residuals: `{r.get('residual_count', 0)}` · "
        f"`surface_sha256={r.get('attack_surface_sha256')}`_"
    )
    rails = r.get("rail_matrix") or {}
    if rails:
        lines.append(
            f"- rails: clock=`{rails.get('local_clock')}` registry=`{rails.get('registry')}` "
            f"ots=`{rails.get('ots')}` dup_tip=`{rails.get('dup_tip')}`"
        )
        for d in rails.get("discord") or []:
            lines.append(f"- discord: {d}")
    for t in r.get("still_attackable") or []:
        lines.append(
            f"- **[{t.get('severity')}]** `{t.get('id')}` — {t.get('adversary_can')} "
            f"_(because: {t.get('because')})_"
        )
    claims = m.get("claims") or []
    if claims:
        lines.append("")
        lines.append("## Claims (self-assertions)")
        for c in claims:
            lines.append(f"- `{c.get('key')}={c.get('value')}` _(kind={c.get('kind', 'claim')})_")
    lines.append("")
    return "\n".join(lines)
