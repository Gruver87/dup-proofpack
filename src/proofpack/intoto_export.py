"""in-toto Statement export — interop shape, ProofPack honesty predicate.

Peers (in-toto / SLSA) use Statement{subject, predicateType, predicate}.
We export the same envelope shape with predicateType =
  https://github.com/Gruver87/dup-proofpack/predicate/honesty/v1

Never claim SLSA Build level, authentic, or PASS. Subject is content digest only.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from proofpack.paths import find_pack_manifest
from proofpack.manifest import load_manifest
from proofpack.report import build_honesty_report
from proofpack.verify import verify_pack

PREDICATE_TYPE = "https://github.com/Gruver87/dup-proofpack/predicate/honesty/v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"


def build_honesty_statement(
    pack: Path,
    *,
    content_path: Path | None = None,
) -> dict[str, Any]:
    man_path = find_pack_manifest(pack)
    manifest = load_manifest(man_path)
    result = verify_pack(pack, content_path=content_path, journal=False)
    report = build_honesty_report(result)
    digest = (manifest.content_sha256 or "").lower()
    subject_name = manifest.source_name or "_"
    return {
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": subject_name,
                "digest": {"sha256": digest},
            }
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "tool": "dup-proofpack",
            "tool_version": manifest.tool_version,
            "status": manifest.status,
            "evidence_class": report.evidence_class,
            "proves": report.proves,
            "does_not_prove": report.does_not_prove,
            "still_attackable": report.still_attackable,
            "rail_matrix": report.rail_matrix,
            "evidence_triad": report.evidence_triad,
            "trust_assumptions": report.trust_assumptions,
            "temporal_status": report.temporal_status,
            "manifest_sha256": manifest.manifest_sha256,
            "session_closed": manifest.session_closed,
            "gap_count": report.gap_count,
            "residual_count": report.residual_count,
            "note": (
                "Honesty predicate — not SLSA provenance, not C2PA identity, "
                "not authentic/human-made/PASS. Verify with proofpack verify."
            ),
        },
    }


def write_honesty_statement(
    pack: Path,
    out: Path | None = None,
    *,
    content_path: Path | None = None,
) -> Path:
    stmt = build_honesty_statement(pack, content_path=content_path)
    dest = out or (find_pack_manifest(pack).parent / "honesty.intoto.json")
    dest.write_text(json.dumps(stmt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return dest
