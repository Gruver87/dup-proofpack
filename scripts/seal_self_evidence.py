#!/usr/bin/env python3
"""Seal unit/adversarial corpus output as self-evidence (not live mesh / not soak)."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"


def main() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    report_path = EVIDENCE / f"unit_corpus_{stamp}.json"
    pack_out = EVIDENCE / f"unit_corpus_{stamp}.proofpack"

    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "tests/test_adversarial_corpus.py",
        "tests/test_scorecard.py",
        "tests/test_v09_operator_stack.py",
        "-q",
        "--tb=line",
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    payload = {
        "schema": "proofpack.self_evidence.unit_corpus.v1",
        "at": datetime.now(timezone.utc).isoformat(),
        "pytest_cmd": cmd,
        "returncode": proc.returncode,
        "stdout_tail": (proc.stdout or "")[-4000:],
        "stderr_tail": (proc.stderr or "")[-2000:],
        "proves": [
            "Listed unit/adversarial/operator-stack tests were executed on this machine",
            "Exit code of that pytest invocation",
        ],
        "does_not_prove": [
            "Live DUP mesh / finalized quorum",
            "FreeTSA or public Rekor success",
            "48h soak",
            "PASS / authentic / SLSA / authorship",
        ],
        "live_mesh": "unavailable",
        "live_freetsa": "unavailable",
        "live_rekor": "unavailable",
        "soak": "not_claimed",
        "note": (
            "Self-evidence pack — honesty about what was run. "
            "Missing live rails are unavailable, not satisfied."
        ),
    }
    report_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Import after pytest so we seal with the same tree under test
    sys.path.insert(0, str(ROOT / "src"))
    from proofpack.scorecard import write_rail_scorecard
    from proofpack.seal import seal_path

    sealed = seal_path(
        report_path,
        out=pack_out,
        claims=[
            "evidence_kind=unit_corpus",
            "live_mesh=unavailable",
            "live_freetsa=unavailable",
            "live_rekor=unavailable",
            "soak=not_claimed",
        ],
        gaps=[
            "live_mesh=not run in this harness",
            "live_optional_rails=not run in this harness",
        ],
        close=True,
        embed=True,
        journal=False,
    )
    write_rail_scorecard(sealed.pack_dir)
    print(f"report: {report_path}")
    print(f"pack:   {sealed.pack_dir}")
    print(f"pytest_rc: {proc.returncode}")
    print("note: live mesh/TSA/Rekor/soak deliberately unavailable — not green-painted")
    return 0 if proc.returncode == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
