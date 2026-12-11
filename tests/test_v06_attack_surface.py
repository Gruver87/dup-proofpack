"""v0.6 Residual Attack Surface — never empty after green; rails + redteam CLI."""

from __future__ import annotations

import json
from pathlib import Path

from proofpack.attack_surface import (
    ATTACK_SURFACE_FILE,
    build_attack_surface,
    load_attack_surface,
)
from proofpack.cli import main
from proofpack.report import build_honesty_report, integrity_ok
from proofpack.seal import seal_path
from proofpack.verify import verify_pack


def test_seal_writes_attack_surface_snapshot(tmp_path: Path):
    f = tmp_path / "a.txt"
    f.write_text("hello-ras\n", encoding="utf-8")
    r = seal_path(f, out=tmp_path / "a.proofpack", journal=False, close=True)
    snap = load_attack_surface(r.pack_dir)
    assert snap is not None
    assert snap["schema"] == "proofpack.attack_surface.v1"
    assert snap["residual_count"] >= 3
    assert (r.pack_dir / ATTACK_SURFACE_FILE).is_file()


def test_verify_includes_still_attackable(tmp_path: Path):
    f = tmp_path / "b.txt"
    f.write_text("verify-ras\n", encoding="utf-8")
    r = seal_path(f, out=tmp_path / "b.proofpack", journal=False, close=True)
    result = verify_pack(r.pack_dir, journal=False)
    report = build_honesty_report(result)
    assert integrity_ok(report)
    assert report.residual_count >= 3
    assert report.attack_surface_sha256
    ids = {t["id"] for t in report.still_attackable}
    assert "no_signature_binding" in ids or "local_key_full_rewrite" in ids
    assert "claims_are_self_assertions" in ids
    assert "clock_only_time_story" in ids
    assert report.rail_matrix.get("ots") == "unanchored"


def test_agent_silent_coverage_residual(tmp_path: Path):
    f = tmp_path / "agent.txt"
    f.write_text("agent-run\n", encoding="utf-8")
    r = seal_path(
        f,
        out=tmp_path / "agent.proofpack",
        claims=["model=local-lab", "prompt_sha256=abcd"],
        journal=False,
        close=True,
    )
    surface = build_attack_surface(
        r.manifest, evidence_class="hash_only", temporal=r.temporal
    )
    ids = {t.id for t in surface.still_attackable}
    assert "silent_coverage" in ids


def test_redteam_cli_json(tmp_path: Path, capsys, monkeypatch):
    f = tmp_path / "c.txt"
    f.write_text("cli-ras\n", encoding="utf-8")
    pack = tmp_path / "c.proofpack"
    seal_path(f, out=pack, journal=False, close=True)
    monkeypatch.setattr(
        "sys.argv",
        ["proofpack", "redteam", str(pack), "--json"],
    )
    code = main()
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["residual_count"] >= 3
    assert out["still_attackable"]
    assert "rail_matrix" in out


def test_surface_never_empty_hash_only():
    from proofpack.manifest import Manifest

    m = Manifest(
        schema="proofpack.manifest.v1",
        status="sealed",
        content_sha256="a" * 64,
        source_name="x",
        sealed_at="2026-01-01T00:00:00+00:00",
        session_closed=True,
    )
    s = build_attack_surface(m, evidence_class="hash_only", temporal=None)
    assert s.residual_count >= 1
    assert s.surface_sha256
