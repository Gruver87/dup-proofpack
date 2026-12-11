"""Fail-closed Rail Scorecard — triad + RAS; never emit pass/score/ready."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from proofpack.cli import main
from proofpack.evidence import CONTRADICTED, SATISFIED, UNAVAILABLE
from proofpack.scorecard import (
    FORBIDDEN_KEYS,
    SCHEMA,
    ScorecardError,
    _assert_no_forbidden,
    build_rail_scorecard,
    inspect_release_honesty_artifact,
    write_rail_scorecard,
)
from proofpack.seal import seal_path


def test_scorecard_from_sealed_pack(tmp_path: Path):
    f = tmp_path / "doc.txt"
    f.write_text("scorecard-lab\n", encoding="utf-8")
    sealed = seal_path(f, out=tmp_path / "doc.proofpack", journal=False, close=True)
    card = build_rail_scorecard(sealed.pack_dir)
    assert card["schema"] == SCHEMA
    assert "pass" not in card
    assert "ready" not in card
    assert "score_percent" not in card
    assert "score" not in card
    rails = card["rails"]
    assert "bytes" in rails
    assert rails["bytes"]["status"] == SATISFIED
    assert rails["release_honesty"]["status"] == UNAVAILABLE
    assert card["residual_count"] >= 3
    assert card["still_attackable"]
    assert "not a score" in (card.get("note") or "").lower() or "residual" in (
        card.get("note") or ""
    ).lower()
    _assert_no_forbidden(card)


def test_scorecard_write_json(tmp_path: Path):
    f = tmp_path / "w.txt"
    f.write_text("write-sc\n", encoding="utf-8")
    sealed = seal_path(f, out=tmp_path / "w.proofpack", journal=False, close=True)
    dest, card = write_rail_scorecard(sealed.pack_dir)
    assert dest.is_file()
    assert dest.name == "scorecard.json"
    loaded = json.loads(dest.read_text(encoding="utf-8"))
    assert loaded["schema"] == SCHEMA
    assert loaded["rail_counts"][SATISFIED] >= 1
    assert FORBIDDEN_KEYS.isdisjoint({k.lower() for k in loaded.keys()})


def test_scorecard_forbids_pass_keys():
    try:
        _assert_no_forbidden({"rails": {}, "pass": True})
        raise AssertionError("expected ScorecardError")
    except ScorecardError as exc:
        assert "forbidden" in str(exc).lower()


def test_release_honesty_rail_missing_file(tmp_path: Path):
    missing = tmp_path / "no.whl"
    rail = inspect_release_honesty_artifact(missing)
    assert rail["status"] == CONTRADICTED


def test_release_honesty_rail_no_gh(tmp_path: Path):
    art = tmp_path / "fake.whl"
    art.write_bytes(b"not-a-wheel")
    with patch("proofpack.scorecard.shutil.which", return_value=None):
        rail = inspect_release_honesty_artifact(art)
    assert rail["status"] == UNAVAILABLE
    assert "gh CLI" in rail["detail"]


def test_scorecard_cli_json(tmp_path: Path, capsys, monkeypatch):
    f = tmp_path / "cli.txt"
    f.write_text("cli-sc\n", encoding="utf-8")
    pack = tmp_path / "cli.proofpack"
    seal_path(f, out=pack, journal=False, close=True)
    monkeypatch.setattr(
        "sys.argv",
        ["proofpack", "scorecard", str(pack), "--json"],
    )
    code = main()
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["schema"] == SCHEMA
    assert "pass" not in out
    assert out["rails"]["release_honesty"]["status"] == UNAVAILABLE
    assert out["still_attackable"]


def test_scorecard_cli_write(tmp_path: Path, monkeypatch):
    f = tmp_path / "persist.txt"
    f.write_text("persist-sc\n", encoding="utf-8")
    pack = tmp_path / "persist.proofpack"
    seal_path(f, out=pack, journal=False, close=True)
    out_path = tmp_path / "custom_scorecard.json"
    monkeypatch.setattr(
        "sys.argv",
        ["proofpack", "scorecard", str(pack), "--write", "-o", str(out_path)],
    )
    code = main()
    assert code == 0
    assert out_path.is_file()
    data = json.loads(out_path.read_text(encoding="utf-8"))
    assert data["schema"] == SCHEMA
