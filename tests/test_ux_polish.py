"""UX polish — human summaries + recipient HTML (fail-closed)."""

from __future__ import annotations

import json
from pathlib import Path

from proofpack.cli import main
from proofpack.export_html import build_recipient_payload, write_recipient_html
from proofpack.human_summary import (
    format_redteam_human,
    format_scorecard_human,
    format_verify_human,
)
from proofpack.scorecard import (
    FORBIDDEN_KEYS,
    build_rail_scorecard,
    format_scorecard_text,
)
from proofpack.seal import seal_path


def _seal(tmp_path: Path) -> Path:
    f = tmp_path / "ux.txt"
    f.write_text("ux-polish\n", encoding="utf-8")
    result = seal_path(f, claims=["src=test"], close=True)
    assert result.pack_dir is not None
    return Path(result.pack_dir)


def test_human_verify_mentions_bytes_and_risks(tmp_path: Path):
    pack = _seal(tmp_path)
    from proofpack.verify_online import verify_pack_modes

    hybrid = verify_pack_modes(pack, mode="offline", journal=False)
    text = format_verify_human(
        hybrid.offline_report,
        local_ok=bool(hybrid.local_ok),
        mode=str(hybrid.mode),
        hybrid_ok=hybrid.hybrid_ok,
    )
    low = text.lower()
    assert "plain language" in low
    assert "bytes" in low or "hash" in low
    # hash_only seals must not overclaim "protected" as authorship
    assert "authorship" in low or "anyone who can write" in low or "integrity" in low
    assert "remaining risks" in low or "adversary" in low or "!" in text
    for bad in ("score_percent", "mainnet_ready"):
        assert bad not in low
    assert "this is a pass" not in low


def test_scorecard_text_leads_with_human(tmp_path: Path):
    pack = _seal(tmp_path)
    card = build_rail_scorecard(pack)
    text = format_scorecard_text(card)
    assert text.index("plain language") < text.index("RAIL SCORECARD")
    human = format_scorecard_human(card)
    assert "not a score" in human.lower() or "hole map" in human.lower()


def test_redteam_human_prefix(tmp_path: Path):
    pack = _seal(tmp_path)
    assert main(["redteam", str(pack), "--json"]) == 0  # smoke json path
    surface = {
        "residual_count": 1,
        "still_attackable": [
            {
                "id": "clock",
                "adversary_can": "argue about seal time",
                "mitigated_by": "--anchor-ots",
            }
        ],
        # Real rail_matrix uses strings, not nested dicts
        "rail_matrix": {"ots": "unanchored", "local_clock": "present_as_claim"},
    }
    text = format_redteam_human(surface, local_ok=True)
    assert "--anchor-ots" in text
    assert "plain language" in text.lower()


def test_time_line_reads_string_rail_matrix(tmp_path: Path):
    pack = _seal(tmp_path)
    from proofpack.verify_online import verify_pack_modes

    hybrid = verify_pack_modes(pack, mode="offline", journal=False)
    report = dict(hybrid.offline_report)
    matrix = report.get("rail_matrix") or {}
    assert isinstance(matrix.get("ots"), str) or matrix.get("ots") is None
    text = format_verify_human(
        report,
        local_ok=bool(hybrid.local_ok),
        mode=str(hybrid.mode),
        hybrid_ok=hybrid.hybrid_ok,
    )
    assert "local" in text.lower() or "time" in text.lower() or "clock" in text.lower()


def test_export_html_recipient_check(tmp_path: Path):
    pack = _seal(tmp_path)
    dest, payload = write_recipient_html(pack)
    assert dest.is_file()
    html = dest.read_text(encoding="utf-8")
    assert "Web Crypto" in html or "crypto.subtle" in html
    assert payload.get("content_sha256")
    assert "does_not_prove" in payload
    assert "still_attackable" in payload
    for bad in FORBIDDEN_KEYS:
        assert bad not in payload
    # JSON CLI path
    assert main(["export-html", str(pack), "--json"]) == 0


def test_verify_cli_human_not_json(tmp_path: Path, capsys):
    pack = _seal(tmp_path)
    assert main(["verify", str(pack)]) == 0
    out = capsys.readouterr().out
    assert "plain language" in out.lower()
    assert "Protected:" in out or "Bytes" in out or "bytes" in out.lower()
    # --json must stay machine JSON (no plain-language banner required)
    assert main(["verify", str(pack), "--json"]) == 0
    raw = capsys.readouterr().out
    data = json.loads(raw)
    assert "local_ok" in data or "offline_report" in data or "ok" in str(data).lower()


def test_build_recipient_payload_schema(tmp_path: Path):
    pack = _seal(tmp_path)
    payload = build_recipient_payload(pack)
    assert payload["schema"] == "proofpack.recipient_html.v1"
    assert "not pass" in (payload.get("note") or "").lower()
