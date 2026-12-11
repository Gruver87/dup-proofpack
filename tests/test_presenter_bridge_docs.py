"""Presenter sibling bridge — docs/examples only (no product merge)."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_presenter_bridge_doc_and_examples():
    assert (ROOT / "docs" / "PRESENTER_BRIDGE.md").is_file()
    policy = json.loads(
        (ROOT / "examples" / "operator_policy.presenter_render.json").read_text(
            encoding="utf-8"
        )
    )
    assert policy["schema"] == "proofpack.operator_policy.v1"
    assert "bytes" in policy["required_rails"]
    note = (policy.get("note") or "").lower()
    assert "not" in note and "pass" in note

    mcp_ex = json.loads(
        (ROOT / "examples" / "cursor-mcp.dup-labs.example.json").read_text(
            encoding="utf-8"
        )
    )
    servers = mcp_ex["mcpServers"]
    assert "dup-presenter" in servers
    assert "dup-proofpack" in servers
    assert servers["dup-presenter"] != servers["dup-proofpack"]
