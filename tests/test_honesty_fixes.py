"""Honesty fixes — policy thresholds, abort marker, MCP schema."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from proofpack.mcp_server import TOOLS
from proofpack.paths import find_pack_manifest
from proofpack.policy_gate import PolicyGateError, normalize_operator_policy
from proofpack.seal import PROFILE_HYBRID, SealError, _abort_hybrid_pack, seal_path


def test_policy_refuses_witness_without_threshold():
    with pytest.raises(PolicyGateError, match="witness_threshold"):
        normalize_operator_policy(
            {
                "schema": "proofpack.operator_policy.v1",
                "required_rails": ["bytes", "witness"],
            }
        )


def test_policy_refuses_dup_tip_without_quorum():
    with pytest.raises(PolicyGateError, match="tip_quorum"):
        normalize_operator_policy(
            {
                "schema": "proofpack.operator_policy.v1",
                "required_rails": ["bytes", "dup_tip"],
            }
        )


def test_policy_accepts_explicit_thresholds():
    pol = normalize_operator_policy(
        {
            "schema": "proofpack.operator_policy.v1",
            "required_rails": ["bytes", "witness", "dup_tip"],
            "witness_threshold": 2,
            "tip_quorum": 2,
            "note": "lab",
        }
    )
    assert pol["witness_threshold"] == 2
    assert pol["tip_quorum"] == 2


def test_hybrid_abort_leaves_marker(tmp_path: Path):
    pack = tmp_path / "partial.proofpack"
    pack.mkdir()
    (pack / "manifest.json").write_text("{}", encoding="utf-8")
    _abort_hybrid_pack(pack, PROFILE_HYBRID)
    aborted = tmp_path / "partial.proofpack.ABORTED"
    assert aborted.is_dir()
    assert (aborted / "ABORTED.json").is_file()
    marker = json.loads((aborted / "ABORTED.json").read_text(encoding="utf-8"))
    assert marker["schema"] == "proofpack.aborted.v1"
    with pytest.raises(FileNotFoundError, match="aborted"):
        find_pack_manifest(aborted)


def test_anti_rewrite_aborted_pack(tmp_path: Path):
    f = tmp_path / "a.txt"
    f.write_text("x\n", encoding="utf-8")
    out = tmp_path / "taken.proofpack"
    out.mkdir()
    (out / "ABORTED.json").write_text(
        '{"schema":"proofpack.aborted.v1"}\n', encoding="utf-8"
    )
    with pytest.raises(SealError, match="anti-rewrite"):
        seal_path(f, out=out, close=True)


def test_mcp_still_attackable_items_are_objects():
    for name in ("proofpack_redteam", "proofpack_scorecard"):
        tool = next(t for t in TOOLS if t["name"] == name)
        items = tool["outputSchema"]["properties"]["still_attackable"]["items"]
        assert items["type"] == "object", name
        assert "adversary_can" in (items.get("properties") or {})


def test_mcp_verify_exposes_honesty_fields():
    tool = next(t for t in TOOLS if t["name"] == "proofpack_verify")
    props = tool["outputSchema"]["properties"]
    assert "residual_count" in props
    assert "does_not_prove" in props
