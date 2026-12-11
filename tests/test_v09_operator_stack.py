"""v0.9 operator stack — policy gate, key lifecycle, lineage, MCP scorecard."""

from __future__ import annotations

import json
from pathlib import Path

from proofpack.cli import main
from proofpack.evidence import SATISFIED, UNAVAILABLE
from proofpack.key_lifecycle import (
    append_lifecycle_event,
    inspect_key_status,
    is_pubkey_burned,
)
from proofpack.lineage import audit_lineage
from proofpack.mcp_server import TOOLS, _handle
from proofpack.policy_gate import evaluate_policy_gate, load_operator_policy
from proofpack.scorecard import build_rail_scorecard
from proofpack.seal import seal_path
from proofpack.sign import generate_keypair, sign_manifest
from proofpack.manifest import load_manifest, save_manifest


def test_policy_load_and_met_bytes(tmp_path: Path):
    src = tmp_path / "p.txt"
    src.write_text("policy-ok\n", encoding="utf-8")
    pack = tmp_path / "p.proofpack"
    seal_path(src, out=pack, journal=False, close=True)
    policy_path = tmp_path / "op.json"
    policy_path.write_text(
        json.dumps(
            {
                "schema": "proofpack.operator_policy.v1",
                "required_rails": ["bytes", "attack_surface"],
            }
        ),
        encoding="utf-8",
    )
    pol = load_operator_policy(policy_path)
    assert pol["required_rails"] == ["bytes", "attack_surface"]
    result = evaluate_policy_gate(pack, policy_path)
    assert result["contract_met"] is True
    assert "pass" not in result
    assert "score" not in result


def test_lineage_chain_satisfied(tmp_path: Path):
    a = tmp_path / "a.txt"
    a.write_text("one\n", encoding="utf-8")
    pack_a = tmp_path / "a.proofpack"
    seal_path(a, out=pack_a, journal=False, close=True)
    b = tmp_path / "b.txt"
    b.write_text("two\n", encoding="utf-8")
    pack_b = tmp_path / "b.proofpack"
    seal_path(b, out=pack_b, journal=False, close=True, prev=pack_a)
    audit = audit_lineage(pack_b, search_roots=[tmp_path])
    assert audit["rail"]["status"] == SATISFIED
    assert audit["hop_count"] >= 2
    card = build_rail_scorecard(pack_b, search_roots=[tmp_path])
    assert card["rails"]["lineage"]["status"] == SATISFIED
    assert isinstance(card.get("temporal_discord"), list)


def test_lineage_unchained_unavailable(tmp_path: Path):
    f = tmp_path / "solo.txt"
    f.write_text("solo\n", encoding="utf-8")
    pack = tmp_path / "solo.proofpack"
    seal_path(f, out=pack, journal=False, close=True)
    audit = audit_lineage(pack)
    assert audit["rail"]["status"] == UNAVAILABLE


def test_key_burn_and_status(tmp_path: Path, monkeypatch):
    key_dir = tmp_path / "keys"
    life = tmp_path / "life.jsonl"
    monkeypatch.setenv("PROOFPACK_KEY_LIFECYCLE", str(life))
    info = generate_keypair(key_dir=key_dir, force=True)
    assert not is_pubkey_burned(info.public_key_hex, path=life)
    append_lifecycle_event(
        public_key_hex=info.public_key_hex,
        event="burn",
        reason="unit",
        path=life,
    )
    assert is_pubkey_burned(info.public_key_hex, path=life)
    src = tmp_path / "k.txt"
    src.write_text("k\n", encoding="utf-8")
    pack = tmp_path / "k.proofpack"
    seal_path(src, out=pack, journal=False, close=True)
    m = sign_manifest(load_manifest(pack / "manifest.json"), key_dir=key_dir)
    save_manifest(pack / "manifest.json", m)
    rail = inspect_key_status(m, path=life)
    assert rail["status"] == "contradicted"


def test_mcp_scorecard_and_require(tmp_path: Path):
    names = {t["name"] for t in TOOLS}
    assert "proofpack_scorecard" in names
    assert "proofpack_require" in names
    assert "proofpack_lineage" in names
    f = tmp_path / "m.txt"
    f.write_text("mcp-sc\n", encoding="utf-8")
    pack = tmp_path / "m.proofpack"
    seal_path(f, out=pack, journal=False, close=True)
    out = _handle("proofpack_scorecard", {"pack": str(pack)})
    payload = json.loads(out["content"][0]["text"])
    assert payload["ok"] is True
    assert payload["schema"] == "proofpack.rail_scorecard.v1"
    assert "pass" not in payload
    policy = tmp_path / "pol.json"
    policy.write_text(
        json.dumps(
            {
                "schema": "proofpack.operator_policy.v1",
                "required_rails": ["bytes"],
            }
        ),
        encoding="utf-8",
    )
    req = _handle(
        "proofpack_require",
        {"pack": str(pack), "policy": str(policy)},
    )
    req_payload = json.loads(req["content"][0]["text"])
    assert req_payload["contract_met"] is True


def test_cli_require_and_lineage(tmp_path: Path, monkeypatch, capsys):
    f = tmp_path / "cli.txt"
    f.write_text("cli\n", encoding="utf-8")
    pack = tmp_path / "cli.proofpack"
    seal_path(f, out=pack, journal=False, close=True)
    policy = tmp_path / "pol.json"
    policy.write_text(
        json.dumps(
            {
                "schema": "proofpack.operator_policy.v1",
                "required_rails": ["bytes"],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        "sys.argv",
        ["proofpack", "require", str(pack), "--policy", str(policy), "--json"],
    )
    assert main() == 0
    out = json.loads(capsys.readouterr().out)
    assert out["contract_met"] is True
    monkeypatch.setattr(
        "sys.argv",
        ["proofpack", "lineage", str(pack), "--json"],
    )
    assert main() == 0
    lin = json.loads(capsys.readouterr().out)
    assert lin["schema"] == "proofpack.lineage_audit.v1"
