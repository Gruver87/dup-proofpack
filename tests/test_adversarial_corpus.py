"""Adversarial corpus — mutate packs offline; expect contradicted rails (no network)."""

from __future__ import annotations

import json
from pathlib import Path

from proofpack.evidence import CONTRADICTED, SATISFIED
from proofpack.manifest import load_manifest
from proofpack.scorecard import build_rail_scorecard
from proofpack.seal import seal_path
from proofpack.sign import generate_keypair, sign_manifest
from proofpack.verify import VERIFY_MISMATCH, verify_pack


def test_adversarial_bytes_mismatch(tmp_path: Path):
    src = tmp_path / "a.txt"
    src.write_text("honest-bytes\n", encoding="utf-8")
    pack = tmp_path / "a.proofpack"
    seal_path(src, out=pack, journal=False, close=True, embed=True)
    embedded = pack / src.name
    assert embedded.is_file()
    # verify prefers source_path when it still exists — remove so embed is checked
    src.unlink()
    embedded.write_text("tampered-bytes\n", encoding="utf-8")
    result = verify_pack(pack, journal=False)
    assert result.verdict == VERIFY_MISMATCH
    card = build_rail_scorecard(pack)
    assert card["rails"]["bytes"]["status"] == CONTRADICTED
    assert "pass" not in card


def test_adversarial_manifest_hash_break(tmp_path: Path):
    src = tmp_path / "b.txt"
    src.write_text("manifest-tamper\n", encoding="utf-8")
    pack = tmp_path / "b.proofpack"
    seal_path(src, out=pack, journal=False, close=True)
    man_path = pack / "manifest.json"
    data = json.loads(man_path.read_text(encoding="utf-8"))
    data["claims"] = [{"key": "injected", "value": "lie", "kind": "claim"}]
    # Keep recorded manifest_sha256 so body no longer matches
    man_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    card = build_rail_scorecard(pack)
    assert card["rails"]["manifest_hash"]["status"] == CONTRADICTED


def test_adversarial_burned_key_contradicts(tmp_path: Path, monkeypatch):
    key_dir = tmp_path / "keys"
    life = tmp_path / "key_lifecycle.jsonl"
    monkeypatch.setenv("PROOFPACK_KEY_LIFECYCLE", str(life))
    info = generate_keypair(key_dir=key_dir, force=True)
    src = tmp_path / "c.txt"
    src.write_text("signed\n", encoding="utf-8")
    pack = tmp_path / "c.proofpack"
    seal_path(src, out=pack, journal=False, close=True)
    # Re-sign with our key
    m = load_manifest(pack / "manifest.json")
    signed = sign_manifest(m, key_dir=key_dir)
    from proofpack.manifest import save_manifest

    save_manifest(pack / "manifest.json", signed)

    from proofpack.key_lifecycle import append_lifecycle_event

    append_lifecycle_event(
        public_key_hex=info.public_key_hex,
        event="burn",
        reason="adversarial corpus",
        path=life,
    )
    card = build_rail_scorecard(pack, lifecycle_path=life)
    assert card["rails"]["key_status"]["status"] == CONTRADICTED
    ids = {t["id"] for t in card["still_attackable"]}
    assert "signing_key_burned" in ids


def test_adversarial_policy_gate_fails_on_unavailable_ots(tmp_path: Path):
    src = tmp_path / "d.txt"
    src.write_text("policy\n", encoding="utf-8")
    pack = tmp_path / "d.proofpack"
    seal_path(src, out=pack, journal=False, close=True)
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps(
            {
                "schema": "proofpack.operator_policy.v1",
                "required_rails": ["bytes", "ots"],
                "note": "lab policy — ots required",
            }
        ),
        encoding="utf-8",
    )
    from proofpack.policy_gate import evaluate_policy_gate

    result = evaluate_policy_gate(pack, policy)
    assert result["contract_met"] is False
    failed = {f["rail"] for f in result["failed_rails"]}
    assert "ots" in failed
    assert "pass" not in result
    assert result["rails"]["bytes"]["status"] == SATISFIED
