"""v0.7 peer-borrowed mechanics under DUP honesty strategy."""

from __future__ import annotations

import json
from pathlib import Path

from proofpack.evidence import SATISFIED, UNAVAILABLE, build_evidence_triad
from proofpack.intoto_export import PREDICATE_TYPE, build_honesty_statement
from proofpack.manifest import load_manifest, save_manifest
from proofpack.registry import register_seal
from proofpack.registry_proof import (
    build_inclusion_for_event,
    verify_inclusion_path,
    verify_pack_inclusion,
)
from proofpack.report import build_honesty_report, integrity_ok
from proofpack.seal import seal_path
from proofpack.sign import add_witness, generate_keypair, sign_manifest, verify_witnesses
from proofpack.verify import verify_pack


def test_evidence_triad_distinguishes_unavailable(tmp_path: Path):
    triad = build_evidence_triad(
        bytes_verdict="ok",
        manifest_hash_ok=True,
        merkle_ok=None,
        signature_verdict="unsigned",
        witness_valid=0,
        witness_invalid=0,
        witness_threshold=2,
        temporal_status="unanchored",
        tip_state="absent",
        registry_present=False,
        residual_count=5,
    )
    assert triad["rails"]["signature"]["status"] == UNAVAILABLE
    assert triad["rails"]["witness"]["status"] == UNAVAILABLE
    assert triad["rails"]["ots"]["status"] == UNAVAILABLE
    assert triad["rails"]["attack_surface"]["status"] == SATISFIED
    assert triad["counts"][UNAVAILABLE] >= 3


def test_registry_inclusion_roundtrip(tmp_path: Path):
    reg = tmp_path / "seal_registry.jsonl"
    row = register_seal(
        content_sha256="a" * 64,
        manifest_sha256="b" * 64,
        sealed_at_claim="2026-01-01T00:00:00+00:00",
        pack_dir=str(tmp_path / "p"),
        path=reg,
    )
    # second event so tree has size > 1
    register_seal(
        content_sha256="c" * 64,
        manifest_sha256="d" * 64,
        sealed_at_claim="2026-01-02T00:00:00+00:00",
        pack_dir=str(tmp_path / "q"),
        path=reg,
    )
    inc = build_inclusion_for_event(str(row["event_sha256"]), path=reg)
    assert inc is not None
    assert inc.tree_size >= 2
    assert verify_inclusion_path(
        inc.event_sha256, inc.leaf_index, inc.tree_size, inc.path, inc.merkle_root
    )


def test_seal_writes_inclusion_and_verify(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(
        "proofpack.registry.default_registry_path", lambda: tmp_path / "reg.jsonl"
    )
    monkeypatch.setattr(
        "proofpack.registry_proof.default_registry_path", lambda: tmp_path / "reg.jsonl"
    )
    f = tmp_path / "x.txt"
    f.write_text("inc\n", encoding="utf-8")
    r = seal_path(
        f,
        out=tmp_path / "x.proofpack",
        journal=False,
        register=True,
        registry_path=tmp_path / "reg.jsonl",
        close=True,
    )
    assert (r.pack_dir / "registry_inclusion.json").is_file()
    check = verify_pack_inclusion(r.pack_dir)
    assert check["ok"] is True
    assert check["status"] == SATISFIED
    result = verify_pack(r.pack_dir, journal=False)
    report = build_honesty_report(result)
    assert integrity_ok(report)
    assert report.evidence_triad["rails"]["registry"]["status"] == SATISFIED
    assert report.registry_inclusion.get("status") == SATISFIED


def test_witness_threshold_quorum(tmp_path: Path):
    kd1 = tmp_path / "k1"
    kd2 = tmp_path / "k2"
    generate_keypair(key_dir=kd1, force=True)
    generate_keypair(key_dir=kd2, force=True)
    f = tmp_path / "w.txt"
    f.write_text("wit\n", encoding="utf-8")
    r = seal_path(
        f,
        out=tmp_path / "w.proofpack",
        journal=False,
        register=False,
        close=True,
    )
    man_path = r.manifest_path
    m = load_manifest(man_path)
    sign_manifest(m, key_dir=kd1)
    add_witness(m, key_dir=kd2)
    save_manifest(man_path, m)

    allow = tmp_path / "allow.json"
    allow.write_text(
        json.dumps(
            [
                (kd1 / "ed25519.pub").read_text(encoding="utf-8").strip(),
                (kd2 / "ed25519.pub").read_text(encoding="utf-8").strip(),
            ]
        ),
        encoding="utf-8",
    )
    from proofpack.sign import load_authorized_witness_keys

    auth = load_authorized_witness_keys(allow)
    # threshold counts *witnesses* only (not local sig) — need 1 witness for thr=1
    wit = verify_witnesses(m, threshold=1, authorized=auth)
    assert wit["quorum_ok"] is True
    wit2 = verify_witnesses(m, threshold=2, authorized=auth)
    assert wit2["quorum_ok"] is False  # only one witness signature


def test_export_intoto_honesty_predicate(tmp_path: Path):
    f = tmp_path / "i.txt"
    f.write_text("intoto\n", encoding="utf-8")
    r = seal_path(f, out=tmp_path / "i.proofpack", journal=False, register=False, close=True)
    stmt = build_honesty_statement(r.pack_dir)
    assert stmt["_type"].startswith("https://in-toto.io/Statement/")
    assert stmt["predicateType"] == PREDICATE_TYPE
    assert "sha256" in stmt["subject"][0]["digest"]
    pred = stmt["predicate"]
    assert "still_attackable" in pred
    assert "evidence_triad" in pred
    assert "slsa.dev" not in json.dumps(pred).lower()
    assert "buildLevel" not in pred
    assert "not slsa" in pred["note"].lower()
