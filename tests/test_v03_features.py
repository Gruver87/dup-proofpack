from pathlib import Path

import pytest

from proofpack.agent import structured_agent_claims
from proofpack.diff import diff_packs
from proofpack.journal import append_event, verify_journal
from proofpack.merkle import merkle_root_hex
from proofpack.manifest import FileEntry
from proofpack.policy import PolicyError, check_claims_and_steps, policy_check_payload
from proofpack.report import build_honesty_report, integrity_ok
from proofpack.seal import SealError, close_pack, seal_path, seal_paths
from proofpack.sign import add_witness, generate_keypair, sign_manifest
from proofpack.manifest import save_manifest
from proofpack.verify import verify_pack
from proofpack.cli import main
from proofpack.mcp_server import TOOLS, _handle
from proofpack.watch import watch_pack


def test_policy_refuses_pass():
    with pytest.raises(PolicyError):
        check_claims_and_steps(["status=PASS"], None)
    bad = policy_check_payload(["verdict=authentic"], [])
    assert bad["refused"] is True
    ok = policy_check_payload(["model=local"], ["sealed offline"])
    assert ok["ok"] is True


def test_seal_refuses_dishonest_claim(tmp_path: Path):
    f = tmp_path / "a.txt"
    f.write_text("x", encoding="utf-8")
    with pytest.raises(SealError):
        seal_path(f, claims=["origin=human-made"], journal=False)


def test_capture_complete_without_close_incomplete(tmp_path: Path):
    f = tmp_path / "t.txt"
    f.write_text("run", encoding="utf-8")
    r = seal_path(f, claims=["capture=complete"], journal=False)
    assert r.manifest.status == "incomplete"
    assert r.manifest.session_closed is False
    v = verify_pack(r.pack_dir, journal=False)
    report = build_honesty_report(v)
    assert report.scope_dishonest is True
    assert integrity_ok(report) is False


def test_close_pack(tmp_path: Path):
    f = tmp_path / "t.txt"
    f.write_text("run", encoding="utf-8")
    r = seal_path(f, claims=["capture=complete"], journal=False)
    c = close_pack(r.pack_dir, journal=False)
    assert c.manifest.session_closed is True
    assert c.manifest.status == "sealed"
    v = verify_pack(r.pack_dir, journal=False)
    report = build_honesty_report(v)
    assert report.scope_dishonest is False
    assert integrity_ok(report)


def test_lineage_and_diff(tmp_path: Path):
    f = tmp_path / "x.txt"
    f.write_text("same", encoding="utf-8")
    a = seal_path(f, claims=["n=1"], journal=False)
    b = seal_path(
        f,
        out=tmp_path / "b.proofpack",
        claims=["n=2"],
        prev=a.pack_dir,
        journal=False,
    )
    assert b.manifest.prev_manifest_sha256 == a.manifest.manifest_sha256
    d = diff_packs(a.pack_dir, b.pack_dir)
    assert d["same_content_sha256"] is True
    assert d["same_manifest_sha256"] is False
    assert "n=1" in d["claims_only_a"][0] or any("n=1" in x for x in d["claims_only_a"])


def test_merkle_batch(tmp_path: Path):
    a = tmp_path / "a.bin"
    b = tmp_path / "b.bin"
    a.write_bytes(b"1")
    b.write_bytes(b"2")
    r = seal_paths([a, b], out=tmp_path / "batch.proofpack", embed=True, journal=False)
    assert r.manifest.files_merkle_root
    assert r.manifest.files_merkle_root == merkle_root_hex(r.manifest.files)
    v = verify_pack(r.pack_dir, journal=False)
    report = build_honesty_report(v)
    assert report.merkle_ok is True
    assert report.evidence_class == "hash_only"


def test_witness_evidence_class(tmp_path: Path):
    k1 = tmp_path / "k1"
    k2 = tmp_path / "k2"
    generate_keypair(key_dir=k1)
    generate_keypair(key_dir=k2)
    f = tmp_path / "w.txt"
    f.write_text("w", encoding="utf-8")
    r = seal_path(f, journal=False)
    sign_manifest(r.manifest, key_dir=k1)
    add_witness(r.manifest, key_dir=k2)
    save_manifest(r.manifest_path, r.manifest)
    v = verify_pack(r.pack_dir, journal=False)
    report = build_honesty_report(v)
    assert report.evidence_class == "signed_witness"
    assert integrity_ok(report)


def test_chained_journal(tmp_path: Path):
    jp = tmp_path / "journal.jsonl"
    append_event({"action": "seal", "status": "sealed"}, path=jp)
    append_event({"action": "verify", "verdict": "ok"}, path=jp)
    result = verify_journal(path=jp)
    assert result["ok"] is True
    assert result["events"] == 2
    # tamper
    text = jp.read_text(encoding="utf-8")
    jp.write_text(text.replace("sealed", "SEALED"), encoding="utf-8")
    bad = verify_journal(path=jp)
    assert bad["ok"] is False


def test_agent_structured_claims():
    claims = structured_agent_claims(prompt="hi", response="yo", session_id="s1", model="local")
    assert any(c.startswith("prompt_sha256=") for c in claims)
    assert any(c.startswith("session_id=s1") for c in claims)


def test_gap_recorded(tmp_path: Path):
    f = tmp_path / "g.txt"
    f.write_text("g", encoding="utf-8")
    r = seal_path(f, gaps=["LOG_DROP=tool output missing"], close=True, journal=False)
    assert len(r.manifest.gaps) == 1
    assert r.manifest.gaps[0].code == "LOG_DROP"


def test_embed_blocks_exe(tmp_path: Path):
    f = tmp_path / "evil.exe"
    f.write_bytes(b"MZ")
    with pytest.raises(SealError):
        seal_path(f, embed=True, journal=False)
    r = seal_path(f, embed=True, allow_exec=True, journal=False)
    assert r.manifest.embedded


def test_watch_once(tmp_path: Path):
    f = tmp_path / "w.txt"
    f.write_text("ok", encoding="utf-8")
    r = seal_path(f, journal=False)
    assert watch_pack(r.pack_dir, once=True) == 0
    f.write_text("changed", encoding="utf-8")
    assert watch_pack(r.pack_dir, once=True) == 1


def test_sidecar_manifest_sha256(tmp_path: Path):
    f = tmp_path / "s.txt"
    f.write_text("s", encoding="utf-8")
    r = seal_path(f, journal=False)
    side = r.pack_dir / "manifest_sha256.txt"
    assert side.is_file()
    assert side.read_text(encoding="utf-8").strip() == r.manifest.manifest_sha256


def test_mcp_new_tools():
    names = {t["name"] for t in TOOLS}
    assert "proofpack_diff" in names
    assert "proofpack_journal_verify" in names
    assert "proofpack_policy_check" in names
    out = _handle("proofpack_policy_check", {"claims": ["x=PASS"]})
    assert "refuse" in out["content"][0]["text"].lower() or "PASS" in out["content"][0]["text"]


def test_cli_diff(tmp_path: Path, capsys):
    f = tmp_path / "c.txt"
    f.write_text("c", encoding="utf-8")
    assert main(["seal", str(f), "-o", str(tmp_path / "p1.proofpack")]) == 0
    assert main(["seal", str(f), "-o", str(tmp_path / "p2.proofpack"), "--claim", "k=v"]) == 0
    capsys.readouterr()
    assert main(["diff", str(tmp_path / "p1.proofpack"), str(tmp_path / "p2.proofpack")]) == 0
    out = capsys.readouterr().out
    assert "same_content_sha256" in out
