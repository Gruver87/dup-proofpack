from pathlib import Path

import pytest

from proofpack.hashutil import sha256_file, sha256_text
from proofpack.manifest import Manifest, compute_manifest_sha256, finalize_manifest, parse_claim
from proofpack.report import build_honesty_report, integrity_ok
from proofpack.seal import SealError, seal_path, seal_paths, seal_text
from proofpack.sign import generate_keypair, sign_manifest, verify_signature
from proofpack.verify import VERIFY_MISMATCH, VERIFY_OK, verify_pack
from proofpack import SIG_VALID, VERIFY_OK as V_OK


def test_sha256_stable(tmp_path: Path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"hello-proofpack")
    d1, n1 = sha256_file(f)
    d2, n2 = sha256_file(f)
    assert d1 == d2
    assert n1 == n2 == 15
    td, tn = sha256_text("hello-proofpack")
    assert td == d1
    assert tn == 15


def test_parse_claim():
    c = parse_claim("model=local")
    assert c.key == "model" and c.value == "local" and c.kind == "claim"
    with pytest.raises(ValueError):
        parse_claim("nocolon")


def test_seal_and_verify_ok(tmp_path: Path):
    src = tmp_path / "clip.txt"
    src.write_text("agent output v1\n", encoding="utf-8")
    result = seal_path(
        src,
        claims=["model=demo"],
        steps=["local render"],
        journal=False,
    )
    assert result.manifest.status == "sealed"
    assert result.manifest.manifest_sha256
    assert result.manifest_path.is_file()
    assert result.manifest.claims[0].key == "model"
    v = verify_pack(result.pack_dir, journal=False)
    assert v.verdict == VERIFY_OK
    assert v.ok
    report = build_honesty_report(v)
    assert integrity_ok(report)
    assert "authorship" in " ".join(report.does_not_prove).lower() or any(
        "authorship" in x for x in report.does_not_prove
    )


def test_manifest_sha256_detects_tamper(tmp_path: Path):
    src = tmp_path / "t.txt"
    src.write_text("x", encoding="utf-8")
    r = seal_path(src, journal=False)
    assert r.manifest.manifest_sha256 == compute_manifest_sha256(r.manifest)
    r.manifest.claims.append(parse_claim("evil=1"))
    assert compute_manifest_sha256(r.manifest) != r.manifest.manifest_sha256


def test_verify_mismatch(tmp_path: Path):
    src = tmp_path / "clip.txt"
    src.write_text("v1\n", encoding="utf-8")
    result = seal_path(src, journal=False)
    src.write_text("v2-changed\n", encoding="utf-8")
    v = verify_pack(result.pack_dir, journal=False)
    assert v.verdict == VERIFY_MISMATCH
    assert not v.ok


def test_seal_missing_refused(tmp_path: Path):
    with pytest.raises(SealError):
        seal_path(tmp_path / "nope.bin", journal=False)


def test_dry_run_writes_nothing(tmp_path: Path):
    src = tmp_path / "x.txt"
    src.write_text("x", encoding="utf-8")
    out = tmp_path / "out.proofpack"
    r = seal_path(src, out=out, dry_run=True, journal=False)
    assert r.dry_run
    assert not out.exists()


def test_embed_and_verify_without_source(tmp_path: Path):
    src = tmp_path / "e.txt"
    src.write_text("embedded\n", encoding="utf-8")
    r = seal_path(src, embed=True, journal=False)
    src.unlink()
    v = verify_pack(r.pack_dir, journal=False)
    assert v.verdict == V_OK


def test_batch_seal(tmp_path: Path):
    a = tmp_path / "a.txt"
    b = tmp_path / "b.txt"
    a.write_text("A", encoding="utf-8")
    b.write_text("B", encoding="utf-8")
    out = tmp_path / "batch.proofpack"
    r = seal_paths([a, b], out=out, embed=True, journal=False)
    assert len(r.manifest.files) == 2
    v = verify_pack(out, journal=False)
    assert v.ok


def test_stdin_seal_preset(tmp_path: Path):
    out = tmp_path / "stdin.proofpack"
    r = seal_text("hello agent", out=out, preset="agent", journal=False)
    assert r.manifest.embedded
    assert any(c.key == "kind" for c in r.manifest.claims)
    v = verify_pack(out, journal=False)
    assert v.ok


def test_local_sign(tmp_path: Path):
    kd = tmp_path / "keys"
    generate_keypair(key_dir=kd)
    src = tmp_path / "s.txt"
    src.write_text("signed", encoding="utf-8")
    r = seal_path(src, journal=False)
    sign_manifest(r.manifest, key_dir=kd)
    assert verify_signature(r.manifest) == SIG_VALID
    from proofpack.manifest import save_manifest

    save_manifest(r.manifest_path, r.manifest)
    v = verify_pack(r.pack_dir, journal=False)
    report = build_honesty_report(v)
    assert report.signature_verdict == SIG_VALID
    assert any("Ed25519" in p or "signed" in p.lower() for p in report.proves)


def test_manifest_json_roundtrip():
    m = Manifest(status="sealed", content_sha256="abc", size_bytes=1)
    finalize_manifest(m)
    data = m.to_dict()
    m2 = Manifest.from_dict(data)
    assert m2.content_sha256 == "abc"
    assert m2.manifest_sha256 == m.manifest_sha256
    assert "never" in m.notes.lower()
