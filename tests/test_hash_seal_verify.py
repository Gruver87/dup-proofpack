from pathlib import Path

import pytest

from proofpack.hashutil import sha256_file, sha256_text
from proofpack.manifest import Manifest, parse_claim
from proofpack.seal import SealError, seal_path
from proofpack.verify import VERIFY_MISMATCH, VERIFY_OK, verify_pack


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
    )
    assert result.manifest.status == "sealed"
    assert result.manifest_path.is_file()
    assert result.manifest.claims[0].key == "model"
    v = verify_pack(result.pack_dir)
    assert v.verdict == VERIFY_OK
    assert v.ok


def test_verify_mismatch(tmp_path: Path):
    src = tmp_path / "clip.txt"
    src.write_text("v1\n", encoding="utf-8")
    result = seal_path(src)
    src.write_text("v2-changed\n", encoding="utf-8")
    v = verify_pack(result.pack_dir)
    assert v.verdict == VERIFY_MISMATCH
    assert not v.ok


def test_seal_missing_refused(tmp_path: Path):
    with pytest.raises(SealError):
        seal_path(tmp_path / "nope.bin")


def test_dry_run_writes_nothing(tmp_path: Path):
    src = tmp_path / "x.txt"
    src.write_text("x", encoding="utf-8")
    out = tmp_path / "out.proofpack"
    r = seal_path(src, out=out, dry_run=True)
    assert r.dry_run
    assert not out.exists()


def test_manifest_json_roundtrip():
    m = Manifest(status="sealed", content_sha256="abc", size_bytes=1)
    data = m.to_dict()
    m2 = Manifest.from_dict(data)
    assert m2.content_sha256 == "abc"
    assert "PASS" not in m.notes.upper() or "never" in m.notes.lower()
