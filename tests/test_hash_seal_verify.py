from pathlib import Path

import pytest

from proofpack.hashutil import sha256_bytes, sha256_file
from proofpack.manifest import parse_claim
from proofpack.seal import SealError, seal_path
from proofpack.verify import verify_pack


def test_sha256_bytes():
    assert sha256_bytes(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_seal_and_verify_ok(tmp_path: Path):
    f = tmp_path / "note.txt"
    f.write_text("hello proofpack", encoding="utf-8")
    digest, size = sha256_file(f)
    result = seal_path(
        f,
        claims=["model=local-test"],
        steps=["unit test seal"],
    )
    assert result.manifest.status == "sealed"
    assert result.manifest.content_sha256 == digest
    assert result.manifest.size_bytes == size
    assert (result.pack_dir / "manifest.json").is_file()
    v = verify_pack(result.pack_dir)
    assert v.ok
    assert v.verdict == "ok"


def test_verify_mismatch(tmp_path: Path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"one")
    pack = seal_path(f).pack_dir
    f.write_bytes(b"two")
    v = verify_pack(pack)
    assert not v.ok
    assert v.verdict == "mismatch"


def test_seal_missing_refuses(tmp_path: Path):
    with pytest.raises(SealError):
        seal_path(tmp_path / "nope.txt")


def test_parse_claim():
    c = parse_claim("model=ollama")
    assert c.key == "model"
    assert c.value == "ollama"
    assert c.kind == "claim"
    with pytest.raises(ValueError):
        parse_claim("nocolon")


def test_dry_run_no_write(tmp_path: Path):
    f = tmp_path / "x.txt"
    f.write_text("x", encoding="utf-8")
    r = seal_path(f, dry_run=True)
    assert not r.pack_dir.exists()
    assert r.manifest.content_sha256
