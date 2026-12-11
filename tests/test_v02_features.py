from pathlib import Path

from proofpack.cli import main
from proofpack.packio import export_zip
from proofpack.presets import apply_preset, list_presets
from proofpack.seal import seal_directory, seal_path
from proofpack.sign import generate_keypair
from proofpack.verify import verify_pack


def test_presets_listed():
    assert "agent" in list_presets()
    claims, steps = apply_preset("agent", claims=["model=x"])
    assert any(c.startswith("kind=") for c in claims)
    assert any(c.startswith("model=") for c in claims)
    assert steps


def test_seal_dir(tmp_path: Path):
    d = tmp_path / "shots"
    d.mkdir()
    (d / "a.png").write_bytes(b"PNG1")
    (d / "b.png").write_bytes(b"PNG2")
    (d / "note.txt").write_text("x", encoding="utf-8")
    r = seal_directory(d, pattern="*.png", embed=True, journal=False)
    assert len(r.manifest.files) == 2
    assert verify_pack(r.pack_dir, journal=False).ok


def test_cli_embed_zip(tmp_path: Path, capsys):
    src = tmp_path / "f.txt"
    src.write_text("embed-zip", encoding="utf-8")
    assert main(["seal", str(src), "--embed", "--zip"]) == 0
    pack = tmp_path / "f.txt.proofpack"
    assert (pack / "f.txt").is_file()
    assert Path(str(pack) + ".zip").is_file()
    capsys.readouterr()


def test_cli_keygen_and_sign(tmp_path: Path, monkeypatch, capsys):
    kd = tmp_path / "keys"
    monkeypatch.setenv("USERPROFILE", str(tmp_path))  # best-effort; we pass key_dir in API
    info = generate_keypair(key_dir=kd)
    assert info.public_key_hex
    src = tmp_path / "g.txt"
    src.write_text("g", encoding="utf-8")
    # seal with sign via API using key_dir through seal_path + sign_manifest path
    from proofpack.seal import seal_path
    from proofpack.sign import sign_manifest
    from proofpack.manifest import save_manifest
    from proofpack.report import build_honesty_report

    r = seal_path(src, journal=False)
    sign_manifest(r.manifest, key_dir=kd)
    save_manifest(r.manifest_path, r.manifest)
    v = verify_pack(r.pack_dir, journal=False)
    report = build_honesty_report(v)
    assert report.signature_verdict == "valid"
