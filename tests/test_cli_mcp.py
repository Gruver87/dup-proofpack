from pathlib import Path

from proofpack.cli import main
from proofpack.mcp_server import TOOLS, _handle


def test_cli_doctor(capsys):
    assert main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "proofpack.manifest.v1" in out


def test_cli_seal_verify(tmp_path: Path, capsys):
    f = tmp_path / "doc.txt"
    f.write_text("cli", encoding="utf-8")
    assert main(["seal", str(f), "--claim", "src=test"]) == 0
    pack = f.parent / f"{f.name}.proofpack"
    assert pack.is_dir()
    assert main(["verify", str(pack)]) == 0
    assert main(["show", str(pack)]) == 0


def test_mcp_tools_exist():
    names = {t["name"] for t in TOOLS}
    assert "proofpack_hash" in names
    assert "proofpack_verify" in names
    assert "proofpack_seal_dry_run" in names


def test_mcp_hash_and_dry(tmp_path: Path):
    f = tmp_path / "m.txt"
    f.write_text("mcp", encoding="utf-8")
    out = _handle("proofpack_hash", {"path": str(f)})
    assert "sha256" in out["content"][0]["text"]
    dry = _handle("proofpack_seal_dry_run", {"path": str(f)})
    assert "dry_run_only" in dry["content"][0]["text"]
    assert not (tmp_path / f"{f.name}.proofpack").exists()
