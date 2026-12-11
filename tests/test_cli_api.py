import json

from proofpack.cli import main
from proofpack.dashboard.server import _hash_payload, _seal_payload, _verify_payload
from proofpack.mcp_server import TOOLS, _handle


def test_cli_doctor(capsys):
    assert main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "ProofPack" in out


def test_cli_seal_verify_roundtrip(tmp_path, capsys):
    src = tmp_path / "doc.txt"
    src.write_text("proof\n", encoding="utf-8")
    assert main(["seal", str(src), "--claim", "who=test"]) == 0
    pack = tmp_path / "doc.txt.proofpack"
    assert pack.is_dir()
    assert main(["verify", str(pack)]) == 0
    capsys.readouterr()
    assert main(["show", str(pack), "--json"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["status"] == "sealed"
    assert shown["claims"][0]["key"] == "who"


def test_api_seal_verify(tmp_path):
    src = tmp_path / "a.txt"
    src.write_text("api\n", encoding="utf-8")
    body, code = _seal_payload({"path": str(src), "dry_run": False, "claims": ["k=v"]})
    assert code == 200 and body["ok"] is True
    body2, code2 = _verify_payload({"pack": body["pack_dir"]})
    assert code2 == 200 and body2["ok"] is True
    h, hc = _hash_payload(str(src))
    assert hc == 200 and h["ok"] is True


def test_mcp_tools_exist_and_dry_seal(tmp_path):
    names = {t["name"] for t in TOOLS}
    assert "proofpack_hash" in names
    assert "proofpack_seal_dry_run" in names
    src = tmp_path / "m.txt"
    src.write_text("m\n", encoding="utf-8")
    out = _handle("proofpack_seal_dry_run", {"path": str(src)})
    assert "dry_run_only" in out["content"][0]["text"]
    assert not (tmp_path / "m.txt.proofpack").exists()
