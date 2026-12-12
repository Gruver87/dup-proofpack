import json
from pathlib import Path

from proofpack.cli import main
from proofpack.dashboard.server import _hash_payload, _seal_payload, _verify_payload
from proofpack.mcp_server import TOOLS, _handle
from proofpack.packio import export_zip, import_zip
from proofpack.seal import seal_path
from proofpack.share import build_share_payload, share_markdown


def test_cli_doctor(capsys):
    assert main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "ProofPack" in out
    assert "proofpack.manifest.v1" in out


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
    assert shown["manifest_sha256"]


def test_cli_share(tmp_path, capsys):
    src = tmp_path / "s.txt"
    src.write_text("share\n", encoding="utf-8")
    assert main(["seal", str(src)]) == 0
    pack = tmp_path / "s.txt.proofpack"
    assert main(["share", str(pack), "--format", "md"]) == 0
    out = capsys.readouterr().out
    assert "does NOT prove" in out or "Does not prove" in out


def test_api_seal_verify(tmp_path):
    src = tmp_path / "a.txt"
    src.write_text("api\n", encoding="utf-8")
    body, code = _seal_payload(
        {
            "path": str(src),
            "dry_run": False,
            "confirm_write": True,
            "claims": ["k=v"],
        }
    )
    assert code == 200 and body["ok"] is True
    body2, code2 = _verify_payload({"pack": body["pack_dir"]})
    assert code2 == 200 and body2["ok"] is True
    assert "report" in body2
    h, hc = _hash_payload(str(src))
    assert hc == 200 and h["ok"] is True


def test_zip_roundtrip(tmp_path):
    src = tmp_path / "z.txt"
    src.write_text("zipme", encoding="utf-8")
    r = seal_path(src, embed=True, journal=False)
    z = export_zip(r.pack_dir)
    dest = import_zip(z, out=tmp_path / "imported.proofpack")
    assert (dest / "manifest.json").is_file()


def test_share_payload(tmp_path):
    src = tmp_path / "c.txt"
    src.write_text("card", encoding="utf-8")
    r = seal_path(src, journal=False)
    payload = build_share_payload(r.pack_dir)
    md = share_markdown(payload)
    assert "disclaimer" in json.dumps(payload).lower() or "DISCLAIMER" in md.upper() or "does NOT" in md


def test_mcp_tools_exist_and_dry_seal(tmp_path):
    names = {t["name"] for t in TOOLS}
    assert "proofpack_hash" in names
    assert "proofpack_seal_dry_run" in names
    assert "proofpack_seal" in names
    src = tmp_path / "m.txt"
    src.write_text("m\n", encoding="utf-8")
    out = _handle("proofpack_seal_dry_run", {"path": str(src)})
    assert "dry_run_only" in out["content"][0]["text"]
    assert not (tmp_path / "m.txt.proofpack").exists()
    refused = _handle("proofpack_seal", {"path": str(src), "confirm_write": False})
    assert "confirm_write" in refused["content"][0]["text"]
    sealed = _handle("proofpack_seal", {"path": str(src), "confirm_write": True})
    assert '"ok": true' in sealed["content"][0]["text"].lower() or '"ok": true' in sealed["content"][0]["text"]
