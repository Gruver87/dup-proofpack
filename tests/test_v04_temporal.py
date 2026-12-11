from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from proofpack.registry import RegistryError, check_backdate, register_seal, verify_registry
from proofpack.seal import SealError, seal_path
from proofpack.temporal import commitment_sha256, load_temporal
from proofpack.report import build_honesty_report
from proofpack.verify import verify_pack


def test_refuse_pack_overwrite(tmp_path: Path):
    f = tmp_path / "a.txt"
    f.write_text("v1", encoding="utf-8")
    seal_path(f, journal=False, register=False)
    with pytest.raises(SealError, match="anti-rewrite"):
        seal_path(f, journal=False, register=False)
    # replace allowed
    r = seal_path(f, journal=False, register=False, allow_replace=True)
    assert r.manifest.content_sha256


def test_registry_refuses_backdate(tmp_path: Path):
    reg = tmp_path / "reg.jsonl"
    now = datetime.now(timezone.utc)
    register_seal(
        content_sha256="aa" * 32,
        manifest_sha256="bb" * 32,
        sealed_at_claim=now.isoformat(),
        pack_dir=str(tmp_path / "p1"),
        path=reg,
    )
    past = (now - timedelta(days=30)).isoformat()
    with pytest.raises(RegistryError, match="backdate"):
        check_backdate(
            content_sha256="aa" * 32,
            sealed_at_claim=past,
            prev_manifest_sha256=None,
            path=reg,
        )
    # lineage allows
    check_backdate(
        content_sha256="aa" * 32,
        sealed_at_claim=past,
        prev_manifest_sha256="bb" * 32,
        path=reg,
    )


def test_seal_writes_temporal(tmp_path: Path):
    f = tmp_path / "t.txt"
    f.write_text("temporal", encoding="utf-8")
    reg = tmp_path / "reg.jsonl"
    r = seal_path(f, journal=False, register=True, registry_path=reg)
    assert (r.pack_dir / "temporal.json").is_file()
    assert (r.pack_dir / "commitment.bin").is_file()
    st = load_temporal(r.pack_dir)
    assert st is not None
    assert st.commitment_sha256 == commitment_sha256(
        r.manifest.manifest_sha256 or "", r.manifest.content_sha256 or ""
    )
    assert st.registry_event_sha256
    assert verify_registry(path=reg)["ok"] is True
    v = verify_pack(r.pack_dir, journal=False)
    report = build_honesty_report(v)
    assert report.temporal_status == "unanchored"
    assert report.trust_assumptions.get("sealed_at_is_clock_claim_only") is True


def test_cli_registry(capsys):
    from proofpack.cli import main

    assert main(["registry", "--json"]) == 0
