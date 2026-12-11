from pathlib import Path

from proofpack.dashboard.server import DashboardHandler
from proofpack.seal import seal_path


def test_health_payload_shape():
    # light import smoke — handler class exists
    assert DashboardHandler.server_version.startswith("ProofPackDashboard/")


def test_seal_verify_roundtrip_for_api(tmp_path: Path):
    f = tmp_path / "api.txt"
    f.write_text("dashboard", encoding="utf-8")
    sealed = seal_path(f)
    from proofpack.verify import verify_pack

    v = verify_pack(sealed.pack_dir)
    assert v.ok
