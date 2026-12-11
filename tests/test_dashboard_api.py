import json
from pathlib import Path

from proofpack.dashboard.server import (
    DashboardHandler,
    _require_payload,
    _scorecard_payload,
)
from proofpack.seal import seal_path


def test_health_payload_shape():
    # light import smoke — handler class exists
    assert DashboardHandler.server_version.startswith("ProofPackDashboard/")


def test_seal_verify_roundtrip_for_api(tmp_path: Path):
    f = tmp_path / "api.txt"
    f.write_text("dashboard", encoding="utf-8")
    sealed = seal_path(f, journal=False, close=True)
    from proofpack.verify import verify_pack

    v = verify_pack(sealed.pack_dir, journal=False)
    assert v.ok


def test_dashboard_scorecard_and_require(tmp_path: Path):
    f = tmp_path / "sc.txt"
    f.write_text("dash-sc\n", encoding="utf-8")
    sealed = seal_path(f, journal=False, close=True)
    ok_body, code = _scorecard_payload({"pack": str(sealed.pack_dir)})
    assert code == 200
    assert ok_body["ok"] is True
    assert "pass" not in (ok_body.get("scorecard") or {})
    policy = tmp_path / "p.json"
    policy.write_text(
        json.dumps(
            {
                "schema": "proofpack.operator_policy.v1",
                "required_rails": ["bytes"],
            }
        ),
        encoding="utf-8",
    )
    req, rcode = _require_payload(
        {"pack": str(sealed.pack_dir), "policy": str(policy)}
    )
    assert rcode == 200
    assert req["ok"] is True
    assert req["result"]["contract_met"] is True
