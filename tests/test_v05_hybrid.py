from pathlib import Path
from unittest.mock import patch

import pytest

from proofpack.anchor_dup import DupTipError, fetch_dup_tip_quorum
from proofpack.profiles import PROFILE_HYBRID, PROFILE_LOCAL
from proofpack.seal import SealError, seal_path
from proofpack.temporal import DupTipBind, ExternalReceipt, load_temporal, utc_now
from proofpack.verify_online import verify_pack_modes


def test_hybrid_refuses_without_network(tmp_path: Path):
    f = tmp_path / "h.txt"
    f.write_text("hybrid", encoding="utf-8")
    with pytest.raises(SealError):
        seal_path(
            f,
            journal=False,
            register=False,
            profile=PROFILE_HYBRID,
        )
    # pack must not remain after hybrid abort
    assert not (tmp_path / "h.txt.proofpack").exists()


def test_hybrid_success_with_mocks(tmp_path: Path):
    f = tmp_path / "ok.txt"
    f.write_text("ok", encoding="utf-8")

    tip = DupTipBind(
        url="http://127.0.0.1:18180/status",
        height=10,
        tip_hash="abcd" * 8,
        observed_at=utc_now(),
        quorum_size=3,
        quorum_required=2,
        agreeing_urls=[
            "http://127.0.0.1:18180/status",
            "http://127.0.0.1:18181/status",
        ],
    )

    def fake_stamp(pack_dir: Path, **kwargs):
        from proofpack import TEMPORAL_PENDING
        from proofpack.temporal import load_temporal, save_temporal

        st = load_temporal(pack_dir)
        assert st is not None
        st.anchor_status = TEMPORAL_PENDING
        st.ots_file = "manifest.ots"
        st.ots_calendars = ["https://a.pool.opentimestamps.org"]
        st.receipts.append(
            ExternalReceipt(
                kind="ots_calendar",
                url="https://a.pool.opentimestamps.org",
                status="submitted",
                observed_at=utc_now(),
                inclusion_ref="https://a.pool.opentimestamps.org",
            )
        )
        (pack_dir / "manifest.ots").write_bytes(b"fake-ots")
        save_temporal(pack_dir, st)
        return st

    with patch("proofpack.anchor_dup.fetch_dup_tip", return_value=tip), patch(
        "proofpack.anchor_ots.stamp_pack", side_effect=fake_stamp
    ):
        r = seal_path(
            f,
            journal=False,
            register=False,
            profile=PROFILE_HYBRID,
        )
    assert r.temporal is not None
    assert r.temporal.hybrid_external_ok is True
    assert r.temporal.profile == PROFILE_HYBRID
    assert len(r.temporal.receipts) >= 1
    st = load_temporal(r.pack_dir)
    assert st is not None and st.dup_tip is not None
    assert st.dup_tip.tip_hash == tip.tip_hash

    offline = verify_pack_modes(r.pack_dir, mode="offline", journal=False)
    assert offline.local_ok is True
    assert offline.hybrid_ok is True


def test_tip_quorum_agreement():
    def fake_one(url, timeout=3.0):
        return DupTipBind(
            url=url,
            height=1,
            tip_hash="samehash1234567890abcdef",
            observed_at=utc_now(),
            agreeing_urls=[url],
        )

    with patch("proofpack.anchor_dup._fetch_one", side_effect=fake_one):
        q = fetch_dup_tip_quorum(
            quorum=2,
            urls=[
                "http://127.0.0.1:18180/status",
                "http://127.0.0.1:18181/status",
                "http://127.0.0.1:18182/status",
            ],
        )
    assert q.quorum_required == 2
    assert len(q.agreeing_urls) >= 2


def test_tip_quorum_disagreement():
    tips = {
        "http://a": "hash_a_xxxxxxxxxxxxx",
        "http://b": "hash_b_yyyyyyyyyyyyy",
        "http://c": "hash_a_xxxxxxxxxxxxx",
    }

    def fake_one(url, timeout=3.0):
        return DupTipBind(
            url=url,
            height=1,
            tip_hash=tips[url],
            observed_at=utc_now(),
            agreeing_urls=[url],
        )

    with patch("proofpack.anchor_dup._fetch_one", side_effect=fake_one):
        # 2-of-3 with hash_a appearing twice → ok
        q = fetch_dup_tip_quorum(quorum=2, urls=list(tips.keys()))
        assert q.tip_hash == "hash_a_xxxxxxxxxxxxx"

    tips2 = {k: f"unique_{i}_" + "x" * 10 for i, k in enumerate(tips)}

    def fake_div(url, timeout=3.0):
        return DupTipBind(
            url=url,
            height=1,
            tip_hash=tips2[url],
            observed_at=utc_now(),
            agreeing_urls=[url],
        )

    with patch("proofpack.anchor_dup._fetch_one", side_effect=fake_div):
        with pytest.raises(DupTipError, match="disagreement|quorum"):
            fetch_dup_tip_quorum(quorum=2, urls=list(tips2.keys()))


def test_local_profile_unchanged(tmp_path: Path):
    f = tmp_path / "l.txt"
    f.write_text("local", encoding="utf-8")
    r = seal_path(f, journal=False, register=False, profile=PROFILE_LOCAL)
    assert r.temporal is not None
    assert r.temporal.profile == PROFILE_LOCAL
    assert r.temporal.hybrid_external_ok is None
