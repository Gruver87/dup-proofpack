"""v0.8 optional deferred rails: TSA / Rekor / DUP commit client (mocked network)."""

from __future__ import annotations

import json
from pathlib import Path

from proofpack.anchor_dup_commit import build_commit_payload, stamp_pack_dup_commit
from proofpack.anchor_rekor import build_hashedrekord_request, ensure_rekor_ecdsa_key, _sign_digest
from proofpack.anchor_tsa import build_timestamp_query, stamp_pack_tsa
from proofpack.seal import seal_path
from proofpack.temporal import load_temporal


def test_build_timestamp_query_der():
    digest = b"\x11" * 32
    q = build_timestamp_query(digest, nonce=12345, cert_req=True)
    assert q[0] == 0x30
    assert len(q) > 40


def test_stamp_tsa_mocked(tmp_path: Path, monkeypatch):
    f = tmp_path / "a.txt"
    f.write_text("tsa\n", encoding="utf-8")
    r = seal_path(f, out=tmp_path / "a.proofpack", journal=False, register=False, close=True)

    def fake_submit(query, *, url=None, timeout=20.0):
        assert query[0] == 0x30
        # Minimal fake SEQUENCE response
        return b"\x30\x03\x02\x01\x00"

    monkeypatch.setattr("proofpack.anchor_tsa.submit_timestamp_query", fake_submit)
    monkeypatch.setattr("proofpack.anchor_tsa.openssl_bin", lambda: None)
    state = stamp_pack_tsa(r.pack_dir, url="https://example.test/tsr")
    assert state.tsa is not None
    assert state.tsa["status"] == "submitted"
    assert (r.pack_dir / "commitment.tsr").is_file()
    assert (r.pack_dir / "tsa_meta.json").is_file()


def test_rekor_request_shape(tmp_path: Path):
    from proofpack.anchor_rekor import (
        DEFAULT_REKOR_URL,
        build_hashedrekord_request_v1,
        build_rekor_request,
        rekor_api_version,
        _load_keys,
    )

    ensure_rekor_ecdsa_key(key_dir=tmp_path / "keys", force=True)
    digest = b"\x22" * 32
    sig, pub = _sign_digest(digest, key_dir=tmp_path / "keys")
    body_v2 = build_hashedrekord_request(digest, sig, pub)
    assert "hashedRekordRequestV002" in body_v2
    assert body_v2["hashedRekordRequestV002"]["signature"]["verifier"]["keyDetails"] == (
        "PKIX_ECDSA_P256_SHA_256"
    )
    _der, pub_pem, _ = _load_keys(tmp_path / "keys")
    body_v1 = build_hashedrekord_request_v1(digest, sig, pub_pem)
    assert body_v1["kind"] == "hashedrekord"
    assert body_v1["apiVersion"] == "0.0.1"
    assert rekor_api_version(DEFAULT_REKOR_URL) == "v1"
    assert rekor_api_version("https://example/api/v2/log/entries") == "v2"
    auto = build_rekor_request(
        digest, sig, pub_der=pub, pub_pem=pub_pem, url=DEFAULT_REKOR_URL
    )
    assert auto["kind"] == "hashedrekord"


def test_stamp_rekor_mocked(tmp_path: Path, monkeypatch):
    f = tmp_path / "b.txt"
    f.write_text("rekor\n", encoding="utf-8")
    r = seal_path(f, out=tmp_path / "b.proofpack", journal=False, register=False, close=True)

    def fake_submit(body, *, url=None, timeout=30.0):
        return {
            "logIndex": 42,
            "verification": {"inclusionProof": {"logIndex": 42, "treeSize": 100, "hashes": []}},
        }

    monkeypatch.setattr("proofpack.anchor_rekor.submit_rekor", fake_submit)
    from proofpack.anchor_rekor import stamp_pack_rekor

    state = stamp_pack_rekor(r.pack_dir, key_dir=tmp_path / "rk", url="https://rekor.test/api/v2/log/entries")
    assert state.rekor is not None
    assert state.rekor["log_index"] == 42
    assert (r.pack_dir / "rekor_entry.json").is_file()


def test_dup_commit_mocked(tmp_path: Path, monkeypatch):
    f = tmp_path / "c.txt"
    f.write_text("commit\n", encoding="utf-8")
    r = seal_path(f, out=tmp_path / "c.proofpack", journal=False, register=False, close=True)
    temporal = load_temporal(r.pack_dir)
    assert temporal is not None
    payload = build_commit_payload(temporal)
    assert payload["commitment_sha256"] == temporal.commitment_sha256

    def fake_submit(payload, *, url, timeout=20.0, bearer_token=None):
        return {"ok": True, "tx_ref": "0xabc", "height": 7}

    monkeypatch.setattr("proofpack.anchor_dup_commit.submit_dup_commit", fake_submit)
    state = stamp_pack_dup_commit(r.pack_dir, url="http://127.0.0.1:9/commit")
    assert state.dup_commit is not None
    assert state.dup_commit["tx_ref"] == "0xabc"
    receipt = json.loads((r.pack_dir / "dup_commit_receipt.json").read_text(encoding="utf-8"))
    assert receipt["response"]["ok"] is True


def test_dup_commit_default_mesh_url(monkeypatch):
    monkeypatch.delenv("PROOFPACK_DUP_COMMIT_URL", raising=False)
    from proofpack.anchor_dup_commit import DEFAULT_MESH_COMMIT_URL, commit_url

    assert commit_url() == DEFAULT_MESH_COMMIT_URL


def test_dup_commit_env_empty_disables_default(monkeypatch):
    monkeypatch.setenv("PROOFPACK_DUP_COMMIT_URL", "")
    from proofpack.anchor_dup_commit import commit_url

    assert commit_url() is None


def test_refresh_dup_commit_inclusion_mocked(tmp_path: Path, monkeypatch):
    from proofpack.anchor_dup_commit import refresh_dup_commit_inclusion, stamp_pack_dup_commit
    from proofpack.seal import seal_path
    from proofpack.temporal import load_temporal

    f = tmp_path / "d.txt"
    f.write_text("inc\n", encoding="utf-8")
    r = seal_path(f, out=tmp_path / "d.proofpack", journal=False, register=False, close=True)

    def fake_submit(payload, *, url, timeout=20.0, bearer_token=None):
        return {
            "ok": True,
            "tx_ref": "ab" * 32,
            "tx_ref_status": "mempool_pending",
            "height": 9,
            "receipt": "cd" * 32,
        }

    monkeypatch.setattr("proofpack.anchor_dup_commit.submit_dup_commit", fake_submit)
    stamp_pack_dup_commit(r.pack_dir, url="http://127.0.0.1:9/commit")

    def fake_lookup(commitment_sha256, *, url=None, tx_ref=None, timeout=20.0):
        return {
            "ok": True,
            "found": True,
            "tx": {
                "ok": True,
                "status": "confirmed_depth",
                "tx_ref": "ab" * 32,
                "included_height": 10,
                "block_hash": "ef" * 32,
                "confirmations": 5,
                "confirmations_required": 3,
                "finality": "not_claimed",
                "finality_detail": "local_path_only",
                "quorum_live": False,
                "note": "test",
            },
        }

    monkeypatch.setattr("proofpack.anchor_dup_commit.fetch_commitment_lookup", fake_lookup)
    state = refresh_dup_commit_inclusion(r.pack_dir, url="http://127.0.0.1:9/commit")
    assert state.dup_commit["tx_ref_status"] == "confirmed_depth"
    assert state.dup_commit["inclusion"]["finality"] == "not_claimed"
    assert (r.pack_dir / "dup_commit_inclusion.json").is_file()
    # reload
    t2 = load_temporal(r.pack_dir)
    assert t2 is not None
    assert t2.dup_commit["inclusion"]["included_height"] == 10

    from proofpack.attack_surface import build_attack_surface
    from proofpack.manifest import load_manifest
    from proofpack.report import build_honesty_report
    from proofpack.verify import verify_pack

    m = load_manifest(r.pack_dir / "manifest.json")
    surface = build_attack_surface(m, evidence_class="hash_only", temporal=t2)
    ids = {t.id for t in surface.still_attackable}
    assert "no_l1_finality_quorum" in ids
    assert "no_l1_block_inclusion" not in ids
    assert "no_l1_commit_submission" not in ids

    vr = verify_pack(r.pack_dir)
    report = build_honesty_report(vr)
    assert report.trust_assumptions["dup_commit_inclusion_observed"] is True
    assert report.trust_assumptions["dup_commit_confirmed_depth"] is True
    assert report.trust_assumptions["dup_commit_submission_only"] is False
    assert report.trust_assumptions["dup_commit_finality_claimed"] is False


def test_refresh_finalized_requires_quorum_live(tmp_path: Path, monkeypatch):
    from proofpack.anchor_dup_commit import refresh_dup_commit_inclusion, stamp_pack_dup_commit

    f = tmp_path / "e.txt"
    f.write_text("fin\n", encoding="utf-8")
    r = seal_path(f, out=tmp_path / "e.proofpack", journal=False, register=False, close=True)

    def fake_submit(payload, *, url, timeout=20.0, bearer_token=None):
        return {
            "ok": True,
            "tx_ref": "ab" * 32,
            "tx_ref_status": "mempool_pending",
            "height": 9,
            "receipt": "cd" * 32,
        }

    monkeypatch.setattr("proofpack.anchor_dup_commit.submit_dup_commit", fake_submit)
    stamp_pack_dup_commit(r.pack_dir, url="http://127.0.0.1:9/commit")

    def fake_lookup_bad(commitment_sha256, *, url=None, tx_ref=None, timeout=20.0):
        return {
            "ok": True,
            "found": True,
            "tx": {
                "ok": True,
                "status": "finalized",
                "tx_ref": "ab" * 32,
                "included_height": 10,
                "confirmations": 9,
                "finality": "not_claimed",  # dishonest — must be demoted
            },
        }

    monkeypatch.setattr("proofpack.anchor_dup_commit.fetch_commitment_lookup", fake_lookup_bad)
    state = refresh_dup_commit_inclusion(r.pack_dir, url="http://127.0.0.1:9/commit")
    assert state.dup_commit["tx_ref_status"] != "finalized"
    assert state.dup_commit["inclusion"]["finality"] == "not_claimed"

    def fake_lookup_ok(commitment_sha256, *, url=None, tx_ref=None, timeout=20.0):
        return {
            "ok": True,
            "found": True,
            "tx": {
                "ok": True,
                "status": "finalized",
                "tx_ref": "ab" * 32,
                "included_height": 10,
                "confirmations": 9,
                "finality": "quorum_live",
                "finality_detail": "quorum_certificate_reached",
                "quorum_live": True,
                "finalized_height": 12,
            },
        }

    monkeypatch.setattr("proofpack.anchor_dup_commit.fetch_commitment_lookup", fake_lookup_ok)
    state2 = refresh_dup_commit_inclusion(r.pack_dir, url="http://127.0.0.1:9/commit")
    assert state2.dup_commit["tx_ref_status"] == "finalized"
    assert state2.dup_commit["inclusion"]["finality"] == "quorum_live"
    assert state2.dup_commit["inclusion"]["quorum_live"] is True
