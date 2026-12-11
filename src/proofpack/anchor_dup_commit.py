"""DUP L1 commitment submit client — ProofPack half of deferred on-chain bind.

Sends commitment_sha256 (+ manifest/content digests) to an operator URL
(PROOFPACK_DUP_COMMIT_URL). Stores receipt only.

Proves: this machine POSTed the commitment and got an ack shaped as we expect.
Does not prove: inclusion in consensus, finality, or that L1 endorses content.

On-chain/mesh commit logic lives in dup-protocol — not rewritten here in Rust/Python.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from proofpack.temporal import ExternalReceipt, TemporalState, load_temporal, save_temporal, utc_now

COMMIT_RECEIPT = "dup_commit_receipt.json"


class DupCommitError(Exception):
    pass


DEFAULT_MESH_COMMIT_URL = "http://127.0.0.1:18180/proofpack/commit"


def commit_url() -> str | None:
    """Env override, else default prod-mesh miner intake (observation only)."""
    u = (os.environ.get("PROOFPACK_DUP_COMMIT_URL") or "").strip()
    if u:
        return u.rstrip("/")
    # Empty string env can disable default: PROOFPACK_DUP_COMMIT_URL=
    if "PROOFPACK_DUP_COMMIT_URL" in os.environ:
        return None
    return DEFAULT_MESH_COMMIT_URL


def build_commit_payload(
    temporal: TemporalState,
    *,
    enqueue_tx: bool = False,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": "proofpack.dup_commit_request.v1",
        "commitment_sha256": temporal.commitment_sha256,
        "manifest_sha256": temporal.manifest_sha256,
        "content_sha256": temporal.content_sha256,
        "sealed_at_claim": temporal.sealed_at_claim,
        "note": (
            "Client request only. L1 must validate and persist. "
            "Not PASS / not endorsement of content truth."
        ),
    }
    if enqueue_tx:
        payload["enqueue_tx"] = True
        payload["note"] = (
            "Client requests observation + optional mempool enqueue (operator-sponsored). "
            "tx_ref mempool_pending != finality != authorship != PASS."
        )
    return payload


def submit_dup_commit(
    payload: dict[str, Any],
    *,
    url: str,
    timeout: float = 20.0,
    bearer_token: str | None = None,
) -> dict[str, Any]:
    raw = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "dup-proofpack-dup-commit/0.8",
    }
    token = (bearer_token or os.environ.get("PROOFPACK_DUP_COMMIT_JWT") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        url,
        data=raw,
        method="POST",
        headers=headers,
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            body = resp.read().decode("utf-8")
            if not body.strip():
                return {"ok": True, "status": "accepted_empty_body"}
            data = json.loads(body)
            if not isinstance(data, dict):
                raise DupCommitError("refuse: commit response is not a JSON object")
            return data
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise DupCommitError(f"refuse: DUP commit HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise DupCommitError(f"refuse: DUP commit network error: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise DupCommitError(f"refuse: DUP commit response not JSON: {exc}") from exc


def stamp_pack_dup_commit(
    pack_dir: Path,
    *,
    url: str | None = None,
    timeout: float = 20.0,
    enqueue_tx: bool | None = None,
    bearer_token: str | None = None,
) -> TemporalState:
    pack_dir = Path(pack_dir)
    temporal = load_temporal(pack_dir)
    if temporal is None or not temporal.commitment_sha256:
        raise DupCommitError("refuse: pack has no commitment — seal first")
    endpoint = url or commit_url()
    if not endpoint:
        raise DupCommitError(
            "refuse: no commit URL (pass url=, set PROOFPACK_DUP_COMMIT_URL, "
            "or leave unset for default http://127.0.0.1:18180/proofpack/commit)"
        )
    if enqueue_tx is None:
        enqueue_tx = (os.environ.get("PROOFPACK_DUP_COMMIT_ENQUEUE") or "").strip().lower() in (
            "1",
            "true",
            "yes",
            "on",
        )
    payload = build_commit_payload(temporal, enqueue_tx=bool(enqueue_tx))
    try:
        receipt = submit_dup_commit(
            payload,
            url=endpoint,
            timeout=timeout,
            bearer_token=bearer_token,
        )
    except DupCommitError:
        temporal.receipts.append(
            ExternalReceipt(
                kind="dup_commit",
                url=endpoint,
                status="refused",
                observed_at=utc_now(),
                detail="DUP commit submit failed",
            )
        )
        save_temporal(pack_dir, temporal)
        raise

    # Fail-closed: require explicit ok/accepted unless operator returns height/tx_ref
    ok = bool(receipt.get("ok") is True or receipt.get("accepted") is True)
    if not ok and not (receipt.get("tx_ref") or receipt.get("height") or receipt.get("receipt")):
        raise DupCommitError(
            "refuse: commit response missing ok/accepted/tx_ref/height/receipt "
            "(not painting green on ambiguous ack)"
        )

    (pack_dir / COMMIT_RECEIPT).write_text(
        json.dumps(
            {
                "schema": "proofpack.dup_commit_receipt.v1",
                "url": endpoint,
                "request": payload,
                "response": receipt,
                "observed_at": utc_now(),
                "note": (
                    "Submission receipt only — not proof of consensus inclusion. "
                    "Verify on L1 separately."
                ),
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    temporal.dup_commit = {
        "status": "submitted",
        "url": endpoint,
        "receipt_file": COMMIT_RECEIPT,
        "tx_ref": receipt.get("tx_ref"),
        "tx_ref_status": receipt.get("tx_ref_status"),
        "enqueue_status": receipt.get("enqueue_status"),
        "height": receipt.get("height"),
        "tip_hash": receipt.get("tip_hash"),
        "receipt": receipt.get("receipt"),
        "observed_at": utc_now(),
    }
    temporal.receipts.append(
        ExternalReceipt(
            kind="dup_commit",
            url=endpoint,
            status="submitted",
            observed_at=temporal.dup_commit["observed_at"],
            inclusion_ref=str(
                receipt.get("receipt")
                or receipt.get("tx_ref")
                or receipt.get("height")
                or COMMIT_RECEIPT
            ),
            detail="dup_commit_receipt.json stored — not finality",
        )
    )
    save_temporal(pack_dir, temporal)
    # Refresh Residual Attack Surface so verify does not report snapshot drift
    try:
        from proofpack import EVIDENCE_HASH_ONLY, EVIDENCE_SIGNED_LOCAL, EVIDENCE_SIGNED_WITNESS
        from proofpack.attack_surface import build_attack_surface, save_attack_surface
        from proofpack.manifest import load_manifest
        from proofpack.paths import find_pack_manifest

        man = load_manifest(find_pack_manifest(pack_dir))
        if man.witnesses:
            ev = EVIDENCE_SIGNED_WITNESS
        elif man.signature:
            ev = EVIDENCE_SIGNED_LOCAL
        else:
            ev = EVIDENCE_HASH_ONLY
        save_attack_surface(
            pack_dir, build_attack_surface(man, evidence_class=ev, temporal=temporal)
        )
    except Exception:
        pass
    return temporal


def inspect_dup_commit(pack_dir: Path) -> dict[str, Any]:
    path = Path(pack_dir) / COMMIT_RECEIPT
    if not path.is_file():
        return {"ok": False, "status": "unavailable", "error": "no dup_commit_receipt.json"}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {
        "ok": True,
        "status": "local_receipt_present",
        "receipt": data,
        "note": (
            "Local submission receipt file present — not L1 inclusion/finality. "
            "Use dup-commit-upgrade for live included|mempool_pending|unavailable."
        ),
    }


def fetch_commitment_lookup(
    commitment_sha256: str,
    *,
    url: str | None = None,
    tx_ref: str | None = None,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """GET L1 /proofpack/commit?commitment_sha256= (optional tx_ref)."""
    endpoint = (url or commit_url() or "").rstrip("/")
    if not endpoint:
        raise DupCommitError("refuse: no commit URL for inclusion lookup")
    dig = str(commitment_sha256 or "").strip().lower()
    if len(dig) != 64:
        raise DupCommitError("refuse: commitment_sha256 must be 64 hex")
    q = f"{endpoint}?commitment_sha256={dig}"
    if tx_ref:
        q += f"&tx_ref={str(tx_ref).strip().lower().replace('0x', '')}"
    req = urllib.request.Request(
        q,
        method="GET",
        headers={
            "Accept": "application/json",
            "User-Agent": "dup-proofpack-dup-commit/0.8",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise DupCommitError(f"refuse: lookup HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise DupCommitError(f"refuse: lookup network error: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise DupCommitError(f"refuse: lookup response not JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise DupCommitError("refuse: lookup response is not a JSON object")
    return data


def refresh_dup_commit_inclusion(
    pack_dir: Path,
    *,
    url: str | None = None,
    timeout: float = 20.0,
) -> TemporalState:
    """Query L1 for tx inclusion / depth / finality; update temporal.dup_commit.

    Maps L1 ``tx.status`` → mempool_pending | included | confirmed_depth |
    finalized | unavailable.

    ``finalized`` only when L1 reports ``finality=quorum_live`` (never invented).
    """
    pack_dir = Path(pack_dir)
    temporal = load_temporal(pack_dir)
    if temporal is None or not temporal.commitment_sha256:
        raise DupCommitError("refuse: pack has no commitment — seal first")
    if not temporal.dup_commit:
        raise DupCommitError("refuse: no dup_commit state — run dup-commit first")

    tx_ref = temporal.dup_commit.get("tx_ref")
    lookup = fetch_commitment_lookup(
        temporal.commitment_sha256,
        url=url,
        tx_ref=str(tx_ref) if tx_ref else None,
        timeout=timeout,
    )
    tx_block = lookup.get("tx") if isinstance(lookup.get("tx"), dict) else {}
    status = str(tx_block.get("status") or "unavailable")
    allowed = (
        "included",
        "confirmed_depth",
        "finalized",
        "mempool_pending",
        "unavailable",
    )
    if status not in allowed:
        status = "unavailable"

    finality_in = str(tx_block.get("finality") or "not_claimed")
    # Fail-closed: never accept finalized without quorum_live label from L1
    if status == "finalized" and finality_in != "quorum_live":
        status = (
            "confirmed_depth"
            if int(tx_block.get("confirmations") or 0) > 0
            else "included"
        )
    finality = "quorum_live" if status == "finalized" else "not_claimed"

    observed = utc_now()
    inclusion = {
        "schema": "proofpack.dup_commit_inclusion.v1",
        "status": status,
        "tx_ref": tx_block.get("tx_ref") or tx_ref,
        "included_height": tx_block.get("included_height"),
        "block_hash": tx_block.get("block_hash"),
        "confirmations": tx_block.get("confirmations"),
        "confirmations_required": tx_block.get("confirmations_required"),
        "tip_height": tx_block.get("tip_height"),
        "finality": finality,
        "finality_detail": tx_block.get("finality_detail"),
        "quorum_live": status == "finalized",
        "finalized_height": tx_block.get("finalized_height"),
        "lookup": {
            "found": lookup.get("found"),
            "latest": lookup.get("latest"),
        },
        "observed_at": observed,
        "note": tx_block.get("note")
        or (
            "Live L1 lookup — included != confirmed_depth != finalized "
            "!= authorship != PASS."
        ),
    }
    (pack_dir / "dup_commit_inclusion.json").write_text(
        json.dumps(inclusion, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    temporal.dup_commit = {
        **dict(temporal.dup_commit),
        "tx_ref_status": status,
        "inclusion": inclusion,
        "inclusion_file": "dup_commit_inclusion.json",
        "inclusion_observed_at": observed,
    }
    # Append honesty receipt for the refresh observation
    fin_label = inclusion["finality"]
    temporal.receipts.append(
        ExternalReceipt(
            kind="dup_commit_inclusion",
            url=(url or commit_url() or ""),
            status=status,
            observed_at=observed,
            inclusion_ref=str(
                inclusion.get("block_hash")
                or inclusion.get("included_height")
                or inclusion.get("tx_ref")
                or "dup_commit_inclusion.json"
            ),
            detail=f"live lookup status={status}; finality={fin_label}",
        )
    )
    save_temporal(pack_dir, temporal)
    try:
        from proofpack import EVIDENCE_HASH_ONLY, EVIDENCE_SIGNED_LOCAL, EVIDENCE_SIGNED_WITNESS
        from proofpack.attack_surface import build_attack_surface, save_attack_surface
        from proofpack.manifest import load_manifest
        from proofpack.paths import find_pack_manifest

        man = load_manifest(find_pack_manifest(pack_dir))
        if man.witnesses:
            ev = EVIDENCE_SIGNED_WITNESS
        elif man.signature:
            ev = EVIDENCE_SIGNED_LOCAL
        else:
            ev = EVIDENCE_HASH_ONLY
        save_attack_surface(
            pack_dir, build_attack_surface(man, evidence_class=ev, temporal=temporal)
        )
    except Exception:
        pass
    return temporal
