"""RFC 3161 TSA rail — optional, trust-minimized honesty (not OTS substitute).

Stamps commitment.bin via a Time Stamping Authority (default FreeTSA).
Proves: TSA asserts hash existed at genTime under its key/policy.
Does not prove: authorship, Bitcoin time, that TSA clock is honest forever.

Fail-closed: network/verify failure → refused receipt, never silent green.
Optional: never required for profile=local. Hybrid stays OTS+tip.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from proofpack.hashutil import sha256_bytes
from proofpack.temporal import (
    ExternalReceipt,
    TemporalState,
    load_temporal,
    save_temporal,
    utc_now,
)

TSR_FILE = "commitment.tsr"
TSA_META = "tsa_meta.json"
DEFAULT_TSA_URL = "https://freetsa.org/tsr"

# Pinned FreeTSA CA fingerprint (SHA-256 of cacert.pem as published by FreeTSA).
# Rotate deliberately when FreeTSA rotates — do not auto-trust new roots.
FREETSA_CA_SHA256 = "2151b61137ffa86bf664691ba67e7da0b19f98c758e3d228d5d8ebf27e044438"


class TsaError(Exception):
    pass


def tsa_url() -> str:
    return (os.environ.get("PROOFPACK_TSA_URL") or DEFAULT_TSA_URL).rstrip("/")


def openssl_bin() -> str | None:
    return shutil.which("openssl")


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    if n < 0x10000:
        return bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    raise TsaError("DER length too large")


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def build_timestamp_query(digest32: bytes, *, nonce: int, cert_req: bool = True) -> bytes:
    """Minimal RFC 3161 TimeStampReq (SHA-256 imprint)."""
    if len(digest32) != 32:
        raise TsaError("refuse: imprint must be 32 bytes")
    # AlgorithmIdentifier for id-sha256: SEQUENCE { OID, NULL }
    oid_sha256 = bytes.fromhex("0609608648016503040201")
    alg_id = _tlv(0x30, oid_sha256 + _tlv(0x05, b""))
    imprint = _tlv(0x30, alg_id + _tlv(0x04, digest32))
    version = _tlv(0x02, b"\x01")  # INTEGER 1
    # nonce as unsigned integer bytes
    nb = nonce.to_bytes((nonce.bit_length() + 7) // 8 or 1, "big")
    if nb[0] & 0x80:
        nb = b"\x00" + nb
    nonce_der = _tlv(0x02, nb)
    parts = [version, imprint, nonce_der]
    if cert_req:
        parts.append(_tlv(0x01, b"\xFF"))  # BOOLEAN TRUE
    return _tlv(0x30, b"".join(parts))


def submit_timestamp_query(
    query: bytes,
    *,
    url: str | None = None,
    timeout: float = 20.0,
) -> bytes:
    endpoint = url or tsa_url()
    req = urllib.request.Request(
        endpoint,
        data=query,
        method="POST",
        headers={
            "Content-Type": "application/timestamp-query",
            "Accept": "application/timestamp-reply",
            "User-Agent": "dup-proofpack-tsa/0.8",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 — operator URL
            body = resp.read()
            ctype = (resp.headers.get("Content-Type") or "").lower()
    except urllib.error.URLError as exc:
        raise TsaError(f"refuse: TSA network error: {exc}") from exc
    if not body:
        raise TsaError("refuse: empty TSA response")
    if "timestamp-reply" not in ctype and "timestamp-response" not in ctype:
        # FreeTSA sometimes omits precise type; still accept DER-looking payload
        if body[0] != 0x30:
            raise TsaError(f"refuse: unexpected TSA content-type {ctype!r}")
    return body


def verify_tsr_openssl(
    tsr: Path,
    commitment_bin: Path,
    *,
    ca_file: Path | None = None,
    tsa_cert: Path | None = None,
) -> dict[str, Any]:
    """Verify with openssl ts when available; else unavailable (not contradicted)."""
    ox = openssl_bin()
    if not ox:
        return {
            "ok": None,
            "status": "unavailable",
            "error": "openssl not on PATH — cannot cryptographically verify TSR locally",
        }
    if not tsr.is_file() or not commitment_bin.is_file():
        return {"ok": False, "status": "contradicted", "error": "missing tsr or commitment.bin"}
    cmd = [
        ox,
        "ts",
        "-verify",
        "-data",
        str(commitment_bin),
        "-in",
        str(tsr),
    ]
    if ca_file and ca_file.is_file():
        cmd.extend(["-CAfile", str(ca_file)])
    if tsa_cert and tsa_cert.is_file():
        cmd.extend(["-untrusted", str(tsa_cert)])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "status": "contradicted", "error": str(exc)}
    out = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode == 0 and "Verification: OK" in out:
        return {"ok": True, "status": "satisfied", "detail": out.strip()}
    return {"ok": False, "status": "contradicted", "error": out.strip() or f"exit {proc.returncode}"}


def stamp_pack_tsa(
    pack_dir: Path,
    *,
    url: str | None = None,
    timeout: float = 20.0,
) -> TemporalState:
    pack_dir = Path(pack_dir)
    temporal = load_temporal(pack_dir)
    if temporal is None or not temporal.commitment_sha256:
        raise TsaError("refuse: pack has no temporal/commitment — seal first")
    commit_bin = pack_dir / "commitment.bin"
    if not commit_bin.is_file():
        from proofpack.temporal import write_commitment_bin

        write_commitment_bin(pack_dir, temporal.commitment_sha256)
    digest = commit_bin.read_bytes()
    if len(digest) != 32:
        raise TsaError("refuse: commitment.bin must be 32 bytes")

    endpoint = url or tsa_url()
    nonce = int.from_bytes(os.urandom(8), "big")
    query = build_timestamp_query(digest, nonce=nonce, cert_req=True)

    # Prefer openssl ts -query when present (interop); else pure DER
    ox = openssl_bin()
    if ox:
        with tempfile.TemporaryDirectory() as td:
            tsq = Path(td) / "q.tsq"
            proc = subprocess.run(
                [
                    ox,
                    "ts",
                    "-query",
                    "-data",
                    str(commit_bin),
                    "-sha256",
                    "-cert",
                    "-out",
                    str(tsq),
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode == 0 and tsq.is_file():
                query = tsq.read_bytes()

    try:
        tsr_bytes = submit_timestamp_query(query, url=endpoint, timeout=timeout)
    except TsaError:
        temporal.receipts.append(
            ExternalReceipt(
                kind="rfc3161_tsa",
                url=endpoint,
                status="refused",
                observed_at=utc_now(),
                detail="TSA submit failed",
            )
        )
        save_temporal(pack_dir, temporal)
        raise

    tsr_path = pack_dir / TSR_FILE
    tsr_path.write_bytes(tsr_bytes)
    meta = {
        "schema": "proofpack.tsa.v1",
        "url": endpoint,
        "tsr_file": TSR_FILE,
        "commitment_sha256": temporal.commitment_sha256,
        "imprint_sha256": hashlib.sha256(digest).hexdigest(),
        "observed_at": utc_now(),
        "provider_note": (
            "RFC 3161 token — trust ends at TSA key/chain/revocation. "
            "Fails differently from OpenTimestamps. Not authorship / PASS."
        ),
        "pinned_ca_sha256_hint": FREETSA_CA_SHA256 if "freetsa" in endpoint.lower() else None,
        "nonce": nonce,
    }
    (pack_dir / TSA_META).write_text(
        json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    temporal.tsa = {
        "status": "submitted",
        "url": endpoint,
        "tsr_file": TSR_FILE,
        "meta_file": TSA_META,
        "observed_at": meta["observed_at"],
        "verify": "openssl_when_available",
    }
    temporal.receipts.append(
        ExternalReceipt(
            kind="rfc3161_tsa",
            url=endpoint,
            status="submitted",
            observed_at=meta["observed_at"],
            inclusion_ref=TSR_FILE,
            detail="RFC 3161 TimeStampResp stored; verify with openssl ts -verify when CA material present",
        )
    )
    save_temporal(pack_dir, temporal)
    return temporal


def inspect_tsa(pack_dir: Path) -> dict[str, Any]:
    pack_dir = Path(pack_dir)
    meta_path = pack_dir / TSA_META
    tsr = pack_dir / TSR_FILE
    commit = pack_dir / "commitment.bin"
    if not tsr.is_file():
        return {"ok": False, "status": "unavailable", "error": "no commitment.tsr"}
    meta = {}
    if meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    ver = verify_tsr_openssl(tsr, commit)
    return {
        "ok": ver.get("ok"),
        "status": ver.get("status"),
        "meta": meta,
        "verify": ver,
        "tsr_sha256": sha256_bytes(tsr.read_bytes()),
        "note": (
            "satisfied only if openssl verified against trusted CA. "
            "unavailable != contradicted."
        ),
    }
