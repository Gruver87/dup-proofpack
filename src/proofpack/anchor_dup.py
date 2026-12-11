"""Optional DUP L1 tip observation — borrow tip-safety honesty, not chain rewrite.

Binds a seal to whatever tip /status reports at observation time.
Fail-closed if URL set but unreachable. Never claims L1 endorses the file.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

from proofpack.temporal import DupTipBind, utc_now

DEFAULT_TIP_URLS = (
    "http://127.0.0.1:18180/status",
    "http://127.0.0.1:18181/status",
    "http://127.0.0.1:18182/status",
)


class DupTipError(Exception):
    pass


def configured_tip_url() -> str | None:
    return os.environ.get("PROOFPACK_DUP_TIP_URL") or os.environ.get("DUP_TIP_URL")


def fetch_dup_tip(url: str | None = None, *, timeout: float = 3.0) -> DupTipBind:
    target = url or configured_tip_url()
    if not target:
        # try local mesh ports (industrial 3-node defaults)
        last_err: Exception | None = None
        for u in DEFAULT_TIP_URLS:
            try:
                return fetch_dup_tip(u, timeout=timeout)
            except DupTipError as exc:
                last_err = exc
                continue
        raise DupTipError(
            f"refuse: no DUP tip reachable ({last_err}); "
            "set PROOFPACK_DUP_TIP_URL or start mesh on :18180"
        )

    try:
        req = urllib.request.Request(
            target,
            headers={"Accept": "application/json", "User-Agent": "dup-proofpack/0.4"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 — explicit URL
            raw = resp.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise DupTipError(f"refuse: DUP tip fetch failed for {target}: {exc}") from exc

    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DupTipError(f"refuse: DUP tip JSON invalid from {target}") from exc

    if not isinstance(data, dict):
        raise DupTipError("refuse: DUP tip payload not an object")

    tip_hash = _pick_hash(data)
    height = _pick_height(data)
    if not tip_hash and height is None:
        raise DupTipError(
            f"refuse: DUP /status missing tip hash/height keys from {target}"
        )

    return DupTipBind(
        url=target,
        height=height,
        tip_hash=tip_hash,
        observed_at=utc_now(),
    )


def _pick_hash(data: dict[str, Any]) -> str | None:
    for key in (
        "tip_hash",
        "head_hash",
        "chain_tip_hash",
        "hash",
        "best_hash",
    ):
        v = data.get(key)
        if isinstance(v, str) and len(v) >= 8:
            return v
    # nested
    for nest in ("tip", "chain", "consensus"):
        sub = data.get(nest)
        if isinstance(sub, dict):
            h = _pick_hash(sub)
            if h:
                return h
    return None


def _pick_height(data: dict[str, Any]) -> int | None:
    for key in ("height", "tip_height", "local_height", "block_height"):
        v = data.get(key)
        if isinstance(v, int):
            return v
        if isinstance(v, str) and v.isdigit():
            return int(v)
    for nest in ("tip", "chain", "consensus"):
        sub = data.get(nest)
        if isinstance(sub, dict):
            h = _pick_height(sub)
            if h is not None:
                return h
    return None
