"""DUP L1 tip observation — 2-of-3 mesh quorum (tip-safety honesty).

Never claims L1 endorses content. Hybrid profile requires quorum success.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections import Counter
from typing import Any

from proofpack.temporal import DupTipBind, ExternalReceipt, utc_now

DEFAULT_TIP_URLS = (
    "http://127.0.0.1:18180/status",
    "http://127.0.0.1:18181/status",
    "http://127.0.0.1:18182/status",
)


class DupTipError(Exception):
    pass


def configured_tip_url() -> str | None:
    return os.environ.get("PROOFPACK_DUP_TIP_URL") or os.environ.get("DUP_TIP_URL")


def tip_urls(*, single: str | None = None) -> list[str]:
    if single:
        return [single]
    env = configured_tip_url()
    if env:
        # comma-separated override
        parts = [u.strip() for u in env.split(",") if u.strip()]
        if parts:
            return parts
    return list(DEFAULT_TIP_URLS)


def _fetch_one(url: str, *, timeout: float) -> DupTipBind:
    try:
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/json", "User-Agent": "dup-proofpack/0.5"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            raw = resp.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise DupTipError(f"DUP tip fetch failed for {url}: {exc}") from exc

    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DupTipError(f"DUP tip JSON invalid from {url}") from exc

    if not isinstance(data, dict):
        raise DupTipError(f"DUP tip payload not an object from {url}")

    tip_hash = _pick_hash(data)
    height = _pick_height(data)
    if not tip_hash and height is None:
        raise DupTipError(f"DUP /status missing tip hash/height from {url}")

    return DupTipBind(
        url=url,
        height=height,
        tip_hash=tip_hash,
        observed_at=utc_now(),
        quorum_size=1,
        quorum_required=1,
        agreeing_urls=[url],
    )


def fetch_dup_tip(
    url: str | None = None,
    *,
    timeout: float = 3.0,
    quorum: int = 1,
) -> DupTipBind:
    """Fetch tip. quorum=1 → first success; quorum=2 → 2-of-N agreeing tip_hash."""
    if quorum <= 1 and url:
        return _fetch_one(url, timeout=timeout)
    if quorum <= 1 and configured_tip_url() and "," not in (configured_tip_url() or ""):
        return _fetch_one(configured_tip_url() or "", timeout=timeout)

    return fetch_dup_tip_quorum(quorum=max(1, quorum), timeout=timeout, urls=tip_urls(single=url))


def fetch_dup_tip_quorum(
    *,
    quorum: int = 2,
    timeout: float = 3.0,
    urls: list[str] | None = None,
) -> DupTipBind:
    """Require `quorum` nodes to agree on the same tip_hash (2-of-3 for mesh)."""
    targets = urls or tip_urls()
    if len(targets) < quorum:
        raise DupTipError(
            f"refuse: need at least {quorum} tip URLs for quorum, got {len(targets)}"
        )

    observations: list[DupTipBind] = []
    errors: list[str] = []
    for u in targets:
        try:
            observations.append(_fetch_one(u, timeout=timeout))
        except DupTipError as exc:
            errors.append(str(exc))

    if len(observations) < quorum:
        raise DupTipError(
            f"refuse: DUP tip quorum {quorum} not met "
            f"(got {len(observations)}/{len(targets)}); " + "; ".join(errors[:3])
        )

    # majority by tip_hash (prefer hash over height-only)
    keyed = [o for o in observations if o.tip_hash]
    if not keyed:
        raise DupTipError("refuse: no tip_hash in DUP observations")

    counts = Counter(o.tip_hash for o in keyed)
    tip_hash, n = counts.most_common(1)[0]
    if n < quorum:
        raise DupTipError(
            f"refuse: tip_hash disagreement — best agreement {n}/{quorum} required "
            f"(hashes={dict(counts)})"
        )

    agreeing = [o for o in keyed if o.tip_hash == tip_hash]
    heights = [o.height for o in agreeing if o.height is not None]
    primary = agreeing[0]
    primary.quorum_size = len(observations)
    primary.quorum_required = quorum
    primary.agreeing_urls = [o.url for o in agreeing]
    if heights:
        primary.height = heights[0]
    primary.note = (
        f"DUP tip quorum {n}-of-{len(targets)} agreed on tip_hash. "
        "Observation only — not L1 endorsement of content."
    )
    return primary


def tip_receipts(bind: DupTipBind) -> list[ExternalReceipt]:
    return [
        ExternalReceipt(
            kind="dup_tip_quorum" if bind.quorum_required > 1 else "dup_tip",
            url=u,
            status="observed",
            observed_at=bind.observed_at,
            inclusion_ref=bind.tip_hash,
            detail=f"height={bind.height} quorum={bind.quorum_required}",
        )
        for u in (bind.agreeing_urls or [bind.url])
    ]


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
