"""MCP stdio — hash/verify/diff/journal/policy; seal needs confirm_write=true."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from proofpack import __version__
from proofpack.diff import diff_packs
from proofpack.hashutil import sha256_file
from proofpack.journal import verify_journal
from proofpack.policy import policy_check_payload
from proofpack.report import build_honesty_report, integrity_ok
from proofpack.seal import SealError, seal_path
from proofpack.verify import VerifyError, verify_pack

TOOLS = [
    {
        "name": "proofpack_hash",
        "description": "SHA-256 a local file. Read-only.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "proofpack_verify",
        "description": "Verify pack; offline or online (OTS + DUP tip quorum). Honesty ladder.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pack": {"type": "string"},
                "content": {"type": "string"},
                "mode": {"type": "string", "enum": ["offline", "online"]},
            },
            "required": ["pack"],
        },
    },
    {
        "name": "proofpack_redteam",
        "description": (
            "Residual Attack Surface: what an adversary can still assert after green verify. "
            "Deterministic still_attackable + rail_matrix. Not a peer green badge."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"pack": {"type": "string"}, "content": {"type": "string"}},
            "required": ["pack"],
        },
    },
    {
        "name": "proofpack_diff",
        "description": "Diff two packs (same content hash vs claim story).",
        "inputSchema": {
            "type": "object",
            "properties": {"pack_a": {"type": "string"}, "pack_b": {"type": "string"}},
            "required": ["pack_a", "pack_b"],
        },
    },
    {
        "name": "proofpack_journal_verify",
        "description": "Verify local hash-chained journal integrity.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "proofpack_policy_check",
        "description": "Refuse dishonest claim vocabulary (PASS/authentic/human-made).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "claims": {"type": "array", "items": {"type": "string"}},
                "steps": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "proofpack_seal_dry_run",
        "description": "Preview a seal (never writes disk).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "claims": {"type": "array", "items": {"type": "string"}},
                "steps": {"type": "array", "items": {"type": "string"}},
                "gaps": {"type": "array", "items": {"type": "string"}},
                "preset": {"type": "string"},
                "close": {"type": "boolean"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "proofpack_seal",
        "description": "Seal to disk. Requires confirm_write=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "confirm_write": {"type": "boolean"},
                "claims": {"type": "array", "items": {"type": "string"}},
                "steps": {"type": "array", "items": {"type": "string"}},
                "gaps": {"type": "array", "items": {"type": "string"}},
                "preset": {"type": "string"},
                "embed": {"type": "boolean"},
                "close": {"type": "boolean"},
            },
            "required": ["path", "confirm_write"],
        },
    },
    {
        "name": "proofpack_scorecard",
        "description": (
            "Fail-closed Rail Scorecard: triad rails + still_attackable + temporal_discord. "
            "Never emits pass/score/ready. Peers sell valid; DUP sells the hole map."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pack": {"type": "string"},
                "content": {"type": "string"},
                "mode": {"type": "string", "enum": ["offline", "online"]},
            },
            "required": ["pack"],
        },
    },
    {
        "name": "proofpack_require",
        "description": (
            "Operator Policy Gate: required_rails must be satisfied. "
            "Returns contract_met + failed_rails — not a PASS/score."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pack": {"type": "string"},
                "policy": {"type": "string", "description": "Path to operator_policy.v1 JSON"},
                "content": {"type": "string"},
                "mode": {"type": "string", "enum": ["offline", "online"]},
            },
            "required": ["pack", "policy"],
        },
    },
    {
        "name": "proofpack_lineage",
        "description": (
            "Walk prev_manifest_sha256 lineage (local filesystem index only). "
            "Broken/missing hops are holes — not authorship proof."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pack": {"type": "string"},
                "search_roots": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["pack"],
        },
    },
]


def _ok_text(payload: Any) -> dict:
    return {"content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}]}


def _handle(name: str, arguments: dict) -> dict:
    if name == "proofpack_hash":
        path = Path(str(arguments.get("path") or ""))
        if not path.is_file():
            return _ok_text({"ok": False, "error": f"not a file: {path}"})
        digest, size = sha256_file(path)
        return _ok_text({"ok": True, "path": str(path), "sha256": digest, "size_bytes": size})

    if name == "proofpack_verify":
        pack = Path(str(arguments.get("pack") or ""))
        content = arguments.get("content")
        mode = str(arguments.get("mode") or "offline")
        try:
            from proofpack.verify_online import verify_pack_modes

            hybrid = verify_pack_modes(
                pack,
                content_path=Path(content) if content else None,
                mode=mode,
                journal=False,
            )
        except VerifyError as exc:
            return _ok_text({"ok": False, "error": str(exc)})
        ok = hybrid.local_ok
        if mode == "online" and hybrid.hybrid_ok is False:
            ok = False
        return _ok_text({"ok": ok, **hybrid.to_dict()})

    if name == "proofpack_redteam":
        pack = Path(str(arguments.get("pack") or ""))
        content = arguments.get("content")
        try:
            from proofpack.verify_online import verify_pack_modes

            hybrid = verify_pack_modes(
                pack,
                content_path=Path(content) if content else None,
                mode="offline",
                journal=False,
            )
        except VerifyError as exc:
            return _ok_text({"ok": False, "error": str(exc)})
        report = hybrid.offline_report
        return _ok_text(
            {
                "ok": hybrid.local_ok,
                "schema": "proofpack.attack_surface.v1",
                "residual_count": report.get("residual_count"),
                "still_attackable": report.get("still_attackable") or [],
                "rail_matrix": report.get("rail_matrix") or {},
                "surface_sha256": report.get("attack_surface_sha256"),
                "evidence_class": report.get("evidence_class"),
                "note": (
                    "Residual Attack Surface — honesty map after integrity. "
                    "Residuals are not failures; empty residual would be dishonest."
                ),
            }
        )

    if name == "proofpack_diff":
        try:
            payload = diff_packs(
                Path(str(arguments.get("pack_a") or "")),
                Path(str(arguments.get("pack_b") or "")),
            )
        except (OSError, ValueError, FileNotFoundError) as exc:
            return _ok_text({"ok": False, "error": str(exc)})
        return _ok_text({"ok": True, **payload})

    if name == "proofpack_journal_verify":
        return _ok_text(verify_journal())

    if name == "proofpack_policy_check":
        return _ok_text(
            policy_check_payload(
                list(arguments.get("claims") or []),
                list(arguments.get("steps") or []),
            )
        )

    if name == "proofpack_seal_dry_run":
        path = Path(str(arguments.get("path") or ""))
        try:
            result = seal_path(
                path,
                claims=list(arguments.get("claims") or []),
                steps=list(arguments.get("steps") or []),
                gaps=list(arguments.get("gaps") or []),
                dry_run=True,
                preset=str(arguments["preset"]) if arguments.get("preset") else None,
                close=bool(arguments.get("close", False)),
                journal=False,
            )
        except SealError as exc:
            return _ok_text({"ok": False, "error": str(exc)})
        return _ok_text(
            {
                "ok": True,
                "dry_run_only": True,
                "status": result.manifest.status,
                "manifest": result.manifest.to_dict(),
            }
        )

    if name == "proofpack_seal":
        if arguments.get("confirm_write") is not True:
            return _ok_text({"ok": False, "error": "refuse: confirm_write=true required"})
        path = Path(str(arguments.get("path") or ""))
        try:
            result = seal_path(
                path,
                claims=list(arguments.get("claims") or []),
                steps=list(arguments.get("steps") or []),
                gaps=list(arguments.get("gaps") or []),
                embed=bool(arguments.get("embed", False)),
                preset=str(arguments["preset"]) if arguments.get("preset") else None,
                close=bool(arguments.get("close", False)),
            )
        except SealError as exc:
            return _ok_text({"ok": False, "error": str(exc)})
        return _ok_text(
            {
                "ok": True,
                "status": result.manifest.status,
                "pack_dir": str(result.pack_dir),
                "manifest": result.manifest.to_dict(),
            }
        )

    if name == "proofpack_scorecard":
        pack = Path(str(arguments.get("pack") or ""))
        content = arguments.get("content")
        mode = str(arguments.get("mode") or "offline")
        try:
            from proofpack.scorecard import ScorecardError, build_rail_scorecard

            card = build_rail_scorecard(
                pack,
                content_path=Path(content) if content else None,
                mode=mode,
            )
        except (ScorecardError, VerifyError) as exc:
            return _ok_text({"ok": False, "error": str(exc)})
        return _ok_text({"ok": True, **card})

    if name == "proofpack_require":
        pack = Path(str(arguments.get("pack") or ""))
        policy = Path(str(arguments.get("policy") or ""))
        content = arguments.get("content")
        mode = str(arguments.get("mode") or "offline")
        try:
            from proofpack.policy_gate import PolicyGateError, evaluate_policy_gate

            result = evaluate_policy_gate(
                pack,
                policy,
                content_path=Path(content) if content else None,
                mode=mode,
            )
        except (PolicyGateError, VerifyError) as exc:
            return _ok_text({"ok": False, "error": str(exc)})
        return _ok_text({"ok": bool(result.get("contract_met")), **result})

    if name == "proofpack_lineage":
        pack = Path(str(arguments.get("pack") or ""))
        roots_raw = arguments.get("search_roots") or []
        roots = [Path(str(r)) for r in roots_raw] if isinstance(roots_raw, list) else []
        try:
            from proofpack.lineage import LineageError, audit_lineage

            audit = audit_lineage(pack, search_roots=roots or None)
        except (LineageError, OSError, ValueError, FileNotFoundError) as exc:
            return _ok_text({"ok": False, "error": str(exc)})
        ok = (audit.get("rail") or {}).get("status") != "contradicted"
        return _ok_text({"ok": ok, **audit})

    return _ok_text({"ok": False, "error": f"unknown tool: {name}"})


def _reply(msg_id: Any, result: dict) -> None:
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result}) + "\n")
    sys.stdout.flush()


def _reply_error(msg_id: Any, code: int, message: str) -> None:
    sys.stdout.write(
        json.dumps({"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}})
        + "\n"
    )
    sys.stdout.flush()


def run_stdio() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        msg_id = msg.get("id")
        method = msg.get("method")
        if method == "initialize":
            _reply(
                msg_id,
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "dup-proofpack", "version": __version__},
                },
            )
        elif method == "tools/list":
            _reply(msg_id, {"tools": TOOLS})
        elif method == "tools/call":
            params = msg.get("params") or {}
            name = params.get("name")
            arguments = params.get("arguments") or {}
            _reply(msg_id, _handle(str(name), arguments if isinstance(arguments, dict) else {}))
        elif method == "notifications/initialized":
            continue
        elif msg_id is not None:
            _reply_error(msg_id, -32601, f"method not found: {method}")
    return 0
