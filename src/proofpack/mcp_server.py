"""MCP stdio — hash / verify / seal dry-run; seal write only with confirm_write=true."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from proofpack import __version__
from proofpack.hashutil import sha256_file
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
        "description": "Verify a ProofPack; returns honesty ladder (proves / does_not_prove).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pack": {"type": "string"},
                "content": {"type": "string"},
            },
            "required": ["pack"],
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
                "preset": {"type": "string"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "proofpack_seal",
        "description": (
            "Seal a file to disk. Requires confirm_write=true. "
            "Without confirm this tool refuses (fail-closed)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "confirm_write": {"type": "boolean"},
                "claims": {"type": "array", "items": {"type": "string"}},
                "steps": {"type": "array", "items": {"type": "string"}},
                "preset": {"type": "string"},
                "embed": {"type": "boolean"},
            },
            "required": ["path", "confirm_write"],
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
        try:
            result = verify_pack(
                pack, content_path=Path(content) if content else None
            )
        except VerifyError as exc:
            return _ok_text({"ok": False, "error": str(exc)})
        report = build_honesty_report(result)
        return _ok_text(
            {
                "ok": integrity_ok(report),
                "verdict": result.verdict,
                "report": report.to_dict(),
                "expected_sha256": result.expected_sha256,
                "actual_sha256": result.actual_sha256,
            }
        )

    if name == "proofpack_seal_dry_run":
        path = Path(str(arguments.get("path") or ""))
        try:
            result = seal_path(
                path,
                claims=list(arguments.get("claims") or []),
                steps=list(arguments.get("steps") or []),
                dry_run=True,
                preset=str(arguments["preset"]) if arguments.get("preset") else None,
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
                "note": "MCP dry-run never writes — use proofpack_seal with confirm_write=true",
            }
        )

    if name == "proofpack_seal":
        if arguments.get("confirm_write") is not True:
            return _ok_text(
                {
                    "ok": False,
                    "error": "refuse: confirm_write=true required to write a seal",
                }
            )
        path = Path(str(arguments.get("path") or ""))
        try:
            result = seal_path(
                path,
                claims=list(arguments.get("claims") or []),
                steps=list(arguments.get("steps") or []),
                dry_run=False,
                embed=bool(arguments.get("embed", False)),
                preset=str(arguments["preset"]) if arguments.get("preset") else None,
            )
        except SealError as exc:
            return _ok_text({"ok": False, "error": str(exc)})
        return _ok_text(
            {
                "ok": True,
                "status": result.manifest.status,
                "pack_dir": str(result.pack_dir),
                "manifest": result.manifest.to_dict(),
                "note": "Sealed on disk. Claims are not authorship proof.",
            }
        )

    return _ok_text({"ok": False, "error": f"unknown tool: {name}"})


def _reply(msg_id: Any, result: dict) -> None:
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result}) + "\n")
    sys.stdout.flush()


def _reply_error(msg_id: Any, code: int, message: str) -> None:
    sys.stdout.write(
        json.dumps(
            {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}
        )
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
