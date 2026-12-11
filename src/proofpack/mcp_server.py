"""MCP stdio — hash / verify / seal dry-run only (never writes)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from proofpack import __version__
from proofpack.hashutil import sha256_file
from proofpack.seal import SealError, seal_path
from proofpack.verify import verify_pack

PROTOCOL = "2024-11-05"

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
        "description": "Verify a ProofPack against its source file. Read-only.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pack": {"type": "string"},
                "source": {"type": "string"},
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
            },
            "required": ["path"],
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
        return _ok_text({"ok": True, "sha256": digest, "size_bytes": size, "path": str(path)})

    if name == "proofpack_verify":
        pack = Path(str(arguments.get("pack") or ""))
        source = arguments.get("source")
        try:
            r = verify_pack(pack, source=Path(source) if source else None)
        except (OSError, ValueError, FileNotFoundError) as exc:
            return _ok_text({"ok": False, "error": str(exc)})
        return _ok_text(
            {
                "ok": r.ok,
                "verdict": r.verdict,
                "message": r.message,
                "actual_sha256": r.actual_sha256,
            }
        )

    if name == "proofpack_seal_dry_run":
        path = Path(str(arguments.get("path") or ""))
        try:
            r = seal_path(
                path,
                claims=list(arguments.get("claims") or []),
                steps=list(arguments.get("steps") or []),
                dry_run=True,
            )
        except (SealError, ValueError, OSError) as exc:
            return _ok_text({"ok": False, "error": str(exc)})
        return _ok_text(
            {
                "ok": True,
                "dry_run_only": True,
                "would_pack": str(r.pack_dir),
                "manifest": r.manifest.to_dict(),
                "note": "MCP never writes — use CLI/UI to seal",
            }
        )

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
                    "protocolVersion": PROTOCOL,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "dup-proofpack", "version": __version__},
                },
            )
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            _reply(msg_id, {"tools": TOOLS})
        elif method == "tools/call":
            params = msg.get("params") or {}
            name = params.get("name")
            arguments = params.get("arguments") or {}
            _reply(msg_id, _handle(str(name), arguments if isinstance(arguments, dict) else {}))
        elif method == "ping":
            _reply(msg_id, {})
        else:
            if msg_id is not None:
                _reply_error(msg_id, -32601, f"method not found: {method}")
    return 0
