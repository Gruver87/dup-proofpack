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

# TDQS-oriented tool defs (Glama): purpose + when/when-not + annotations +
# per-param descriptions + documented outputSchema. Score ≠ PASS ≠ soak.
_PATH = {
    "type": "string",
    "description": "Absolute or workspace-relative filesystem path.",
}
_PACK = {
    "type": "string",
    "description": "Path to a .proofpack directory (or pack root with manifest).",
}
_CONTENT = {
    "type": "string",
    "description": (
        "Optional path to the sealed content bytes. Omit when the pack embeds "
        "or resolves content itself."
    ),
}
_MODE = {
    "type": "string",
    "enum": ["offline", "online"],
    "description": (
        "offline = local integrity only; online = also probe optional OTS/Rekor/"
        "DUP tip rails (network refuse is honest, not a crash)."
    ),
}
_CLAIMS = {
    "type": "array",
    "items": {"type": "string"},
    "description": (
        "Self-assertion claim strings (e.g. kind=agent-output). Never use PASS/"
        "authentic/human-made — proofpack_policy_check will refuse them."
    ),
}
_STEPS = {
    "type": "array",
    "items": {"type": "string"},
    "description": "Human-readable process steps recorded in the manifest (not proof).",
}
_GAPS = {
    "type": "array",
    "items": {"type": "string"},
    "description": "Explicit honesty gaps the operator acknowledges (encouraged).",
}
_PRESET = {
    "type": "string",
    "enum": ["agent", "transcript", "local"],
    "description": "Named claim/step preset merged before seal. Still self-assertions.",
}
_CLOSE = {
    "type": "boolean",
    "description": "If true, attempt close semantics on the seal path (see CLI --close).",
}
_OK_ERR = {
    "type": "object",
    "properties": {
        "ok": {"type": "boolean", "description": "Tool-level success flag (not a PASS grade)."},
        "error": {"type": "string", "description": "Present when ok=false."},
    },
    "required": ["ok"],
}
_STILL_ATTACKABLE_ITEM = {
    "type": "object",
    "description": (
        "ResidualThreat object (id / severity / adversary_can / because / "
        "mitigated_by). Not a string badge."
    ),
    "properties": {
        "id": {"type": "string", "description": "Stable threat id."},
        "severity": {"type": "string", "description": "Severity label (not a score)."},
        "adversary_can": {
            "type": "string",
            "description": "What an adversary can still claim after green integrity.",
        },
        "because": {"type": "string", "description": "Why the residual remains."},
        "mitigated_by": {
            "type": "string",
            "description": "Operator next step that narrows the residual (if any).",
        },
    },
}
_STILL_ATTACKABLE = {
    "type": "array",
    "items": _STILL_ATTACKABLE_ITEM,
    "description": "Residual Attack Surface entries — hole map, not a grade.",
}

TOOLS = [
    {
        "name": "proofpack_hash",
        "title": "Hash file (SHA-256)",
        "description": (
            "Compute SHA-256 and size_bytes of one local file; returns {ok, path, "
            "sha256, size_bytes}. Call for a quick digest before seal. Not pack "
            "integrity (proofpack_verify), not residual hole map (proofpack_redteam), "
            "not rail scorecard (proofpack_scorecard). Read-only; no credentials. "
            "Hash ≠ PASS / ≠ authorship."
        ),
        "annotations": {
            "title": "Hash file (SHA-256)",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {"path": {**_PATH, "description": "File to hash (must exist)."}},
            "required": ["path"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                **_OK_ERR["properties"],
                "path": {"type": "string"},
                "sha256": {"type": "string", "description": "Lowercase hex digest."},
                "size_bytes": {"type": "integer"},
            },
            "required": ["ok"],
        },
    },
    {
        "name": "proofpack_verify",
        "title": "Verify pack",
        "description": (
            "Verify a ProofPack against the honesty ladder (local integrity; optional "
            "online rails); returns {ok, local_ok, residual_count, does_not_prove,…}. "
            "Call when you need integrity ok/mismatch for one pack. Not residual "
            "attack surface (proofpack_redteam), not rail triad map "
            "(proofpack_scorecard), not operator contract (proofpack_require), not "
            "file digest only (proofpack_hash). Never treat ok as PASS/authorship. "
            "Online mode may call public networks; refuse/unavailable is honest."
        ),
        "annotations": {
            "title": "Verify pack",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {"pack": _PACK, "content": _CONTENT, "mode": _MODE},
            "required": ["pack"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                **_OK_ERR["properties"],
                "local_ok": {
                    "type": "boolean",
                    "description": "Integrity ladder ok — not PASS / not authorship.",
                },
                "hybrid_ok": {"type": ["boolean", "null"]},
                "evidence_class": {"type": "string"},
                "residual_count": {
                    "type": "integer",
                    "description": "Count of still_attackable residuals after verify.",
                },
                "does_not_prove": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Explicit non-claims (honesty surface).",
                },
            },
            "required": ["ok"],
        },
    },
    {
        "name": "proofpack_redteam",
        "title": "Residual Attack Surface (RAS)",
        "description": (
            "List what an adversary can still assert after a green local verify: "
            "still_attackable + rail_matrix (schema proofpack.attack_surface.v1). "
            "Use after proofpack_verify when you need the hole map, not a badge. "
            "Do not use as a peer 'valid' score — residuals are expected; empty "
            "residual would be dishonest. Offline-only; prefer proofpack_scorecard "
            "when you also need temporal_discord / key_status / lineage rails."
        ),
        "annotations": {
            "title": "Residual Attack Surface (RAS)",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {"pack": _PACK, "content": _CONTENT},
            "required": ["pack"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                **_OK_ERR["properties"],
                "schema": {"type": "string"},
                "residual_count": {"type": "integer"},
                "still_attackable": _STILL_ATTACKABLE,
                "rail_matrix": {"type": "object"},
                "surface_sha256": {"type": "string"},
                "evidence_class": {"type": "string"},
                "note": {"type": "string"},
            },
            "required": ["ok"],
        },
    },
    {
        "name": "proofpack_diff",
        "title": "Diff two packs",
        "description": (
            "Compare two ProofPack manifests: same content hash vs divergent claim "
            "story; returns {ok, same_content, claim_delta}. Use to audit two seals "
            "of related bytes. Not integrity verify (proofpack_verify per pack "
            "first if unknown), not RAS hole map (proofpack_redteam), not rail "
            "scorecard (proofpack_scorecard). Read-only. Diff ≠ PASS."
        ),
        "annotations": {
            "title": "Diff two packs",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "pack_a": {**_PACK, "description": "First pack path."},
                "pack_b": {**_PACK, "description": "Second pack path."},
            },
            "required": ["pack_a", "pack_b"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                **_OK_ERR["properties"],
                "same_content": {"type": "boolean"},
                "claim_delta": {"type": "object"},
            },
            "required": ["ok"],
        },
    },
    {
        "name": "proofpack_journal_verify",
        "title": "Verify local journal",
        "description": (
            "Verify integrity of the local hash-chained seal journal on this host; "
            "returns {ok, entries}. Call for operator hygiene of append-only "
            "history (no parameters). Not a specific pack verify "
            "(proofpack_verify), not RAS (proofpack_redteam), not rail scorecard "
            "(proofpack_scorecard). Not a remote audit log or notarization. "
            "Journal ok ≠ PASS."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "entries": {"type": "integer"},
                "error": {"type": "string"},
            },
        },
    },
    {
        "name": "proofpack_policy_check",
        "title": "Claim vocabulary gate",
        "description": (
            "Statically refuse dishonest claim vocabulary (PASS, authentic, "
            "human-made, and similar) before sealing. Use on draft claims/steps "
            "prior to proofpack_seal_dry_run or proofpack_seal. Does not touch "
            "disk and does not evaluate rail contracts — for required_rails use "
            "proofpack_require. Empty inputs yield an allow/refuse payload for the "
            "empty set."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {"claims": _CLAIMS, "steps": _STEPS},
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {
                    "type": "boolean",
                    "description": "True when vocabulary is allowed.",
                },
                "refused": {
                    "type": "boolean",
                    "description": "True when dishonest vocabulary was refused.",
                },
                "note": {"type": "string", "description": "Honesty note when ok."},
                "error": {"type": "string", "description": "Refuse reason when not ok."},
            },
            "required": ["ok", "refused"],
        },
    },
    {
        "name": "proofpack_seal_dry_run",
        "title": "Preview seal (no write)",
        "description": (
            "Build a seal manifest preview for a file without writing any pack to "
            "disk. Use to inspect status/claims before committing. For the real "
            "write use proofpack_seal with confirm_write=true. Run "
            "proofpack_policy_check first if claims may contain banned words. "
            "Never creates .proofpack directories."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {**_PATH, "description": "Content file to preview-seal."},
                "claims": _CLAIMS,
                "steps": _STEPS,
                "gaps": _GAPS,
                "preset": _PRESET,
                "close": _CLOSE,
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                **_OK_ERR["properties"],
                "dry_run_only": {"type": "boolean"},
                "status": {"type": "string"},
                "manifest": {"type": "object"},
            },
            "required": ["ok"],
        },
    },
    {
        "name": "proofpack_seal",
        "title": "Seal to disk",
        "description": (
            "Write a .proofpack beside the content file (manifest + evidence). "
            "Destructive/side-effecting: creates directories and may embed bytes. "
            "Hard refuse unless confirm_write is exactly true. Prefer "
            "proofpack_seal_dry_run first; check claims with proofpack_policy_check. "
            "Does not prove authorship or authenticity — sealed ≠ PASS."
        ),
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {**_PATH, "description": "Content file to seal."},
                "confirm_write": {
                    "type": "boolean",
                    "description": "Must be true or the tool refuses without writing.",
                },
                "claims": _CLAIMS,
                "steps": _STEPS,
                "gaps": _GAPS,
                "preset": _PRESET,
                "embed": {
                    "type": "boolean",
                    "description": "If true, copy content bytes into the pack.",
                },
                "close": _CLOSE,
            },
            "required": ["path", "confirm_write"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                **_OK_ERR["properties"],
                "status": {"type": "string"},
                "pack_dir": {"type": "string"},
                "manifest": {"type": "object"},
            },
            "required": ["ok"],
        },
    },
    {
        "name": "proofpack_scorecard",
        "title": "Rail Scorecard",
        "description": (
            "Emit the fail-closed Rail Scorecard: triad rails + still_attackable + "
            "temporal_discord (and key/lineage rails when present). Use when the "
            "operator wants a hole map across rails. Never emits pass/score/ready/"
            "grade — peers sell valid; DUP sells residuals. For a boolean operator "
            "contract use proofpack_require; for RAS-only use proofpack_redteam; "
            "for single-pack ok use proofpack_verify. Online mode may hit public "
            "networks; unavailable rails stay unavailable."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {"pack": _PACK, "content": _CONTENT, "mode": _MODE},
            "required": ["pack"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                **_OK_ERR["properties"],
                "rails": {"type": "object"},
                "still_attackable": _STILL_ATTACKABLE,
                "temporal_discord": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Temporal discord notes from rail_matrix.",
                },
            },
            "required": ["ok"],
        },
    },
    {
        "name": "proofpack_require",
        "title": "Operator Policy Gate",
        "description": (
            "Evaluate an operator_policy.v1 JSON against a pack: returns contract_met "
            "and failed_rails only. Use when a deployment gate must enforce "
            "required_rails. Not a score and not PASS — failed_rails list the holes. "
            "Build the rail map with proofpack_scorecard; vocabulary-only checks use "
            "proofpack_policy_check. Policy file must already exist on disk."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "pack": _PACK,
                "policy": {
                    "type": "string",
                    "description": "Path to operator_policy.v1 JSON (required_rails, etc.).",
                },
                "content": _CONTENT,
                "mode": _MODE,
            },
            "required": ["pack", "policy"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                **_OK_ERR["properties"],
                "contract_met": {"type": "boolean"},
                "failed_rails": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["ok"],
        },
    },
    {
        "name": "proofpack_lineage",
        "title": "Lineage audit",
        "description": (
            "Walk prev_manifest_sha256 hops using a local filesystem index only. "
            "Use to surface broken/missing lineage holes. Not authorship proof and "
            "not a global registry. Prefer proofpack_scorecard when lineage is one "
            "rail among many; use this tool for a focused chain walk. Optional "
            "search_roots limit where packs are indexed."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "pack": _PACK,
                "search_roots": {
                    "type": "array",
                    "items": _PATH,
                    "description": (
                        "Directories to search for prior packs. Omit for default roots."
                    ),
                },
            },
            "required": ["pack"],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                **_OK_ERR["properties"],
                "rail": {"type": "object"},
                "hops": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["ok"],
        },
    },
]


def _normalize_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Presenter/TDQS: annotations.title required; keep top-level title for humans."""
    out: list[dict[str, Any]] = []
    for raw in tools:
        tool = dict(raw)
        ann = dict(tool.get("annotations") or {})
        title = str(tool.get("title") or ann.get("title") or "").strip()
        if title:
            ann["title"] = title
            tool["title"] = title
        tool["annotations"] = ann
        out.append(tool)
    return out


TOOLS = _normalize_tools(TOOLS)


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
        payload = {"ok": ok, **hybrid.to_dict()}
        report = hybrid.offline_report or {}
        payload.setdefault("residual_count", report.get("residual_count"))
        payload.setdefault("does_not_prove", list(report.get("does_not_prove") or []))
        payload.setdefault("evidence_class", report.get("evidence_class"))
        return _ok_text(payload)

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
