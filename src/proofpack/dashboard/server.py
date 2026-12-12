"""Localhost-only ProofPack dashboard + JSON API."""

from __future__ import annotations

import json
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from proofpack import __version__
from proofpack.hashutil import sha256_file
from proofpack.journal import read_events
from proofpack.presets import list_presets
from proofpack.report import build_honesty_report, integrity_ok
from proofpack.seal import SealError, seal_path
from proofpack.share import build_share_payload, share_markdown
from proofpack.verify import VerifyError, verify_pack

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _json_bytes(payload: Any, status: int = 200) -> tuple[int, bytes, str]:
    body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    return status, body, "application/json; charset=utf-8"


def _seal_payload(body: dict) -> tuple[dict, int]:
    path = str(body.get("path") or "").strip()
    dry_run = bool(body.get("dry_run", False))
    claims = body.get("claims") or []
    steps = body.get("steps") or []
    if not path:
        return {"ok": False, "error": "path required", "error_en": "path required"}, 400
    if not isinstance(claims, list) or not isinstance(steps, list):
        return {"ok": False, "error": "claims/steps must be lists"}, 400
    # Match MCP write gate: real seal needs explicit confirm_write is True (F03).
    if not dry_run and body.get("confirm_write") is not True:
        return {
            "ok": False,
            "error": (
                "refuse: confirm_write must be true (boolean) to write a pack "
                "(dry_run=true for preview). Not PASS."
            ),
            "note_ru": "Нужен confirm_write=true для записи на диск.",
            "note_en": "confirm_write=true required to write a pack.",
        }, 400
    out = body.get("out")
    try:
        result = seal_path(
            Path(path),
            out=Path(out) if out else None,
            claims=[str(c) for c in claims],
            steps=[str(s) for s in steps],
            dry_run=dry_run,
            embed=bool(body.get("embed", False)),
            sign=bool(body.get("sign", False)),
            make_zip=bool(body.get("zip", False)),
            preset=str(body["preset"]) if body.get("preset") else None,
        )
    except SealError as exc:
        return {
            "ok": False,
            "error": str(exc),
            "note_ru": "Отказ seal (fail-closed).",
            "note_en": "Seal refused (fail-closed).",
        }, 400
    return {
        "ok": True,
        "dry_run": result.dry_run,
        "status": result.manifest.status,
        "pack_dir": str(result.pack_dir),
        "manifest_path": str(result.manifest_path),
        "zip_path": str(result.zip_path) if result.zip_path else None,
        "manifest": result.manifest.to_dict(),
        "note_ru": (
            "Превью — диск не писали."
            if result.dry_run
            else "Запечатано. Это хеш на момент seal, не доказательство авторства."
        ),
        "note_en": (
            "Preview — nothing written."
            if result.dry_run
            else "Sealed. Hash at seal time — not authorship proof."
        ),
    }, 200


def _verify_payload(body: dict) -> tuple[dict, int]:
    pack = str(body.get("pack") or "").strip()
    content = body.get("content")
    if not pack:
        return {"ok": False, "error": "pack required"}, 400
    try:
        result = verify_pack(
            Path(pack),
            content_path=Path(str(content)) if content else None,
        )
    except VerifyError as exc:
        return {"ok": False, "error": str(exc)}, 400
    report = build_honesty_report(result)
    return {
        "ok": integrity_ok(report),
        "verdict": result.verdict,
        "report": report.to_dict(),
        "note": report.note,
        "note_ru": {
            "ok": "Хеш совпал — файл не менялся с момента seal.",
            "mismatch": "Хеш не совпал — файл изменён или путь неверный.",
            "missing": "Нечего пересчитать — нет файла или нет digest в манифесте.",
        }.get(result.verdict, result.note),
        "note_en": result.note,
        "expected_sha256": result.expected_sha256,
        "actual_sha256": result.actual_sha256,
        "checked_path": str(result.checked_path) if result.checked_path else None,
        "manifest_status": result.manifest.status,
    }, 200


def _hash_payload(path: str) -> tuple[dict, int]:
    p = Path(path)
    if not p.is_file():
        return {"ok": False, "error": f"not a file: {path}"}, 400
    try:
        digest, size = sha256_file(p)
    except OSError as exc:
        return {"ok": False, "error": str(exc)}, 400
    return {"ok": True, "path": str(p), "sha256": digest, "size_bytes": size}, 200


def _share_payload(body: dict) -> tuple[dict, int]:
    pack = str(body.get("pack") or "").strip()
    if not pack:
        return {"ok": False, "error": "pack required"}, 400
    try:
        payload = build_share_payload(
            Path(pack),
            content_path=Path(str(body["content"])) if body.get("content") else None,
        )
    except (OSError, ValueError, FileNotFoundError) as exc:
        return {"ok": False, "error": str(exc)}, 400
    return {
        "ok": True,
        "payload": payload,
        "markdown": share_markdown(payload),
    }, 200


def _scorecard_payload(body: dict) -> tuple[dict, int]:
    pack = str(body.get("pack") or "").strip()
    if not pack:
        return {"ok": False, "error": "pack required"}, 400
    try:
        from proofpack.scorecard import ScorecardError, build_rail_scorecard

        card = build_rail_scorecard(
            Path(pack),
            content_path=Path(str(body["content"])) if body.get("content") else None,
        )
    except (ScorecardError, VerifyError, OSError, ValueError, FileNotFoundError) as exc:
        return {"ok": False, "error": str(exc)}, 400
    return {
        "ok": True,
        "scorecard": card,
        "note_en": "Hole map — not a score / not PASS.",
        "note_ru": "Карта дыр — не балл / не PASS.",
    }, 200


def _require_payload(body: dict) -> tuple[dict, int]:
    pack = str(body.get("pack") or "").strip()
    policy = str(body.get("policy") or "").strip()
    if not pack or not policy:
        return {"ok": False, "error": "pack and policy required"}, 400
    try:
        from proofpack.policy_gate import PolicyGateError, evaluate_policy_gate

        result = evaluate_policy_gate(
            Path(pack),
            Path(policy),
            content_path=Path(str(body["content"])) if body.get("content") else None,
        )
    except (PolicyGateError, VerifyError, OSError, ValueError, FileNotFoundError) as exc:
        return {"ok": False, "error": str(exc)}, 400
    return {
        "ok": bool(result.get("contract_met")),
        "result": result,
        "note_en": "Operator contract — contract_met != PASS.",
        "note_ru": "Контракт оператора — contract_met != PASS.",
    }, 200


def _export_html_payload(body: dict) -> tuple[dict, int]:
    pack = str(body.get("pack") or "").strip()
    if not pack:
        return {"ok": False, "error": "pack required"}, 400
    try:
        from proofpack.export_html import ExportHtmlError, write_recipient_html

        out = Path(str(body["out"])) if body.get("out") else None
        dest, payload = write_recipient_html(
            Path(pack),
            out=out,
            content_path=Path(str(body["content"])) if body.get("content") else None,
        )
    except (ExportHtmlError, VerifyError, OSError, ValueError, FileNotFoundError) as exc:
        return {"ok": False, "error": str(exc)}, 400
    return {
        "ok": True,
        "path": str(dest),
        "payload": payload,
        "note_en": "Browser hash check only — not signatures/OTS/tip; not PASS.",
        "note_ru": "Только проверка хеша в браузере — не подписи/OTS/tip; не PASS.",
    }, 200


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = f"ProofPackDashboard/{__version__}"

    def log_message(self, fmt: str, *args: Any) -> None:
        sys_stderr = __import__("sys").stderr
        sys_stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON object required")
        return data

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            self._send(200, (STATIC_DIR / "index.html").read_bytes(), "text/html; charset=utf-8")
            return
        if path == "/api/health":
            status, body, ctype = _json_bytes(
                {
                    "ok": True,
                    "version": __version__,
                    "bind": "127.0.0.1",
                    "presets": list_presets(),
                    "honesty_ru": "sealed!=authentic. claims!=proof. scorecard!=PASS.",
                    "honesty_en": "sealed!=authentic. claims!=proof. scorecard!=PASS.",
                    "apis": [
                        "/api/health",
                        "/api/hash",
                        "/api/journal",
                        "/api/seal",
                        "/api/verify",
                        "/api/share",
                        "/api/scorecard",
                        "/api/require",
                        "/api/export-html",
                    ],
                }
            )
            self._send(status, body, ctype)
            return
        if path == "/api/hash":
            p = (qs.get("path") or [""])[0]
            result, code = _hash_payload(p)
            status, body, ctype = _json_bytes(result, code)
            self._send(status, body, ctype)
            return
        if path == "/api/journal":
            limit = int((qs.get("limit") or ["50"])[0] or 50)
            status, body, ctype = _json_bytes(
                {"ok": True, "events": read_events(limit=max(1, min(limit, 200)))}
            )
            self._send(status, body, ctype)
            return

        self._send(404, b'{"ok":false,"error":"not found"}', "application/json")

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/api/seal":
            ctype_in = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype_in and ctype_in != "application/json":
                status, payload, ctype_out = _json_bytes(
                    {
                        "ok": False,
                        "error": "refuse: Content-Type must be application/json",
                    },
                    415,
                )
                self._send(status, payload, ctype_out)
                return
            origin = (self.headers.get("Origin") or "").strip()
            if origin and not (
                origin.startswith("http://127.0.0.1:")
                or origin.startswith("http://localhost:")
            ):
                status, payload, ctype_out = _json_bytes(
                    {"ok": False, "error": "refuse: Origin not allowed for /api/seal"},
                    403,
                )
                self._send(status, payload, ctype_out)
                return
        try:
            body = self._read_json()
        except (ValueError, json.JSONDecodeError) as exc:
            status, payload, ctype = _json_bytes({"ok": False, "error": str(exc)}, 400)
            self._send(status, payload, ctype)
            return

        if parsed.path == "/api/seal":
            result, code = _seal_payload(body)
            status, payload, ctype = _json_bytes(result, code)
            self._send(status, payload, ctype)
            return
        if parsed.path == "/api/verify":
            result, code = _verify_payload(body)
            status, payload, ctype = _json_bytes(result, code)
            self._send(status, payload, ctype)
            return
        if parsed.path == "/api/share":
            result, code = _share_payload(body)
            status, payload, ctype = _json_bytes(result, code)
            self._send(status, payload, ctype)
            return
        if parsed.path == "/api/scorecard":
            result, code = _scorecard_payload(body)
            status, payload, ctype = _json_bytes(result, code)
            self._send(status, payload, ctype)
            return
        if parsed.path == "/api/require":
            result, code = _require_payload(body)
            status, payload, ctype = _json_bytes(result, code)
            self._send(status, payload, ctype)
            return
        if parsed.path == "/api/export-html":
            result, code = _export_html_payload(body)
            status, payload, ctype = _json_bytes(result, code)
            self._send(status, payload, ctype)
            return

        self._send(404, b'{"ok":false,"error":"not found"}', "application/json")


def run_dashboard(
    *,
    host: str = "127.0.0.1",
    port: int = 8799,
    open_browser: bool = True,
) -> int:
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("dashboard binds localhost only")
    httpd = ThreadingHTTPServer((host, port), DashboardHandler)
    url = f"http://{host}:{port}/"
    print("=" * 64)
    print(f"ProofPack dashboard {__version__}")
    print(f"Open: {url}")
    print("Local only. Ctrl+C to stop.")
    print("=" * 64)
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nDashboard stopped.")
    finally:
        httpd.server_close()
    return 0
