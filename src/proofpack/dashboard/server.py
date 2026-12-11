"""Localhost-only ProofPack dashboard + JSON API."""

from __future__ import annotations

import json
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from proofpack import __version__
from proofpack.hashutil import sha256_file
from proofpack.seal import SealError, seal_path
from proofpack.verify import verify_pack

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _json_bytes(payload: Any, status: int = 200) -> tuple[int, bytes, str]:
    body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    return status, body, "application/json; charset=utf-8"


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = f"ProofPackDashboard/{__version__}"

    def log_message(self, fmt: str, *args: Any) -> None:
        __import__("sys").stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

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
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            self._send(200, (STATIC_DIR / "index.html").read_bytes(), "text/html; charset=utf-8")
            return
        if path == "/api/health":
            st, body, ctype = _json_bytes(
                {
                    "ok": True,
                    "version": __version__,
                    "bind": "127.0.0.1",
                    "note_ru": "Только localhost. sealed ≠ authentic.",
                    "note_en": "Localhost only. sealed ≠ authentic.",
                }
            )
            self._send(st, body, ctype)
            return
        self._send(404, b'{"ok":false,"error":"not found"}', "application/json")

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        try:
            body = self._read_json()
        except (ValueError, json.JSONDecodeError) as exc:
            st, payload, ctype = _json_bytes({"ok": False, "error": str(exc)}, 400)
            self._send(st, payload, ctype)
            return

        if path == "/api/hash":
            p = Path(str(body.get("path") or ""))
            if not p.is_file():
                st, payload, ctype = _json_bytes({"ok": False, "error": f"not a file: {p}"}, 400)
                self._send(st, payload, ctype)
                return
            digest, size = sha256_file(p)
            st, payload, ctype = _json_bytes(
                {"ok": True, "sha256": digest, "size_bytes": size, "path": str(p)}
            )
            self._send(st, payload, ctype)
            return

        if path == "/api/seal":
            p = Path(str(body.get("path") or ""))
            dry_run = bool(body.get("dry_run", False))
            claims = body.get("claims") or []
            steps = body.get("steps") or []
            out = body.get("out")
            if not isinstance(claims, list) or not isinstance(steps, list):
                st, payload, ctype = _json_bytes(
                    {"ok": False, "error": "claims/steps must be lists"}, 400
                )
                self._send(st, payload, ctype)
                return
            try:
                result = seal_path(
                    p,
                    out=Path(out) if out else None,
                    claims=[str(c) for c in claims],
                    steps=[str(s) for s in steps],
                    dry_run=dry_run,
                )
            except (SealError, ValueError, OSError) as exc:
                st, payload, ctype = _json_bytes({"ok": False, "error": str(exc)}, 400)
                self._send(st, payload, ctype)
                return
            st, payload, ctype = _json_bytes(
                {
                    "ok": True,
                    "dry_run": dry_run,
                    "pack_dir": str(result.pack_dir),
                    "manifest": result.manifest.to_dict(),
                    "note_ru": "Хеш зафиксирован. claims — самозаявления, не доказательство авторства.",
                    "note_en": "Hash sealed. claims are self-statements, not authorship proof.",
                }
            )
            self._send(st, payload, ctype)
            return

        if path == "/api/verify":
            pack = Path(str(body.get("pack") or ""))
            source = body.get("source")
            try:
                result = verify_pack(
                    pack, source=Path(source) if source else None
                )
            except (OSError, ValueError, FileNotFoundError) as exc:
                st, payload, ctype = _json_bytes({"ok": False, "error": str(exc)}, 400)
                self._send(st, payload, ctype)
                return
            st, payload, ctype = _json_bytes(
                {
                    "ok": result.ok,
                    "verdict": result.verdict,
                    "message": result.message,
                    "actual_sha256": result.actual_sha256,
                    "manifest": result.manifest.to_dict(),
                    "note_ru": "ok = хеш совпал. Это не authentic / не human-made.",
                    "note_en": "ok = hash matches. Not authentic / not human-made.",
                }
            )
            self._send(st, payload, ctype)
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
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nDashboard stopped.")
    finally:
        httpd.server_close()
    return 0
