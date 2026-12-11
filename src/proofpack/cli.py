"""CLI: seal / verify / show / doctor / dashboard / mcp."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from proofpack import __version__
from proofpack.manifest import load_manifest
from proofpack.paths import find_pack_manifest
from proofpack.seal import SealError, seal_path
from proofpack.verify import VerifyError, verify_pack


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="proofpack",
        description=(
            "DUP ProofPack — local content seal (SHA-256 + honest claims). "
            "Not C2PA. Not 'human-made'. No API keys."
        ),
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    seal_p = sub.add_parser("seal", help="Seal a file into *.proofpack/manifest.json")
    seal_p.add_argument("path", type=Path)
    seal_p.add_argument("-o", "--out", type=Path, help="Output pack directory")
    seal_p.add_argument(
        "--claim",
        action="append",
        default=[],
        dest="claims",
        metavar="KEY=VALUE",
        help="Self-attestation claim (repeatable); not cryptographic proof",
    )
    seal_p.add_argument(
        "--step",
        action="append",
        default=[],
        dest="steps",
        help="Process note (repeatable)",
    )
    seal_p.add_argument("--dry-run", action="store_true")
    seal_p.add_argument("--json", action="store_true")

    ver_p = sub.add_parser("verify", help="Re-hash and compare to sealed digest")
    ver_p.add_argument("pack", type=Path, help="Pack dir, manifest.json, or source file")
    ver_p.add_argument(
        "--content",
        type=Path,
        help="Override path to content file to hash",
    )
    ver_p.add_argument("--json", action="store_true")

    show_p = sub.add_parser("show", help="Print manifest")
    show_p.add_argument("pack", type=Path)
    show_p.add_argument("--json", action="store_true")

    doc = sub.add_parser("doctor", help="Self-check")
    doc.add_argument("--json", action="store_true")

    for name, help_text in (
        ("dashboard", "Open localhost console (RU/EN)"),
        ("console", "Alias for dashboard"),
    ):
        dash = sub.add_parser(name, help=help_text)
        dash.add_argument("--port", type=int, default=8799)
        dash.add_argument("--host", default="127.0.0.1")
        dash.add_argument("--no-open", action="store_true")

    sub.add_parser("mcp", help="MCP stdio (hash / verify / seal dry-run only)")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "doctor":
        payload = {
            "version": __version__,
            "ok": True,
            "schema": "proofpack.manifest.v1",
            "honesty": (
                "Statuses: sealed|incomplete|refused. "
                "Never PASS/authentic/human-made without evidence."
            ),
            "note_ru": "Локальный seal. Без API-ключей. Claims ≠ proof.",
            "note_en": "Local seal. No API keys. Claims are not proof.",
        }
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(f"ProofPack {__version__} — doctor OK")
            print(f"schema: {payload['schema']}")
            print(payload["honesty"])
        return 0

    if args.cmd == "seal":
        try:
            result = seal_path(
                args.path,
                out=args.out,
                claims=list(args.claims),
                steps=list(args.steps),
                dry_run=bool(args.dry_run),
            )
        except SealError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": True,
                        "dry_run": result.dry_run,
                        "pack_dir": str(result.pack_dir),
                        "manifest_path": str(result.manifest_path),
                        "manifest": result.manifest.to_dict(),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            head = "DRY-RUN" if result.dry_run else "SEALED"
            print("=" * 64)
            print(f"{head} status={result.manifest.status}")
            print(f"sha256: {result.manifest.content_sha256}")
            print(f"size:   {result.manifest.size_bytes} bytes")
            print(f"pack:   {result.pack_dir}")
            if not result.dry_run:
                print(f"manifest: {result.manifest_path}")
            print("claims are self-assertions — not authorship proof.")
            print("=" * 64)
        return 0

    if args.cmd == "verify":
        try:
            result = verify_pack(args.pack, content_path=args.content)
        except VerifyError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(
                json.dumps(
                    {
                        "verdict": result.verdict,
                        "ok": result.ok,
                        "expected_sha256": result.expected_sha256,
                        "actual_sha256": result.actual_sha256,
                        "checked_path": str(result.checked_path)
                        if result.checked_path
                        else None,
                        "note": result.note,
                        "manifest_status": result.manifest.status,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print("=" * 64)
            print(f"VERIFY {result.verdict.upper()}")
            print(result.note)
            print(f"expected: {result.expected_sha256}")
            print(f"actual:   {result.actual_sha256}")
            if result.checked_path:
                print(f"file:     {result.checked_path}")
            print("=" * 64)
        return 0 if result.ok else 1

    if args.cmd == "show":
        try:
            man_path = find_pack_manifest(args.pack)
            manifest = load_manifest(man_path)
        except (OSError, ValueError, FileNotFoundError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(manifest.to_json(), end="")
        else:
            print(manifest.to_json(), end="")
        return 0

    if args.cmd in ("dashboard", "console"):
        from proofpack.dashboard import run_dashboard

        if args.host not in ("127.0.0.1", "localhost", "::1"):
            print("REFUSE: dashboard binds localhost only", file=sys.stderr)
            return 2
        return run_dashboard(
            host=args.host,
            port=int(args.port),
            open_browser=not bool(args.no_open),
        )

    if args.cmd == "mcp":
        from proofpack.mcp_server import run_stdio

        return run_stdio()

    parser.error(f"unknown command: {args.cmd}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
