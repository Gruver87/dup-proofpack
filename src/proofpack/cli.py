"""CLI: seal / verify / show / doctor / dashboard / mcp."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from proofpack import __version__
from proofpack.manifest import load_manifest
from proofpack.seal import SealError, seal_path
from proofpack.verify import verify_pack


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="proofpack",
        description=(
            "DUP ProofPack — local content seal (SHA-256 + honest claims). "
            "Not C2PA. Not human-made attestation. No API keys."
        ),
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    seal_p = sub.add_parser("seal", help="Seal a file into a *.proofpack directory")
    seal_p.add_argument("path", type=Path)
    seal_p.add_argument("-o", "--out", type=Path, help="Output pack directory")
    seal_p.add_argument(
        "--claim",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Self-statement claim (repeatable); not proof",
    )
    seal_p.add_argument(
        "--step",
        action="append",
        default=[],
        metavar="TEXT",
        help="Process step note (repeatable)",
    )
    seal_p.add_argument("--dry-run", action="store_true")
    seal_p.add_argument("--json", action="store_true")

    ver_p = sub.add_parser("verify", help="Re-hash source and compare to manifest")
    ver_p.add_argument("pack", type=Path, help="Pack dir or manifest.json")
    ver_p.add_argument(
        "--source",
        type=Path,
        help="Override source path (default: from manifest)",
    )
    ver_p.add_argument("--json", action="store_true")

    show_p = sub.add_parser("show", help="Print manifest")
    show_p.add_argument("pack", type=Path)
    show_p.add_argument("--json", action="store_true")

    sub.add_parser("doctor", help="Self-check")

    for name, help_text in (
        ("dashboard", "Open localhost console (127.0.0.1:8799)"),
        ("console", "Alias for dashboard"),
    ):
        d = sub.add_parser(name, help=help_text)
        d.add_argument("--port", type=int, default=8799)
        d.add_argument("--host", default="127.0.0.1")
        d.add_argument("--no-open", action="store_true")

    sub.add_parser("mcp", help="MCP stdio (hash / verify / seal dry-run)")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "doctor":
        payload = {
            "version": __version__,
            "schema": "proofpack.manifest.v1",
            "statuses": ["sealed", "incomplete", "refused"],
            "note": "Local seal only. claims ≠ proof. No PASS/authentic labels.",
        }
        print(json.dumps(payload, indent=2))
        return 0

    if args.cmd == "seal":
        try:
            result = seal_path(
                args.path,
                out=args.out,
                claims=list(args.claim),
                steps=list(args.step),
                dry_run=bool(args.dry_run),
            )
        except (SealError, ValueError, OSError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": True,
                        "dry_run": bool(args.dry_run),
                        "pack_dir": str(result.pack_dir),
                        "manifest": result.manifest.to_dict(),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            flag = "DRY-RUN" if args.dry_run else "SEALED"
            print("=" * 64)
            print(f"{flag} status={result.manifest.status}")
            print(f"sha256: {result.manifest.content_sha256}")
            print(f"size:   {result.manifest.size_bytes}")
            print(f"pack:   {result.pack_dir}")
            print("claims are self-statements, not authenticity proof.")
            print("=" * 64)
        return 0

    if args.cmd == "verify":
        try:
            result = verify_pack(args.pack, source=args.source)
        except (OSError, ValueError, FileNotFoundError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(
                json.dumps(
                    {
                        "verdict": result.verdict,
                        "ok": result.ok,
                        "message": result.message,
                        "actual_sha256": result.actual_sha256,
                        "manifest": result.manifest.to_dict(),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print("=" * 64)
            print(f"VERIFY verdict={result.verdict}")
            print(result.message)
            print("=" * 64)
        return 0 if result.ok else 1

    if args.cmd == "show":
        pack = Path(args.pack)
        man_path = pack if pack.name == "manifest.json" else pack / "manifest.json"
        try:
            m = load_manifest(man_path)
        except (OSError, ValueError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        print(m.to_json() if True else "")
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
