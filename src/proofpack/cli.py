"""CLI: seal / verify / show / doctor / share / keygen / dashboard / mcp."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from proofpack import __version__
from proofpack.manifest import load_manifest
from proofpack.packio import PackIOError, export_zip, import_zip
from proofpack.paths import find_pack_manifest
from proofpack.presets import list_presets
from proofpack.report import build_honesty_report, integrity_ok
from proofpack.seal import SealError, seal_directory, seal_path, seal_paths, seal_text
from proofpack.share import build_share_payload, share_markdown
from proofpack.sign import SignError, crypto_available, generate_keypair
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

    seal_p = sub.add_parser("seal", help="Seal file(s) into *.proofpack/manifest.json")
    seal_p.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="File path(s). Use '-' for stdin. Multiple files = batch pack.",
    )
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
    seal_p.add_argument(
        "--preset",
        choices=list_presets(),
        help="Named claim/step preset (still claims, not proof)",
    )
    seal_p.add_argument("--stdin", action="store_true", help="Read content from stdin")
    seal_p.add_argument("--name", default="stdin.txt", help="Name for stdin seal")
    seal_p.add_argument("--dir", type=Path, help="Seal all files in directory (batch)")
    seal_p.add_argument("--glob", default="*", dest="glob_pat", help="Glob for --dir")
    seal_p.add_argument("--embed", action="store_true", help="Copy content into the pack")
    seal_p.add_argument("--zip", action="store_true", dest="make_zip", help="Also write .zip")
    seal_p.add_argument("--sign", action="store_true", help="Sign with local Ed25519 key")
    seal_p.add_argument("--dry-run", action="store_true")
    seal_p.add_argument("--json", action="store_true")

    ver_p = sub.add_parser("verify", help="Re-hash and honesty ladder report")
    ver_p.add_argument("pack", type=Path, help="Pack dir, manifest.json, or source file")
    ver_p.add_argument("--content", type=Path, help="Override path to content file")
    ver_p.add_argument("--json", action="store_true")

    show_p = sub.add_parser("show", help="Print manifest")
    show_p.add_argument("pack", type=Path)
    show_p.add_argument("--json", action="store_true")

    share_p = sub.add_parser("share", help="Export share card (JSON/Markdown) + disclaimer")
    share_p.add_argument("pack", type=Path)
    share_p.add_argument("--content", type=Path)
    share_p.add_argument("--format", choices=("json", "md", "both"), default="md")
    share_p.add_argument("-o", "--out", type=Path, help="Write to file (optional)")

    zip_p = sub.add_parser("zip", help="Export pack directory to .proofpack.zip")
    zip_p.add_argument("pack", type=Path)
    zip_p.add_argument("-o", "--out", type=Path)

    unzip_p = sub.add_parser("unzip", help="Import .proofpack.zip to a directory")
    unzip_p.add_argument("zipfile", type=Path)
    unzip_p.add_argument("-o", "--out", type=Path)

    key_p = sub.add_parser("keygen", help="Generate local Ed25519 keypair")
    key_p.add_argument("--force", action="store_true")
    key_p.add_argument("--json", action="store_true")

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

    sub.add_parser("mcp", help="MCP stdio (hash / verify / seal dry-run; seal needs confirm)")
    return p


def _print_seal(result, *, as_json: bool) -> None:
    if as_json:
        print(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": result.dry_run,
                    "pack_dir": str(result.pack_dir),
                    "manifest_path": str(result.manifest_path),
                    "zip_path": str(result.zip_path) if result.zip_path else None,
                    "manifest": result.manifest.to_dict(),
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return
    head = "DRY-RUN" if result.dry_run else "SEALED"
    print("=" * 64)
    print(f"{head} status={result.manifest.status}")
    print(f"sha256:          {result.manifest.content_sha256}")
    print(f"manifest_sha256: {result.manifest.manifest_sha256}")
    print(f"size:            {result.manifest.size_bytes} bytes")
    print(f"embedded:        {result.manifest.embedded}")
    print(f"signed:          {bool(result.manifest.signature)}")
    print(f"pack:            {result.pack_dir}")
    if result.zip_path:
        print(f"zip:             {result.zip_path}")
    if not result.dry_run:
        print(f"manifest:        {result.manifest_path}")
    print("claims are self-assertions — not authorship proof.")
    print("=" * 64)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "doctor":
        payload = {
            "version": __version__,
            "ok": True,
            "schema": "proofpack.manifest.v1",
            "crypto_signing": crypto_available(),
            "presets": list_presets(),
            "honesty": (
                "Statuses: sealed|incomplete|refused. "
                "Verify ladder: bytes + optional local signature. "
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
            print(f"signing: {'available' if payload['crypto_signing'] else 'unavailable'}")
            print(payload["honesty"])
        return 0

    if args.cmd == "keygen":
        try:
            info = generate_keypair(force=bool(args.force))
        except SignError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        payload = {
            "ok": True,
            "private_key_path": str(info.private_key_path),
            "public_key_hex": info.public_key_hex,
            "note": "Local key only — proves key possession when used to sign, not authorship.",
        }
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print("KEYGEN OK")
            print(f"private: {info.private_key_path}")
            print(f"public:  {info.public_key_hex}")
            print(payload["note"])
        return 0

    if args.cmd == "seal":
        try:
            if args.stdin or (args.paths == [Path("-")]) or (
                len(args.paths) == 1 and str(args.paths[0]) == "-"
            ):
                if args.out is None:
                    raise SealError("refuse: --out required for stdin seal")
                text = sys.stdin.read()
                result = seal_text(
                    text,
                    name=args.name,
                    out=args.out,
                    claims=list(args.claims),
                    steps=list(args.steps),
                    dry_run=bool(args.dry_run),
                    sign=bool(args.sign),
                    make_zip=bool(args.make_zip),
                    preset=args.preset,
                )
            elif args.dir is not None:
                result = seal_directory(
                    args.dir,
                    out=args.out,
                    claims=list(args.claims),
                    steps=list(args.steps),
                    dry_run=bool(args.dry_run),
                    embed=bool(args.embed),
                    sign=bool(args.sign),
                    make_zip=bool(args.make_zip),
                    preset=args.preset,
                    pattern=args.glob_pat,
                )
            elif len(args.paths) == 0:
                raise SealError("refuse: provide path(s), --stdin, or --dir")
            elif len(args.paths) == 1:
                result = seal_path(
                    args.paths[0],
                    out=args.out,
                    claims=list(args.claims),
                    steps=list(args.steps),
                    dry_run=bool(args.dry_run),
                    embed=bool(args.embed),
                    sign=bool(args.sign),
                    make_zip=bool(args.make_zip),
                    preset=args.preset,
                )
            else:
                if args.out is None:
                    raise SealError("refuse: -o/--out required for multi-file seal")
                result = seal_paths(
                    list(args.paths),
                    out=args.out,
                    claims=list(args.claims),
                    steps=list(args.steps),
                    dry_run=bool(args.dry_run),
                    embed=bool(args.embed),
                    sign=bool(args.sign),
                    make_zip=bool(args.make_zip),
                    preset=args.preset,
                )
        except SealError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        _print_seal(result, as_json=bool(args.json))
        return 0

    if args.cmd == "verify":
        try:
            result = verify_pack(args.pack, content_path=args.content)
        except VerifyError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        report = build_honesty_report(result)
        ok = integrity_ok(report)
        if args.json:
            print(
                json.dumps(
                    {
                        "verdict": result.verdict,
                        "ok": ok,
                        "report": report.to_dict(),
                        "file_verdicts": [
                            {"name": n, "verdict": v} for n, v in result.file_verdicts
                        ],
                        "expected_sha256": result.expected_sha256,
                        "actual_sha256": result.actual_sha256,
                        "checked_path": str(result.checked_path)
                        if result.checked_path
                        else None,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print("=" * 64)
            print(f"VERIFY {result.verdict.upper()}  integrity_ok={ok}")
            print(f"bytes:     {report.bytes_verdict}")
            print(f"signature: {report.signature_verdict}")
            print(f"manifest_hash_ok: {report.manifest_hash_ok}")
            print(report.note)
            print("--- proves ---")
            for line in report.proves or ["(none beyond recorded digest / see verdict)"]:
                print(f"  + {line}")
            print("--- does not prove ---")
            for line in report.does_not_prove:
                print(f"  - {line}")
            print("=" * 64)
        return 0 if ok else 1

    if args.cmd == "show":
        try:
            man_path = find_pack_manifest(args.pack)
            manifest = load_manifest(man_path)
        except (OSError, ValueError, FileNotFoundError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        print(manifest.to_json(), end="")
        return 0

    if args.cmd == "share":
        try:
            payload = build_share_payload(args.pack, content_path=args.content)
        except (OSError, ValueError, FileNotFoundError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        if args.format == "json":
            text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        elif args.format == "both":
            text = share_markdown(payload) + "\n```json\n" + json.dumps(
                payload, indent=2, ensure_ascii=False
            ) + "\n```\n"
        else:
            text = share_markdown(payload)
        if args.out:
            args.out.write_text(text, encoding="utf-8")
            print(f"wrote {args.out}")
        else:
            print(text, end="" if text.endswith("\n") else "\n")
        return 0

    if args.cmd == "zip":
        try:
            dest = export_zip(args.pack, out=args.out)
        except PackIOError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        print(f"zip: {dest}")
        return 0

    if args.cmd == "unzip":
        try:
            dest = import_zip(args.zipfile, out=args.out)
        except PackIOError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        print(f"pack: {dest}")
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
