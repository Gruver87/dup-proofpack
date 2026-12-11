"""CLI: seal / verify / show / doctor / share / diff / watch / journal / …"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from proofpack import __version__
from proofpack.agent import structured_agent_claims
from proofpack.diff import diff_packs
from proofpack.journal import default_journal_path, read_events, verify_journal
from proofpack.manifest import load_manifest
from proofpack.packio import PackIOError, export_zip, import_zip
from proofpack.paths import find_pack_manifest
from proofpack.policy import policy_check_payload
from proofpack.presets import list_presets
from proofpack.seal import SealError, close_pack, seal_directory, seal_path, seal_paths, seal_text
from proofpack.share import build_share_payload, share_markdown
from proofpack.sign import SignError, add_witness, crypto_available, generate_keypair
from proofpack import VERIFY_MODE_OFFLINE, VERIFY_MODE_ONLINE
from proofpack.profiles import PROFILE_LOCAL, PROFILES
from proofpack.verify import VerifyError
from proofpack.verify_online import verify_pack_modes
from proofpack.watch import WatchError, watch_pack


def _configure_stdio() -> None:
    """Windows cp1251 consoles cannot print U+2260 etc. Prefer UTF-8; never crash print."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:
            pass


def _emit_json(payload: object) -> None:
    """Print JSON without dying on legacy Windows code pages."""
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    try:
        print(text)
    except UnicodeEncodeError:
        print(json.dumps(payload, indent=2, ensure_ascii=True))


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
    seal_p.add_argument("paths", nargs="*", type=Path)
    seal_p.add_argument("-o", "--out", type=Path)
    seal_p.add_argument("--claim", action="append", default=[], dest="claims", metavar="KEY=VALUE")
    seal_p.add_argument("--step", action="append", default=[], dest="steps")
    seal_p.add_argument("--gap", action="append", default=[], dest="gaps", help="Coverage gap CODE=detail")
    seal_p.add_argument("--preset", choices=list_presets())
    seal_p.add_argument("--stdin", action="store_true")
    seal_p.add_argument("--name", default="stdin.txt")
    seal_p.add_argument("--dir", type=Path)
    seal_p.add_argument("--glob", default="*", dest="glob_pat")
    seal_p.add_argument("--embed", action="store_true")
    seal_p.add_argument("--zip", action="store_true", dest="make_zip")
    seal_p.add_argument("--sign", action="store_true")
    seal_p.add_argument("--witness-key-dir", type=Path, help="Second key dir for witness cosign")
    seal_p.add_argument("--close", action="store_true", help="Declare session endpoint closed")
    seal_p.add_argument("--prev", type=Path, help="Previous pack for lineage (prev_manifest_sha256)")
    seal_p.add_argument("--allow-exec", action="store_true", help="Allow embed of executable-like suffixes")
    seal_p.add_argument(
        "--allow-replace",
        action="store_true",
        help="Allow overwrite of existing pack (destroys prior local evidence)",
    )
    seal_p.add_argument(
        "--anchor-ots",
        action="store_true",
        help="Stamp commitment via OpenTimestamps calendars after seal",
    )
    seal_p.add_argument(
        "--bind-dup-tip",
        action="store_true",
        help="Bind observation of local DUP /status tip (mesh :18180 or PROOFPACK_DUP_TIP_URL)",
    )
    seal_p.add_argument(
        "--anchor-tsa",
        action="store_true",
        help="Optional RFC 3161 TSA stamp (PROOFPACK_TSA_URL / FreeTSA) — not required for hybrid",
    )
    seal_p.add_argument(
        "--anchor-rekor",
        action="store_true",
        help="Optional public Rekor submit (dedicated ECDSA key) — not required for local/hybrid",
    )
    seal_p.add_argument(
        "--dup-commit",
        action="store_true",
        help="Optional POST commitment to PROOFPACK_DUP_COMMIT_URL (L1 intake receipt)",
    )
    seal_p.add_argument(
        "--profile",
        choices=list(PROFILES),
        default=PROFILE_LOCAL,
        help="local (default) | hybrid (requires OTS + DUP tip 2-of-3; fail-closed on network)",
    )
    seal_p.add_argument(
        "--tip-quorum",
        type=int,
        default=2,
        help="DUP tip agreement required when binding/hybrid (default 2)",
    )
    seal_p.add_argument("--prompt", help="Agent: hash prompt into claim prompt_sha256")
    seal_p.add_argument("--response", help="Agent: hash response into claim response_sha256")
    seal_p.add_argument("--tool-trace", help="Agent: hash tool trace into claim tool_trace_sha256")
    seal_p.add_argument("--session-id", help="Agent: session_id claim")
    seal_p.add_argument("--model", help="Agent: model claim")
    seal_p.add_argument("--dry-run", action="store_true")
    seal_p.add_argument("--json", action="store_true")

    anc = sub.add_parser("anchor", help="OpenTimestamps-stamp pack commitment (anti-backdate)")
    anc.add_argument("pack", type=Path)
    anc.add_argument("--json", action="store_true")

    anc_up = sub.add_parser("anchor-upgrade", help="Refresh temporal status from .ots")
    anc_up.add_argument("pack", type=Path)
    anc_up.add_argument("--json", action="store_true")

    anc_tsa = sub.add_parser("anchor-tsa", help="RFC 3161 TSA stamp (optional rail)")
    anc_tsa.add_argument("pack", type=Path)
    anc_tsa.add_argument("--json", action="store_true")

    anc_rek = sub.add_parser("anchor-rekor", help="Submit commitment to public Rekor (optional)")
    anc_rek.add_argument("pack", type=Path)
    anc_rek.add_argument("--json", action="store_true")

    anc_dc = sub.add_parser("dup-commit", help="POST commitment to PROOFPACK_DUP_COMMIT_URL")
    anc_dc.add_argument(
        "--enqueue-tx",
        action="store_true",
        help="Request L1 mempool enqueue (needs JWT + feature_proofpack_tx; pending != finality)",
    )
    anc_dc.add_argument("pack", type=Path)
    anc_dc.add_argument("--url", type=str, help="Override PROOFPACK_DUP_COMMIT_URL")
    anc_dc.add_argument("--json", action="store_true")

    anc_up = sub.add_parser(
        "dup-commit-upgrade",
        help="Live L1 lookup: included|confirmed_depth|finalized|mempool_pending|unavailable",
    )
    anc_up.add_argument("pack", type=Path)
    anc_up.add_argument("--url", type=str, help="Override PROOFPACK_DUP_COMMIT_URL")
    anc_up.add_argument("--json", action="store_true")

    reg = sub.add_parser("registry", help="Verify local anti-backdate seal registry chain")
    reg.add_argument("--json", action="store_true")

    close_p = sub.add_parser("close", help="Mark pack session_closed (re-seal body; re-sign optional)")
    close_p.add_argument("pack", type=Path)
    close_p.add_argument("--sign", action="store_true")
    close_p.add_argument("--json", action="store_true")

    wit_p = sub.add_parser("witness", help="Add witness signature from another key dir")
    wit_p.add_argument("pack", type=Path)
    wit_p.add_argument("--key-dir", type=Path, required=True)
    wit_p.add_argument("--json", action="store_true")

    rt = sub.add_parser(
        "redteam",
        help="Residual Attack Surface — what an adversary can still assert after green verify",
    )
    rt.add_argument("pack", type=Path)
    rt.add_argument("--content", type=Path)
    rt.add_argument("--json", action="store_true")

    exp = sub.add_parser(
        "export-intoto",
        help="Export in-toto Statement with ProofPack honesty predicate (not SLSA)",
    )
    exp.add_argument("pack", type=Path)
    exp.add_argument("-o", "--out", type=Path)
    exp.add_argument("--content", type=Path)
    exp.add_argument("--json", action="store_true")

    exp_html = sub.add_parser(
        "export-html",
        help=(
            "Write recipient HTML: browser SHA-256 drag-drop vs content_sha256 "
            "(not full verify / not signatures / not PASS)"
        ),
    )
    exp_html.add_argument("pack", type=Path)
    exp_html.add_argument("-o", "--out", type=Path, help="Default: PACK/recipient_check.html")
    exp_html.add_argument("--content", type=Path)
    exp_html.add_argument("--json", action="store_true", help="Also print payload JSON")

    rh = sub.add_parser(
        "release-honesty",
        help=(
            "Build DUP Release Honesty predicate for dist/ wheel+sdist "
            "(GitHub OIDC attest — not SLSA theatre)"
        ),
    )
    rh.add_argument(
        "dist",
        type=Path,
        nargs="?",
        default=Path("dist"),
        help="Directory with .whl / .tar.gz (default: dist)",
    )
    rh.add_argument(
        "-o",
        "--out-dir",
        type=Path,
        default=Path("release_honesty"),
        help="Output dir for predicate + statement JSON",
    )
    rh.add_argument("--json", action="store_true")
    rh.add_argument(
        "--hint",
        metavar="ARTIFACT",
        help="Print gh attestation verify command for ARTIFACT and exit",
    )

    sc = sub.add_parser(
        "scorecard",
        help=(
            "Fail-closed Rail Scorecard — triad + RAS map (no pass/score/ready). "
            "Peers sell valid; DUP sells residual holes"
        ),
    )
    sc.add_argument("pack", type=Path)
    sc.add_argument("--content", type=Path)
    sc.add_argument(
        "--witness-threshold",
        type=int,
        default=0,
        help="Require m distinct valid witness keys (0=no quorum gate)",
    )
    sc.add_argument(
        "--witness-allowlist",
        type=Path,
        help="Authorized witness pubkey hex list (JSON or lines)",
    )
    sc.add_argument(
        "--mode",
        choices=(VERIFY_MODE_OFFLINE, VERIFY_MODE_ONLINE),
        default=VERIFY_MODE_OFFLINE,
        help="offline = local only; online = OTS inspect + live DUP tip quorum",
    )
    sc.add_argument("--tip-quorum", type=int, default=2)
    sc.add_argument(
        "--release-artifact",
        type=Path,
        help="Optional wheel/sdist — check Release Honesty OIDC via gh attestation verify",
    )
    sc.add_argument(
        "-o",
        "--out",
        type=Path,
        help="Write scorecard.json (default: PACK/scorecard.json when --write)",
    )
    sc.add_argument(
        "--write",
        action="store_true",
        help="Persist scorecard.json into the pack directory (or -o path)",
    )
    sc.add_argument("--json", action="store_true", help="Emit scorecard JSON on stdout")
    sc.add_argument(
        "--search-root",
        action="append",
        default=[],
        dest="search_roots",
        type=Path,
        help="Extra roots for lineage index (repeatable)",
    )

    req = sub.add_parser(
        "require",
        help=(
            "Operator Policy Gate — required rails must be satisfied "
            "(contract, not a score/PASS)"
        ),
    )
    req.add_argument("pack", type=Path)
    req.add_argument(
        "--policy",
        type=Path,
        required=True,
        help="Operator policy JSON (proofpack.operator_policy.v1)",
    )
    req.add_argument("--content", type=Path)
    req.add_argument("--mode", choices=(VERIFY_MODE_OFFLINE, VERIFY_MODE_ONLINE), default=VERIFY_MODE_OFFLINE)
    req.add_argument("--tip-quorum", type=int, default=2)
    req.add_argument("--witness-threshold", type=int, default=0)
    req.add_argument("--witness-allowlist", type=Path)
    req.add_argument("--release-artifact", type=Path)
    req.add_argument("--search-root", action="append", default=[], dest="search_roots", type=Path)
    req.add_argument("--json", action="store_true")

    lin = sub.add_parser(
        "lineage",
        help="Walk prev_manifest_sha256 chain (local index — not global history)",
    )
    lin.add_argument("pack", type=Path)
    lin.add_argument("--search-root", action="append", default=[], dest="search_roots", type=Path)
    lin.add_argument("--json", action="store_true")

    kb = sub.add_parser(
        "key-burn",
        help="Record local burn notice for signing pubkey (not a CA CRL)",
    )
    kb.add_argument("--reason", default="")
    kb.add_argument("--pubkey", dest="public_key_hex", help="Hex pubkey (default: current keygen key)")
    kb.add_argument("--key-dir", type=Path)
    kb.add_argument("--json", action="store_true")

    kr = sub.add_parser(
        "key-rotate",
        help="Burn current pubkey notice + force-generate new Ed25519 keypair",
    )
    kr.add_argument("--reason", default="")
    kr.add_argument("--key-dir", type=Path)
    kr.add_argument("--json", action="store_true")

    ks = sub.add_parser(
        "key-status",
        help="Inspect key_status triad for a pack (or current key vs lifecycle log)",
    )
    ks.add_argument("pack", type=Path, nargs="?", help="Optional pack to inspect")
    ks.add_argument("--key-dir", type=Path)
    ks.add_argument("--json", action="store_true")

    ver_p = sub.add_parser("verify", help="Re-hash and honesty ladder report")
    ver_p.add_argument("pack", type=Path)
    ver_p.add_argument("--content", type=Path)
    ver_p.add_argument(
        "--witness-threshold",
        type=int,
        default=0,
        help="Require m distinct valid witness keys (0=no quorum gate)",
    )
    ver_p.add_argument(
        "--witness-allowlist",
        type=Path,
        help="Authorized witness pubkey hex list (JSON or lines)",
    )
    ver_p.add_argument(
        "--mode",
        choices=(VERIFY_MODE_OFFLINE, VERIFY_MODE_ONLINE),
        default=VERIFY_MODE_OFFLINE,
        help="offline = local only; online = OTS inspect + live DUP tip quorum",
    )
    ver_p.add_argument("--tip-quorum", type=int, default=2)
    ver_p.add_argument("--json", action="store_true")

    diff_p = sub.add_parser("diff", help="Diff two packs (same bytes, different story?)")
    diff_p.add_argument("pack_a", type=Path)
    diff_p.add_argument("pack_b", type=Path)
    diff_p.add_argument("--json", action="store_true")

    watch_p = sub.add_parser("watch", help="Poll sealed file for post-seal mutation")
    watch_p.add_argument("pack", type=Path)
    watch_p.add_argument("--content", type=Path)
    watch_p.add_argument("--interval", type=float, default=2.0)
    watch_p.add_argument("--once", action="store_true")

    show_p = sub.add_parser("show", help="Print manifest")
    show_p.add_argument("pack", type=Path)
    show_p.add_argument("--json", action="store_true", help="JSON (default)")

    share_p = sub.add_parser("share", help="Export share card + disclaimer")
    share_p.add_argument("pack", type=Path)
    share_p.add_argument("--content", type=Path)
    share_p.add_argument("--format", choices=("json", "md", "both"), default="md")
    share_p.add_argument("-o", "--out", type=Path)

    pol = sub.add_parser("policy", help="Check claims/steps against honesty policy")
    pol.add_argument("--claim", action="append", default=[], dest="claims")
    pol.add_argument("--step", action="append", default=[], dest="steps")
    pol.add_argument("--json", action="store_true")

    jrn = sub.add_parser("journal", help="Show or verify hash-chained local journal")
    jrn.add_argument("--verify", action="store_true")
    jrn.add_argument("--limit", type=int, default=30)
    jrn.add_argument("--json", action="store_true")

    zip_p = sub.add_parser("zip", help="Export pack directory to .zip")
    zip_p.add_argument("pack", type=Path)
    zip_p.add_argument("-o", "--out", type=Path)

    unzip_p = sub.add_parser("unzip", help="Import .proofpack.zip")
    unzip_p.add_argument("zipfile", type=Path)
    unzip_p.add_argument("-o", "--out", type=Path)

    key_p = sub.add_parser("keygen", help="Generate local Ed25519 keypair")
    key_p.add_argument("--force", action="store_true")
    key_p.add_argument("--key-dir", type=Path)
    key_p.add_argument("--json", action="store_true")

    doc = sub.add_parser("doctor", help="Self-check")
    doc.add_argument("--json", action="store_true")

    for name, help_text in (("dashboard", "Open localhost console"), ("console", "Alias for dashboard")):
        dash = sub.add_parser(name, help=help_text)
        dash.add_argument("--port", type=int, default=8799)
        dash.add_argument("--host", default="127.0.0.1")
        dash.add_argument("--no-open", action="store_true")

    sub.add_parser("mcp", help="MCP stdio server")
    return p


def _print_seal(result, *, as_json: bool) -> None:
    if as_json:
        _emit_json(
            {
                "ok": True,
                "dry_run": result.dry_run,
                "pack_dir": str(result.pack_dir),
                "manifest_path": str(result.manifest_path),
                "zip_path": str(result.zip_path) if result.zip_path else None,
                "manifest": result.manifest.to_dict(),
            }
        )
        return
    head = "DRY-RUN" if result.dry_run else "SEALED"
    print("=" * 64)
    print(f"{head} status={result.manifest.status}")
    print(f"sha256:          {result.manifest.content_sha256}")
    print(f"manifest_sha256: {result.manifest.manifest_sha256}")
    print(f"merkle:          {result.manifest.files_merkle_root}")
    print(f"closed:          {result.manifest.session_closed}")
    print(f"gaps:            {len(result.manifest.gaps)}")
    print(f"signed:          {bool(result.manifest.signature)}")
    print(f"witnesses:       {len(result.manifest.witnesses)}")
    print(f"pack:            {result.pack_dir}")
    if result.zip_path:
        print(f"zip:             {result.zip_path}")
    print("claims are self-assertions - not authorship proof.")
    print("=" * 64)


def _merge_agent_claims(args) -> list[str]:
    claims = list(args.claims)
    if any([args.prompt, args.response, args.tool_trace, args.session_id, args.model]):
        claims = structured_agent_claims(
            prompt=args.prompt,
            response=args.response,
            tool_trace=args.tool_trace,
            session_id=args.session_id,
            model=args.model,
        ) + claims
    return claims


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "doctor":
        payload = {
            "version": __version__,
            "ok": True,
            "schema": "proofpack.manifest.v1",
            "crypto_signing": crypto_available(),
            "presets": list_presets(),
            "journal_path": str(default_journal_path()),
            "profiles": list(PROFILES),
            "honesty": (
                "Statuses: sealed|incomplete|refused. "
                "Profiles: local|hybrid. "
                "Evidence: hash_only|signed_local|signed_witness. "
                "Hybrid requires OTS + DUP tip quorum; never PASS/authentic/human-made."
            ),
        }
        if args.json:
            _emit_json(payload)
        else:
            print(f"ProofPack {__version__} - doctor OK")
            print(f"schema: {payload['schema']}")
            print(f"signing: {'available' if payload['crypto_signing'] else 'unavailable'}")
            print(payload["honesty"])
        return 0

    if args.cmd == "policy":
        result = policy_check_payload(args.claims, args.steps)
        if args.json:
            _emit_json(result)
        else:
            print("POLICY OK" if result["ok"] else f"REFUSE: {result.get('error')}")
        return 0 if result["ok"] else 2

    if args.cmd == "journal":
        if args.verify:
            result = verify_journal()
            print(json.dumps(result, indent=2, ensure_ascii=False) if args.json else result)
            return 0 if result.get("ok") else 1
        events = read_events(limit=args.limit)
        if args.json:
            _emit_json({"events": events})
        else:
            for e in events:
                print(
                    f"{e.get('at')}  {e.get('action')}  "
                    f"{e.get('verdict') or e.get('status')}  "
                    f"{e.get('event_sha256', '')[:12]}"
                )
        return 0

    if args.cmd == "keygen":
        try:
            info = generate_keypair(key_dir=args.key_dir, force=bool(args.force))
        except SignError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        payload = {
            "ok": True,
            "private_key_path": str(info.private_key_path),
            "public_key_hex": info.public_key_hex,
            "note": "Local key only — proves key possession when used to sign, not authorship.",
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False) if args.json else (
            f"KEYGEN OK\nprivate: {info.private_key_path}\npublic:  {info.public_key_hex}"
        ))
        return 0

    if args.cmd == "seal":
        claims = _merge_agent_claims(args)
        try:
            if args.stdin or (args.paths == [Path("-")]) or (
                len(args.paths) == 1 and str(args.paths[0]) == "-"
            ):
                if args.out is None:
                    raise SealError("refuse: --out required for stdin seal")
                result = seal_text(
                    sys.stdin.read(),
                    name=args.name,
                    out=args.out,
                    claims=claims,
                    steps=list(args.steps),
                    gaps=list(args.gaps),
                    dry_run=bool(args.dry_run),
                    sign=bool(args.sign),
                    make_zip=bool(args.make_zip),
                    preset=args.preset,
                    close=bool(args.close),
                    prev=args.prev,
                    witness_key_dir=args.witness_key_dir,
                    allow_replace=bool(args.allow_replace),
                    bind_dup_tip=bool(args.bind_dup_tip),
                    anchor_ots=bool(args.anchor_ots),
                    anchor_tsa=bool(getattr(args, "anchor_tsa", False)),
                    anchor_rekor=bool(getattr(args, "anchor_rekor", False)),
                    dup_commit=bool(getattr(args, "dup_commit", False)),
                    profile=str(args.profile),
                    tip_quorum=int(args.tip_quorum),
                )
            elif args.dir is not None:
                result = seal_directory(
                    args.dir,
                    out=args.out,
                    claims=claims,
                    steps=list(args.steps),
                    gaps=list(args.gaps),
                    dry_run=bool(args.dry_run),
                    embed=bool(args.embed),
                    sign=bool(args.sign),
                    make_zip=bool(args.make_zip),
                    preset=args.preset,
                    pattern=args.glob_pat,
                    close=bool(args.close),
                    prev=args.prev,
                    witness_key_dir=args.witness_key_dir,
                    allow_exec=bool(args.allow_exec),
                    allow_replace=bool(args.allow_replace),
                    bind_dup_tip=bool(args.bind_dup_tip),
                    anchor_ots=bool(args.anchor_ots),
                    anchor_tsa=bool(getattr(args, "anchor_tsa", False)),
                    anchor_rekor=bool(getattr(args, "anchor_rekor", False)),
                    dup_commit=bool(getattr(args, "dup_commit", False)),
                    profile=str(args.profile),
                    tip_quorum=int(args.tip_quorum),
                )
            elif len(args.paths) == 0:
                raise SealError("refuse: provide path(s), --stdin, or --dir")
            elif len(args.paths) == 1:
                result = seal_path(
                    args.paths[0],
                    out=args.out,
                    claims=claims,
                    steps=list(args.steps),
                    gaps=list(args.gaps),
                    dry_run=bool(args.dry_run),
                    embed=bool(args.embed),
                    sign=bool(args.sign),
                    make_zip=bool(args.make_zip),
                    preset=args.preset,
                    close=bool(args.close),
                    prev=args.prev,
                    witness_key_dir=args.witness_key_dir,
                    allow_exec=bool(args.allow_exec),
                    allow_replace=bool(args.allow_replace),
                    bind_dup_tip=bool(args.bind_dup_tip),
                    anchor_ots=bool(args.anchor_ots),
                    anchor_tsa=bool(getattr(args, "anchor_tsa", False)),
                    anchor_rekor=bool(getattr(args, "anchor_rekor", False)),
                    dup_commit=bool(getattr(args, "dup_commit", False)),
                    profile=str(args.profile),
                    tip_quorum=int(args.tip_quorum),
                )
            else:
                if args.out is None:
                    raise SealError("refuse: -o/--out required for multi-file seal")
                result = seal_paths(
                    list(args.paths),
                    out=args.out,
                    claims=claims,
                    steps=list(args.steps),
                    gaps=list(args.gaps),
                    dry_run=bool(args.dry_run),
                    embed=bool(args.embed),
                    sign=bool(args.sign),
                    make_zip=bool(args.make_zip),
                    preset=args.preset,
                    close=bool(args.close),
                    prev=args.prev,
                    witness_key_dir=args.witness_key_dir,
                    allow_exec=bool(args.allow_exec),
                    allow_replace=bool(args.allow_replace),
                    bind_dup_tip=bool(args.bind_dup_tip),
                    anchor_ots=bool(args.anchor_ots),
                    anchor_tsa=bool(getattr(args, "anchor_tsa", False)),
                    anchor_rekor=bool(getattr(args, "anchor_rekor", False)),
                    dup_commit=bool(getattr(args, "dup_commit", False)),
                    profile=str(args.profile),
                    tip_quorum=int(args.tip_quorum),
                )
        except SealError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        _print_seal(result, as_json=bool(args.json))
        return 0

    if args.cmd == "anchor":
        from proofpack.anchor_ots import AnchorError, stamp_pack

        try:
            state = stamp_pack(args.pack)
        except AnchorError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        payload = state.to_dict()
        print(json.dumps(payload, indent=2, ensure_ascii=False) if args.json else (
            f"ANCHOR {state.anchor_status}\ncommitment={state.commitment_sha256}\n"
            f"ots={state.ots_file}\n(calendars submitted; Bitcoin confirm pending)"
        ))
        return 0

    if args.cmd == "anchor-upgrade":
        from proofpack.anchor_ots import AnchorError, upgrade_pack_status

        try:
            state = upgrade_pack_status(args.pack)
        except AnchorError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(state.to_dict(), indent=2, ensure_ascii=False) if args.json else (
            f"ANCHOR-UPGRADE {state.anchor_status} height={state.ots_bitcoin_height}"
        ))
        return 0

    if args.cmd == "anchor-tsa":
        from proofpack.anchor_tsa import TsaError, stamp_pack_tsa

        try:
            state = stamp_pack_tsa(args.pack)
        except TsaError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        print(
            json.dumps(state.to_dict(), indent=2, ensure_ascii=False)
            if args.json
            else f"ANCHOR-TSA {(state.tsa or {}).get('status')} url={(state.tsa or {}).get('url')}"
        )
        return 0

    if args.cmd == "anchor-rekor":
        from proofpack.anchor_rekor import RekorError, stamp_pack_rekor

        try:
            state = stamp_pack_rekor(args.pack)
        except RekorError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        print(
            json.dumps(state.to_dict(), indent=2, ensure_ascii=False)
            if args.json
            else f"ANCHOR-REKOR {(state.rekor or {}).get('status')} idx={(state.rekor or {}).get('log_index')}"
        )
        return 0

    if args.cmd == "dup-commit":
        from proofpack.anchor_dup_commit import DupCommitError, stamp_pack_dup_commit

        try:
            state = stamp_pack_dup_commit(
                args.pack,
                url=getattr(args, "url", None),
                enqueue_tx=bool(getattr(args, "enqueue_tx", False)) or None,
            )
        except DupCommitError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        if args.json:
            _emit_json(state.to_dict())
        else:
            print(
                f"DUP-COMMIT {(state.dup_commit or {}).get('status')} "
                f"tx={(state.dup_commit or {}).get('tx_ref')} "
                f"tx_status={(state.dup_commit or {}).get('tx_ref_status')}"
            )
        return 0

    if args.cmd == "dup-commit-upgrade":
        from proofpack.anchor_dup_commit import DupCommitError, refresh_dup_commit_inclusion

        try:
            state = refresh_dup_commit_inclusion(
                args.pack, url=getattr(args, "url", None)
            )
        except DupCommitError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        inc = (state.dup_commit or {}).get("inclusion") or {}
        if args.json:
            _emit_json(inc if inc else state.to_dict())
        else:
            print(
                f"DUP-COMMIT-UPGRADE status={inc.get('status')} "
                f"height={inc.get('included_height')} conf={inc.get('confirmations')} "
                f"finality={inc.get('finality')}"
            )
        # Exit 0 for ladder progress; 1 for unavailable
        return 0 if inc.get("status") in (
            "included",
            "confirmed_depth",
            "finalized",
            "mempool_pending",
        ) else 1

    if args.cmd == "registry":
        from proofpack.registry import verify_registry

        result = verify_registry()
        print(json.dumps(result, indent=2, ensure_ascii=False) if args.json else result)
        return 0 if result.get("ok") else 1

    if args.cmd == "close":
        try:
            result = close_pack(args.pack, sign=bool(args.sign))
        except SealError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        _print_seal(result, as_json=bool(args.json))
        return 0

    if args.cmd == "witness":
        try:
            man_path = find_pack_manifest(args.pack)
            manifest = load_manifest(man_path)
            add_witness(manifest, key_dir=args.key_dir)
            from proofpack.manifest import save_manifest

            save_manifest(man_path, manifest)
            (man_path.parent / "manifest_sha256.txt").write_text(
                (manifest.manifest_sha256 or "") + "\n", encoding="utf-8"
            )
        except (SignError, OSError, ValueError, FileNotFoundError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        if args.json:
            _emit_json({"ok": True, "manifest": manifest.to_dict()})
        else:
            print(f"WITNESS OK  witnesses={len(manifest.witnesses)}")
        return 0

    if args.cmd == "export-intoto":
        try:
            from proofpack.intoto_export import build_honesty_statement, write_honesty_statement

            if args.json and not args.out:
                print(
                    json.dumps(
                        build_honesty_statement(args.pack, content_path=args.content),
                        indent=2,
                        ensure_ascii=False,
                    )
                )
            else:
                dest = write_honesty_statement(
                    args.pack, out=args.out, content_path=args.content
                )
                print(f"intoto: {dest}")
        except (VerifyError, OSError, ValueError, FileNotFoundError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.cmd == "export-html":
        try:
            from proofpack.export_html import ExportHtmlError, write_recipient_html

            dest, payload = write_recipient_html(
                args.pack, out=args.out, content_path=args.content
            )
            if args.json:
                _emit_json(payload)
            print(f"recipient_html: {dest}")
            print(
                "note: browser hash check only — not signatures/OTS/tip; not PASS"
            )
        except (ExportHtmlError, VerifyError, OSError, ValueError, FileNotFoundError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.cmd == "release-honesty":
        try:
            from proofpack.release_honesty import (
                PREDICATE_TYPE,
                build_release_honesty_statement,
                verify_hint_text,
                write_release_honesty_bundle,
            )

            if args.hint:
                print(verify_hint_text(str(args.hint)))
                return 0
            if args.json:
                print(
                    json.dumps(
                        build_release_honesty_statement(args.dist),
                        indent=2,
                        ensure_ascii=False,
                    )
                )
                return 0
            pred, stmt = write_release_honesty_bundle(args.dist, args.out_dir)
            print(f"release_honesty predicate: {pred}")
            print(f"release_honesty statement: {stmt}")
            print(f"predicateType: {PREDICATE_TYPE}")
            print(
                "note: GitHub OIDC attest binds digests — "
                "not pack seal / not L1 finality / not PASS / not SLSA"
            )
        except (OSError, ValueError, FileNotFoundError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.cmd == "scorecard":
        try:
            from proofpack.scorecard import (
                ScorecardError,
                build_rail_scorecard,
                format_scorecard_text,
                write_rail_scorecard,
            )
            from proofpack.sign import load_authorized_witness_keys

            auth = None
            thr = int(getattr(args, "witness_threshold", 0) or 0)
            allow = getattr(args, "witness_allowlist", None)
            if allow is not None:
                auth = load_authorized_witness_keys(allow)
            roots = list(getattr(args, "search_roots", None) or [])
            kwargs = dict(
                content_path=args.content,
                mode=str(args.mode),
                tip_quorum=int(args.tip_quorum),
                witness_threshold=thr,
                witness_authorized=auth,
                release_artifact=getattr(args, "release_artifact", None),
                search_roots=roots or None,
            )
            if args.write or args.out is not None:
                dest, card = write_rail_scorecard(args.pack, out=args.out, **kwargs)
            else:
                card = build_rail_scorecard(args.pack, **kwargs)
                dest = None
            if args.json:
                _emit_json(card)
            else:
                print(format_scorecard_text(card))
                if dest is not None:
                    print(f"wrote: {dest}")
        except (ScorecardError, VerifyError, SignError, OSError, ValueError, FileNotFoundError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.cmd == "require":
        try:
            from proofpack.policy_gate import (
                PolicyGateError,
                evaluate_policy_gate,
                format_policy_result_text,
            )
            from proofpack.sign import load_authorized_witness_keys

            auth = None
            thr = int(getattr(args, "witness_threshold", 0) or 0)
            allow = getattr(args, "witness_allowlist", None)
            if allow is not None:
                auth = load_authorized_witness_keys(allow)
            result = evaluate_policy_gate(
                args.pack,
                args.policy,
                content_path=args.content,
                mode=str(args.mode),
                tip_quorum=int(args.tip_quorum),
                witness_threshold=thr,
                witness_authorized=auth,
                release_artifact=getattr(args, "release_artifact", None),
                search_roots=list(getattr(args, "search_roots", None) or []) or None,
            )
            if args.json:
                _emit_json(result)
            else:
                print(format_policy_result_text(result))
            return 0 if result.get("contract_met") else 1
        except (PolicyGateError, VerifyError, SignError, OSError, ValueError, FileNotFoundError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2

    if args.cmd == "lineage":
        try:
            from proofpack.lineage import LineageError, audit_lineage, format_lineage_text

            audit = audit_lineage(
                args.pack,
                search_roots=list(getattr(args, "search_roots", None) or []) or None,
            )
            if args.json:
                _emit_json(audit)
            else:
                print(format_lineage_text(audit))
            rail = (audit.get("rail") or {}).get("status")
            if rail == "contradicted":
                return 1
            return 0
        except (LineageError, OSError, ValueError, FileNotFoundError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2

    if args.cmd == "key-burn":
        try:
            from proofpack.key_lifecycle import KeyLifecycleError, burn_current_key

            row = burn_current_key(
                reason=str(args.reason or ""),
                key_dir=args.key_dir,
                public_key_hex=getattr(args, "public_key_hex", None),
            )
            if args.json:
                _emit_json(row)
            else:
                print(
                    f"KEY BURN recorded event_sha256={row.get('event_sha256')}\n"
                    f"pubkey={row.get('public_key_hex')}\n"
                    "note: local notice only — not a CA CRL / not global revocation"
                )
        except (KeyLifecycleError, SignError, OSError, ValueError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.cmd == "key-rotate":
        try:
            from proofpack.key_lifecycle import KeyLifecycleError, rotate_current_key

            payload = rotate_current_key(reason=str(args.reason or ""), key_dir=args.key_dir)
            if args.json:
                _emit_json(payload)
            else:
                print(
                    f"KEY ROTATE old={payload.get('old_public_key_hex')}\n"
                    f"           new={payload.get('new_public_key_hex')}\n"
                    f"{payload.get('note')}"
                )
        except (KeyLifecycleError, SignError, OSError, ValueError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.cmd == "key-status":
        try:
            from proofpack.key_lifecycle import (
                KeyLifecycleError,
                inspect_key_status,
                is_pubkey_burned,
            )
            from proofpack.sign import load_keypair_info

            if args.pack is not None:
                man = load_manifest(find_pack_manifest(args.pack))
                rail = inspect_key_status(man)
                payload = {"pack": str(args.pack), "rail": rail}
            else:
                info = load_keypair_info(key_dir=args.key_dir)
                burned = is_pubkey_burned(info.public_key_hex)
                payload = {
                    "public_key_hex": info.public_key_hex,
                    "burned_locally": burned,
                    "rail": {
                        "status": "contradicted" if burned else "satisfied",
                        "detail": (
                            "current keygen pubkey has local burn/revoke notice"
                            if burned
                            else "current keygen pubkey has no local burn/revoke notice"
                        ),
                    },
                    "note": "No pack given — status of local keygen key only",
                }
            if args.json:
                _emit_json(payload)
            else:
                rail = payload.get("rail") or {}
                print(f"key_status={rail.get('status')}: {rail.get('detail')}")
        except (KeyLifecycleError, SignError, VerifyError, OSError, ValueError, FileNotFoundError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.cmd == "verify":
        try:
            auth = None
            thr = int(getattr(args, "witness_threshold", 0) or 0)
            allow = getattr(args, "witness_allowlist", None)
            if allow is not None:
                from proofpack.sign import load_authorized_witness_keys

                auth = load_authorized_witness_keys(allow)
            hybrid = verify_pack_modes(
                args.pack,
                content_path=args.content,
                mode=str(args.mode),
                tip_quorum=int(args.tip_quorum),
                witness_threshold=thr,
                witness_authorized=auth,
            )
        except (VerifyError, SignError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        report = hybrid.offline_report
        ok = hybrid.local_ok
        if thr > 0 and not (report.get("witness_quorum") or {}).get("quorum_ok"):
            ok = False
        if hybrid.mode == VERIFY_MODE_ONLINE and hybrid.hybrid_ok is False:
            ok = False
        elif hybrid.mode == VERIFY_MODE_ONLINE and hybrid.hybrid_ok is True and thr <= 0:
            ok = True
        if args.json:
            _emit_json(hybrid.to_dict())
        else:
            from proofpack.human_summary import format_verify_human

            print("=" * 64)
            print(
                format_verify_human(
                    report,
                    local_ok=bool(hybrid.local_ok),
                    mode=str(hybrid.mode),
                    hybrid_ok=hybrid.hybrid_ok,
                )
            )
            print(
                f"VERIFY mode={hybrid.mode} local_ok={hybrid.local_ok} "
                f"hybrid_ok={hybrid.hybrid_ok}"
            )
            print(f"evidence_class: {report.get('evidence_class')}")
            print(
                f"bytes: {report.get('bytes_verdict')}  "
                f"temporal: {report.get('temporal_status')}"
            )
            triad = report.get("evidence_triad") or {}
            counts = triad.get("counts") or {}
            print(
                f"triad: satisfied={counts.get('satisfied', 0)} "
                f"contradicted={counts.get('contradicted', 0)} "
                f"unavailable={counts.get('unavailable', 0)}"
            )
            print(hybrid.note)
            if hybrid.online:
                print("--- online ---")
                print(json.dumps(hybrid.online, indent=2, ensure_ascii=False)[:1200])
            print("--- proves ---")
            for line in report.get("proves") or ["(none)"]:
                print(f"  + {line}")
            print("--- does not prove ---")
            for line in report.get("does_not_prove") or []:
                print(f"  - {line}")
            print(
                f"--- still_attackable ({report.get('residual_count', 0)}) "
                f"sha={report.get('attack_surface_sha256')} ---"
            )
            for t in report.get("still_attackable") or []:
                print(f"  ! [{t.get('severity')}] {t.get('id')}: {t.get('adversary_can')}")
            print("=" * 64)
        return 0 if ok else 1

    if args.cmd == "redteam":
        try:
            hybrid = verify_pack_modes(
                args.pack,
                content_path=args.content,
                mode=VERIFY_MODE_OFFLINE,
                journal=False,
            )
        except VerifyError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        report = hybrid.offline_report
        surface = {
            "schema": "proofpack.attack_surface.v1",
            "residual_count": report.get("residual_count"),
            "still_attackable": report.get("still_attackable") or [],
            "rail_matrix": report.get("rail_matrix") or {},
            "surface_sha256": report.get("attack_surface_sha256"),
            "local_ok": hybrid.local_ok,
            "evidence_class": report.get("evidence_class"),
            "note": (
                "Residual Attack Surface — what remains attackable after integrity. "
                "Not a green badge. Peers omit this; ProofPack seals it."
            ),
        }
        if args.json:
            _emit_json(surface)
        else:
            from proofpack.attack_surface import AttackSurface, ResidualThreat, redteam_text
            from proofpack.human_summary import format_redteam_human

            print(format_redteam_human(surface, local_ok=bool(hybrid.local_ok)))
            threats = [
                ResidualThreat(
                    id=str(t.get("id") or ""),
                    severity=str(t.get("severity") or "operational"),
                    adversary_can=str(t.get("adversary_can") or ""),
                    because=str(t.get("because") or ""),
                    mitigated_by=t.get("mitigated_by"),
                )
                for t in (surface["still_attackable"] or [])
            ]
            text = redteam_text(
                AttackSurface(
                    residual_count=int(surface["residual_count"] or 0),
                    still_attackable=threats,
                    rail_matrix=dict(surface["rail_matrix"] or {}),
                    surface_sha256=str(surface["surface_sha256"] or ""),
                )
            )
            print(text)
            if not hybrid.local_ok:
                print("(note: local integrity not ok — residuals still listed)")
        # Exit 0 even when residuals exist — residuals are honesty, not failure.
        # Exit 1 only when integrity itself failed.
        return 0 if hybrid.local_ok else 1

    if args.cmd == "diff":
        try:
            payload = diff_packs(args.pack_a, args.pack_b)
        except (OSError, ValueError, FileNotFoundError) as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2
        _emit_json(payload)
        return 0

    if args.cmd == "watch":
        try:
            return watch_pack(
                args.pack,
                content_path=args.content,
                interval_sec=float(args.interval),
                once=bool(args.once),
            )
        except WatchError as exc:
            print(f"REFUSE: {exc}", file=sys.stderr)
            return 2

    if args.cmd == "show":
        try:
            manifest = load_manifest(find_pack_manifest(args.pack))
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
            text = (
                share_markdown(payload)
                + "\n```json\n"
                + json.dumps(payload, indent=2, ensure_ascii=False)
                + "\n```\n"
            )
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
