"""DUP Release Honesty — GitHub OIDC attestation predicate (not SLSA theatre).

Peers ship SLSA Build provenance and market it as supply-chain trust.
We ship a **fail-closed honesty predicate** signed via the same Sigstore
keyless / GitHub Actions OIDC rail — proving only what the release CI
actually binds, and enumerating what it does **not** prove.

Predicate type:
  https://github.com/Gruver87/dup-proofpack/predicate/release-honesty/v1

Never claim: SLSA Build level, authentic, PASS, authorship, L1 finality.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from proofpack import __version__

PREDICATE_TYPE = (
    "https://github.com/Gruver87/dup-proofpack/predicate/release-honesty/v1"
)
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"

# Pin verify helpers to this workflow path (release.yml).
DEFAULT_SIGNER_WORKFLOW = (
    "Gruver87/dup-proofpack/.github/workflows/release.yml"
)
DEFAULT_REPO = "Gruver87/dup-proofpack"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_subjects(dist_dir: Path) -> list[dict[str, Any]]:
    """Wheel + sdist only — never random tree files."""
    if not dist_dir.is_dir():
        raise FileNotFoundError(f"dist dir missing: {dist_dir}")
    subjects: list[dict[str, Any]] = []
    for path in sorted(dist_dir.iterdir()):
        if not path.is_file():
            continue
        name = path.name
        if not (name.endswith(".whl") or name.endswith(".tar.gz")):
            continue
        subjects.append(
            {
                "name": name,
                "digest": {"sha256": sha256_file(path)},
            }
        )
    if not subjects:
        raise FileNotFoundError(f"no wheel/sdist under {dist_dir}")
    return subjects


def build_release_honesty_predicate(
    subjects: list[dict[str, Any]],
    *,
    git_ref: str = "",
    git_sha: str = "",
    run_id: str = "",
    run_attempt: str = "",
    repository: str = DEFAULT_REPO,
    workflow_ref: str = "",
    tool_version: str = "",
) -> dict[str, Any]:
    """Predicate body for actions/attest (custom mode)."""
    ver = tool_version or __version__
    proves = [
        "Artifact digests were bound in a GitHub Actions run for this repository",
        "Sigstore keyless certificate identity is the pinned release workflow (OIDC)",
        "Attestation entry is intended for public Sigstore / GitHub attestations API",
    ]
    does_not = [
        "SLSA Build level (we refuse SLSA-as-trust-theatre)",
        "Authorship, authentic, human-made, or PASS",
        "Content truth of sealed ProofPacks built with this tool",
        "L1 inclusion / confirmed_depth / finalized / quorum_live",
        "OpenTimestamps / TSA / Rekor pack anchors (separate optional rails)",
        "That the workflow source itself is free of compromise",
        "PyPI / mirror integrity after download (re-verify digests)",
    ]
    trust = [
        "GitHub Actions OIDC issuer and runner integrity",
        "Sigstore Fulcio + Rekor public-good instance (public repos)",
        "Consumer pins --repo and --signer-workflow (or equivalent cosign identity)",
        f"Tool version claimed in predicate: {ver}",
    ]
    return {
        "schema": "proofpack.release_honesty.v1",
        "tool": "dup-proofpack",
        "tool_version": ver,
        "repository": repository,
        "git_ref": git_ref,
        "git_sha": git_sha,
        "workflow_ref": workflow_ref,
        "run_id": run_id,
        "run_attempt": run_attempt,
        "subject_count": len(subjects),
        "subjects": subjects,
        "proves": proves,
        "does_not_prove": does_not,
        "trust_assumptions": trust,
        "still_attackable": [
            "Compromised GitHub org / workflow permissions before this run",
            "Consumer skips gh attestation verify / cosign identity pin",
            "Tag moved / re-release confusion if digest not pinned",
        ],
        "verify_hint": {
            "gh": (
                "gh attestation verify <artifact> "
                f"--repo {repository} "
                f"--signer-workflow {DEFAULT_SIGNER_WORKFLOW} "
                f"--predicate-type {PREDICATE_TYPE}"
            ),
            "note": (
                "Verify binds GitHub OIDC identity to digests — not pack seal, "
                "not L1 finality, not PASS."
            ),
        },
        "note": (
            "DUP Release Honesty attestation — exclusive fail-closed predicate. "
            "Same Sigstore rail as peers; opposite claim surface (honesty, not SLSA theatre)."
        ),
    }


def build_release_honesty_statement(
    dist_dir: Path,
    *,
    git_ref: str = "",
    git_sha: str = "",
    run_id: str = "",
    run_attempt: str = "",
    repository: str = DEFAULT_REPO,
    workflow_ref: str = "",
    tool_version: str = "",
) -> dict[str, Any]:
    subjects = collect_subjects(dist_dir)
    predicate = build_release_honesty_predicate(
        subjects,
        git_ref=git_ref,
        git_sha=git_sha,
        run_id=run_id,
        run_attempt=run_attempt,
        repository=repository,
        workflow_ref=workflow_ref,
        tool_version=tool_version,
    )
    return {
        "_type": STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }


def write_release_honesty_bundle(
    dist_dir: Path,
    out_dir: Path,
    *,
    env: dict[str, str] | None = None,
) -> tuple[Path, Path]:
    """Write predicate JSON (for actions/attest) + full statement (for humans).

    Returns (predicate_path, statement_path).
    """
    e = env if env is not None else dict(os.environ)
    out_dir.mkdir(parents=True, exist_ok=True)
    stmt = build_release_honesty_statement(
        dist_dir,
        git_ref=str(e.get("GITHUB_REF") or ""),
        git_sha=str(e.get("GITHUB_SHA") or ""),
        run_id=str(e.get("GITHUB_RUN_ID") or ""),
        run_attempt=str(e.get("GITHUB_RUN_ATTEMPT") or ""),
        repository=str(e.get("GITHUB_REPOSITORY") or DEFAULT_REPO),
        workflow_ref=str(e.get("GITHUB_WORKFLOW_REF") or ""),
        tool_version=__version__,
    )
    pred_path = out_dir / "release_honesty.predicate.json"
    stmt_path = out_dir / "release_honesty.intoto.json"
    pred_path.write_text(
        json.dumps(stmt["predicate"], indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    stmt_path.write_text(
        json.dumps(stmt, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    # Digest map for operators / CI subject-path loops
    digests = {
        s["name"]: s["digest"]["sha256"] for s in stmt["subject"]
    }
    (out_dir / "release_artifact_digests.json").write_text(
        json.dumps(digests, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return pred_path, stmt_path


def verify_hint_text(
    artifact: str,
    *,
    repository: str = DEFAULT_REPO,
) -> str:
    return (
        f"gh attestation verify {artifact} "
        f"--repo {repository} "
        f"--signer-workflow {DEFAULT_SIGNER_WORKFLOW} "
        f"--predicate-type {PREDICATE_TYPE}\n"
        "# binds OIDC workflow identity to artifact digest — "
        "not pack seal / not L1 finality / not PASS"
    )
