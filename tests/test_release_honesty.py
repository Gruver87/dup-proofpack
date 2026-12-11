"""DUP Release Honesty predicate — exclusive fail-closed shape (not SLSA)."""

from __future__ import annotations

import json
from pathlib import Path

from proofpack.release_honesty import (
    DEFAULT_SIGNER_WORKFLOW,
    PREDICATE_TYPE,
    build_release_honesty_predicate,
    build_release_honesty_statement,
    collect_subjects,
    verify_hint_text,
    write_release_honesty_bundle,
)


def _fake_dist(tmp_path: Path) -> Path:
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "dup_proofpack-0.0.0-py3-none-any.whl").write_bytes(b"wheel-bytes")
    (dist / "dup_proofpack-0.0.0.tar.gz").write_bytes(b"sdist-bytes")
    (dist / "noise.txt").write_text("ignore", encoding="utf-8")
    return dist


def test_collect_subjects_only_wheel_sdist(tmp_path: Path):
    dist = _fake_dist(tmp_path)
    subjects = collect_subjects(dist)
    names = {s["name"] for s in subjects}
    assert names == {
        "dup_proofpack-0.0.0-py3-none-any.whl",
        "dup_proofpack-0.0.0.tar.gz",
    }
    assert all(len(s["digest"]["sha256"]) == 64 for s in subjects)


def test_predicate_refuses_slsa_theatre(tmp_path: Path):
    subjects = collect_subjects(_fake_dist(tmp_path))
    pred = build_release_honesty_predicate(subjects, git_ref="refs/tags/v0.0.0")
    assert pred["schema"] == "proofpack.release_honesty.v1"
    joined = " ".join(pred["does_not_prove"]).lower()
    assert "slsa" in joined
    assert "pass" in joined
    assert "finalized" in joined or "l1" in joined
    assert "authorship" in joined
    assert any("github actions" in p.lower() or "oidc" in p.lower() for p in pred["proves"])
    assert PREDICATE_TYPE.startswith("https://github.com/Gruver87/dup-proofpack/")


def test_statement_shape(tmp_path: Path):
    stmt = build_release_honesty_statement(_fake_dist(tmp_path))
    assert stmt["_type"] == "https://in-toto.io/Statement/v1"
    assert stmt["predicateType"] == PREDICATE_TYPE
    assert len(stmt["subject"]) == 2


def test_write_bundle_and_hint(tmp_path: Path):
    dist = _fake_dist(tmp_path)
    out = tmp_path / "out"
    pred, stmt = write_release_honesty_bundle(
        dist,
        out,
        env={
            "GITHUB_REF": "refs/tags/v9.9.9",
            "GITHUB_SHA": "abc",
            "GITHUB_REPOSITORY": "Gruver87/dup-proofpack",
        },
    )
    assert pred.is_file() and stmt.is_file()
    body = json.loads(pred.read_text(encoding="utf-8"))
    assert body["git_ref"] == "refs/tags/v9.9.9"
    hint = verify_hint_text("pkg.whl")
    assert "--predicate-type" in hint
    assert PREDICATE_TYPE in hint
    assert DEFAULT_SIGNER_WORKFLOW in hint
    assert "not PASS" in hint or "not pack seal" in hint
