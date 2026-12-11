"""TDQS hygiene — Glama scores tools/list quality, not runtime PASS."""

from __future__ import annotations

from proofpack.mcp_server import TOOLS

_ANNOTATION_KEYS = {
    "readOnlyHint",
    "destructiveHint",
    "idempotentHint",
    "openWorldHint",
}


def test_every_tool_has_tdqs_fields():
    assert len(TOOLS) >= 11
    names = {t["name"] for t in TOOLS}
    for expected in (
        "proofpack_hash",
        "proofpack_verify",
        "proofpack_redteam",
        "proofpack_diff",
        "proofpack_journal_verify",
        "proofpack_policy_check",
        "proofpack_seal_dry_run",
        "proofpack_seal",
        "proofpack_scorecard",
        "proofpack_require",
        "proofpack_lineage",
    ):
        assert expected in names

    for tool in TOOLS:
        assert tool.get("title"), tool["name"]
        desc = tool.get("description") or ""
        assert len(desc) >= 80, tool["name"]
        # when / sibling guidance
        assert "use " in desc.lower() or "Use " in desc, tool["name"]

        ann = tool.get("annotations") or {}
        assert _ANNOTATION_KEYS <= set(ann.keys()), tool["name"]

        schema = tool.get("inputSchema") or {}
        assert schema.get("type") == "object", tool["name"]
        props = schema.get("properties") or {}
        for pname, pschema in props.items():
            assert isinstance(pschema, dict), f"{tool['name']}.{pname}"
            assert pschema.get("description"), f"{tool['name']}.{pname}"

        out = tool.get("outputSchema") or {}
        assert out.get("type") == "object", tool["name"]
        out_props = out.get("properties") or {}
        assert out_props, tool["name"]
        for opname, opschema in out_props.items():
            assert opschema.get("description") or opname in {
                "ok",
                "error",
                "path",
                "sha256",
                "size_bytes",
                "local_ok",
                "hybrid_ok",
                "evidence_class",
                "schema",
                "residual_count",
                "still_attackable",
                "rail_matrix",
                "surface_sha256",
                "note",
                "same_content",
                "claim_delta",
                "entries",
                "refused",
                "dry_run_only",
                "status",
                "manifest",
                "pack_dir",
                "rails",
                "temporal_discord",
                "contract_met",
                "failed_rails",
                "rail",
                "hops",
            }, f"{tool['name']}.out.{opname}"


def test_seal_annotations_match_side_effects():
    seal = next(t for t in TOOLS if t["name"] == "proofpack_seal")
    dry = next(t for t in TOOLS if t["name"] == "proofpack_seal_dry_run")
    assert seal["annotations"]["destructiveHint"] is True
    assert seal["annotations"]["readOnlyHint"] is False
    assert dry["annotations"]["readOnlyHint"] is True
    assert dry["annotations"]["destructiveHint"] is False


def test_param_description_coverage_high():
    """schemaDescriptionCoverage driver — every property must be documented."""
    documented = 0
    total = 0
    for tool in TOOLS:
        for _name, prop in (tool["inputSchema"].get("properties") or {}).items():
            total += 1
            if prop.get("description"):
                documented += 1
    assert total > 0
    assert documented / total >= 0.95
