# PyPI distribution (not a trust badge)

`pip install dup-proofpack` is **how you get the bytes**.  
**Release Honesty** is **how you check** those bytes against GitHub OIDC.

| Layer | Role |
|-------|------|
| PyPI | Distribution mirror (convenience) |
| GitHub Release | Same artifacts + honesty JSON |
| Release Honesty | Digest ↔ workflow identity (`gh attestation verify`) |

`pip success` ≠ PASS ≠ authentic ≠ SLSA ≠ L1 readiness.

## One-time setup (operator — you)

1. Account on https://pypi.org (and enable 2FA).
2. Project **Trusted Publisher** (pending) for first upload, or on project settings after:
   - **Owner:** `Gruver87`
   - **Repository:** `dup-proofpack`
   - **Workflow name:** `release.yml`  
     (file: `.github/workflows/release.yml`)
   - **Environment:** leave empty (unless you add a GitHub Environment later)
3. Do **not** put long-lived `PYPI_API_TOKEN` in repo secrets for normal releases — OIDC Trusted Publishing is the fail-closed default.
4. Next `v*` tag run publishes wheel+sdist after attest.

Docs: [PyPI Trusted Publishers](https://docs.pypi.org/trusted-publishers/).

## After publish — verify (required for diligence)

```bash
pip download dup-proofpack -d /tmp/pp --no-deps
gh attestation verify /tmp/pp/dup_proofpack-*.whl \
  --repo Gruver87/dup-proofpack \
  --signer-workflow Gruver87/dup-proofpack/.github/workflows/release.yml \
  --predicate-type https://github.com/Gruver87/dup-proofpack/predicate/release-honesty/v1
```

Or download the wheel from the GitHub Release and verify the same way.

## If the PyPI step fails on a tag

Usually: Trusted Publisher not registered yet, or workflow name mismatch.  
Fix on pypi.org, then re-run the failed Release Honesty workflow (or cut a patch tag).  
GitHub Release may already exist — do not invent a second authenticity story.

## Layer map

```
pip install          →  convenience fetch
Release Honesty      →  digest↔OIDC (verify yourself)
Pack seal / RAS      →  content integrity of *your* sealed files
```

See [`RELEASE_HONESTY.md`](RELEASE_HONESTY.md).
