# DUP ProofPack — verify Release Honesty attestation (Windows)
# Binds GitHub OIDC workflow identity to wheel/sdist digests.
# NOT pack seal / NOT L1 finality / NOT PASS / NOT SLSA theatre.
#
# Usage:
#   .\scripts\verify_release_honesty.ps1
#   .\scripts\verify_release_honesty.ps1 -Tag v0.8.9
#   .\scripts\verify_release_honesty.ps1 -Artifact .\dup_proofpack-0.8.9-py3-none-any.whl

[CmdletBinding()]
param(
    [string]$Tag = "v0.8.9",
    [string]$Repo = "Gruver87/dup-proofpack",
    [string]$SignerWorkflow = "Gruver87/dup-proofpack/.github/workflows/release.yml",
    [string]$PredicateType = "https://github.com/Gruver87/dup-proofpack/predicate/release-honesty/v1",
    [string]$Artifact = "",
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"

function Require-Cmd([string]$Name) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "Missing required command: $Name"
    }
}

Require-Cmd gh

if (-not $OutDir) {
    $OutDir = Join-Path $env:TEMP ("proofpack_release_honesty_" + [guid]::NewGuid().ToString("N").Substring(0, 8))
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

Write-Host "=== DUP Release Honesty verify ===" -ForegroundColor Cyan
Write-Host "repo=$Repo tag=$Tag"
Write-Host "signer=$SignerWorkflow"
Write-Host "predicate=$PredicateType"
Write-Host "out=$OutDir"
Write-Host ""

$targets = @()
if ($Artifact) {
    if (-not (Test-Path -LiteralPath $Artifact)) {
        throw "Artifact not found: $Artifact"
    }
    $targets += (Resolve-Path -LiteralPath $Artifact).Path
} else {
    Write-Host "Downloading release assets for $Tag ..."
    gh release download $Tag --repo $Repo -D $OutDir --clobber `
        -p "*.whl" -p "*.tar.gz" -p "release_honesty.predicate.json" `
        -p "release_artifact_digests.json"
    $targets = @(
        Get-ChildItem -LiteralPath $OutDir -File |
            Where-Object { $_.Name -like "*.whl" -or $_.Name -like "*.tar.gz" } |
            ForEach-Object { $_.FullName }
    )
    if ($targets.Count -lt 1) {
        throw "No wheel/sdist downloaded into $OutDir"
    }
}

$failed = 0
foreach ($path in $targets) {
    Write-Host ""
    Write-Host "--- verify $(Split-Path $path -Leaf) ---" -ForegroundColor Yellow
    & gh attestation verify $path `
        --repo $Repo `
        --signer-workflow $SignerWorkflow `
        --predicate-type $PredicateType
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAIL: attestation verify exit=$LASTEXITCODE" -ForegroundColor Red
        $failed++
        continue
    }
    Write-Host "OK: attestation verify" -ForegroundColor Green
}

Write-Host ""
if ($failed -gt 0) {
    Write-Host "RESULT: FAIL ($failed artifact(s))" -ForegroundColor Red
    Write-Host "note: green attest ≠ pack seal ≠ L1 finalized ≠ PASS"
    exit 1
}

Write-Host "RESULT: OK" -ForegroundColor Green
Write-Host "note: GitHub OIDC digest bind only — ≠ pack seal / ≠ L1 finality / ≠ PASS / ≠ SLSA"
if (-not $Artifact) {
    Write-Host "assets: $OutDir"
}
exit 0
