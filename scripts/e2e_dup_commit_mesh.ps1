# Live e2e: seal -> dup-commit against prod mesh :18180 (observation intake).
# Honesty: receipt != consensus finality / != PASS / != soak.
param(
    [string]$CommitUrl = "http://127.0.0.1:18180/proofpack/commit",
    [string]$Python = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root

if (-not $Python) {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) {
        $Python = $cmd.Source
    } else {
        $Python = "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe"
    }
}

$env:PYTHONIOENCODING = "utf-8"
$env:PYTHONUTF8 = "1"

Write-Host "E2E ProofPack dup-commit -> $CommitUrl" -ForegroundColor Cyan
$tmp = Join-Path $env:TEMP ("proofpack_e2e_" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $tmp | Out-Null
$demo = Join-Path $tmp "demo.txt"
$pack = Join-Path $tmp "demo.proofpack"
Set-Content -Path $demo -Value ("proofpack-e2e " + (Get-Date).ToString("o")) -Encoding utf8

& $Python -m proofpack seal $demo -o $pack --close
if ($LASTEXITCODE -ne 0) { throw "seal failed" }

$env:PROOFPACK_DUP_COMMIT_URL = $CommitUrl
& $Python -m proofpack dup-commit $pack --json
if ($LASTEXITCODE -ne 0) { throw "dup-commit failed" }

# Discard JSON on console (cp1251-safe via CLI); only check exit code
& $Python -m proofpack verify $pack --json > $null 2>&1
if ($LASTEXITCODE -ne 0) { throw "verify failed" }

$receipt = Get-Content (Join-Path $pack "dup_commit_receipt.json") -Raw | ConvertFrom-Json
if (-not $receipt.response.ok) { throw "receipt missing ok=true" }

Write-Host "RESULT: OK" -ForegroundColor Green
Write-Host "  pack=$pack"
Write-Host "  height=$($receipt.response.height) tip=$($receipt.response.tip_hash)"
Write-Host "  receipt=$($receipt.response.receipt)"
Write-Host "  note: observation only — not consensus finality"
exit 0
