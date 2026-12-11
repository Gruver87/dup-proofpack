# Live e2e: seal -> dup-commit against prod mesh :18180.
# Default: observation journal. -Enqueue: JWT + mempool_pending tx_ref.
# Honesty: receipt / tx_ref != consensus finality / != PASS / != soak.
param(
    [string]$CommitUrl = "http://127.0.0.1:18180/proofpack/commit",
    [string]$Python = "",
    [switch]$Enqueue,
    [switch]$RequireFinalized,
    [string]$JwtSecretEnvFile = "C:\Users\vovun\Desktop\Absolute_Blockchain_Experimental\.env"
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

Write-Host "E2E ProofPack dup-commit -> $CommitUrl enqueue=$Enqueue" -ForegroundColor Cyan
$tmp = Join-Path $env:TEMP ("proofpack_e2e_" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $tmp | Out-Null
$demo = Join-Path $tmp "demo.txt"
$pack = Join-Path $tmp "demo.proofpack"
Set-Content -Path $demo -Value ("proofpack-e2e " + (Get-Date).ToString("o")) -Encoding utf8

& $Python -m proofpack seal $demo -o $pack --close
if ($LASTEXITCODE -ne 0) { throw "seal failed" }

$env:PROOFPACK_DUP_COMMIT_URL = $CommitUrl

$dupArgs = @("-m", "proofpack", "dup-commit", $pack, "--json")
if ($Enqueue) {
    # Mint admin JWT from Experimental .env JWT_SECRET without printing the secret.
    $mintPy = Join-Path $tmp "mint_jwt.py"
    @"
import os, time, secrets
from pathlib import Path
env_path = Path(r"$JwtSecretEnvFile")
if env_path.is_file():
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        if k.strip() == "JWT_SECRET" and v.strip():
            os.environ.setdefault("JWT_SECRET", v.strip().strip('"').strip("'"))
            break
secret = os.environ.get("JWT_SECRET", "").strip()
if not secret:
    raise SystemExit("JWT_SECRET missing for enqueue e2e")
import jwt
token = jwt.encode(
    {
        "address": "proofpack-e2e-admin",
        "role": "admin",
        "iat": time.time(),
        "exp": time.time() + 3600,
        "jti": secrets.token_hex(8),
    },
    secret,
    algorithm="HS256",
)
print(token if isinstance(token, str) else token.decode("ascii"))
"@ | Set-Content -Path $mintPy -Encoding utf8
    $token = & $Python $mintPy
    if ($LASTEXITCODE -ne 0 -or -not $token) { throw "mint admin JWT failed" }
    $env:PROOFPACK_DUP_COMMIT_JWT = "$token".Trim()
    $dupArgs += "--enqueue-tx"
}

& $Python @dupArgs
if ($LASTEXITCODE -ne 0) { throw "dup-commit failed" }

& $Python -m proofpack verify $pack --json > $null 2>&1
if ($LASTEXITCODE -ne 0) { throw "verify failed" }

$receipt = Get-Content (Join-Path $pack "dup_commit_receipt.json") -Raw | ConvertFrom-Json
if (-not $receipt.response.ok) { throw "receipt missing ok=true" }

if ($Enqueue) {
    if (-not $receipt.response.tx_ref) { throw "enqueue expected tx_ref" }
    if ($receipt.response.tx_ref_status -ne "mempool_pending") {
        throw "expected tx_ref_status=mempool_pending got $($receipt.response.tx_ref_status)"
    }
    Write-Host "  tx_ref=$($receipt.response.tx_ref) enqueue=mempool_pending — waiting for ladder (RequireFinalized=$RequireFinalized)..."
    $incStatus = "unavailable"
    $incHeight = $null
    $incConf = $null
    $incFinality = "not_claimed"
    $maxWait = if ($RequireFinalized) { 48 } else { 24 }
    for ($i = 1; $i -le $maxWait; $i++) {
        Start-Sleep -Seconds 2
        & $Python -m proofpack dup-commit-upgrade $pack --json > (Join-Path $tmp "inc.json") 2> (Join-Path $tmp "inc_err.txt")
        $code = $LASTEXITCODE
        if (Test-Path (Join-Path $tmp "inc.json")) {
            $inc = Get-Content (Join-Path $tmp "inc.json") -Raw | ConvertFrom-Json
            $incStatus = [string]$inc.status
            $incHeight = $inc.included_height
            $incConf = $inc.confirmations
            $incFinality = [string]($inc.finality)
            if ($incStatus -eq "finalized") {
                if ($incFinality -ne "quorum_live") {
                    throw "honesty breach: finalized requires finality=quorum_live got $incFinality"
                }
                break
            }
            if ($incFinality -and $incFinality -ne "not_claimed") {
                throw "honesty breach: non-finalized status must have finality=not_claimed got $incFinality"
            }
            if (-not $RequireFinalized -and $incStatus -eq "confirmed_depth") { break }
        }
        Write-Host "  wait $i/$maxWait status=$incStatus conf=$incConf finality=$incFinality exit=$code"
    }
    if ($RequireFinalized) {
        if ($incStatus -ne "finalized") {
            Write-Host "RESULT: FAIL" -ForegroundColor Red
            Write-Host "  pack=$pack"
            Write-Host "  tx_ref=$($receipt.response.tx_ref) status=$incStatus (required finalized)"
            exit 1
        }
    } elseif ($incStatus -notin @("confirmed_depth", "finalized")) {
        Write-Host "RESULT: PARTIAL" -ForegroundColor Yellow
        Write-Host "  pack=$pack"
        Write-Host "  tx_ref=$($receipt.response.tx_ref) status=$incStatus conf=$incConf (need confirmed_depth)"
        Write-Host "  note: included/mempool != confirmed_depth != finality; not PASS"
        exit 0
    }
    Write-Host "RESULT: OK" -ForegroundColor Green
    Write-Host "  pack=$pack"
    Write-Host "  height=$($receipt.response.height) tip=$($receipt.response.tip_hash)"
    Write-Host "  receipt=$($receipt.response.receipt)"
    Write-Host "  tx_ref=$($receipt.response.tx_ref) status=$incStatus included_height=$incHeight conf=$incConf finality=$incFinality"
    Write-Host "  note: confirmed_depth/finalized != authorship != PASS (finalized only if quorum_live)"
} else {
    Write-Host "RESULT: OK" -ForegroundColor Green
    Write-Host "  pack=$pack"
    Write-Host "  height=$($receipt.response.height) tip=$($receipt.response.tip_hash)"
    Write-Host "  receipt=$($receipt.response.receipt)"
    Write-Host "  note: observation only — not consensus finality"
}
exit 0
