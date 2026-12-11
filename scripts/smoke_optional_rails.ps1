# Live smoke: FreeTSA + public Rekor (optional rails — not required for local/hybrid).
# Honesty: network refuse is a valid outcome (not silent green). Not PASS / not soak.
# Exit 0: seal OK and report written (even if a rail refused), unless -RequireLive.
# Exit 1: seal failed, or -RequireLive and any rail refused/unavailable.
param(
    [switch]$RequireLive,
    [string]$TsaUrl = "",
    [string]$RekorUrl = "",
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
if ($TsaUrl) { $env:PROOFPACK_TSA_URL = $TsaUrl }
if ($RekorUrl) { $env:PROOFPACK_REKOR_URL = $RekorUrl }

Write-Host "SMOKE optional rails (TSA + Rekor) — live network" -ForegroundColor Cyan
$tmp = Join-Path $env:TEMP ("proofpack_smoke_" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $tmp | Out-Null
$demo = Join-Path $tmp "demo.txt"
$pack = Join-Path $tmp "demo.proofpack"
$keyDir = Join-Path $tmp "rekor_keys"
Set-Content -Path $demo -Value ("proofpack-smoke-rails " + (Get-Date).ToString("o")) -Encoding utf8

& $Python -m proofpack seal $demo -o $pack --close
if ($LASTEXITCODE -ne 0) { throw "seal failed" }

$tsaStatus = "unavailable"
$rekorStatus = "unavailable"
$tsaDetail = ""
$rekorDetail = ""

function Invoke-Rail {
    param([string]$Label, [scriptblock]$Body)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $outFile = Join-Path $tmp ($Label + "_out.txt")
    $errFile = Join-Path $tmp ($Label + "_err.txt")
    & $Body 1> $outFile 2> $errFile
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    $out = ""
    $err = ""
    if (Test-Path $outFile) { $out = (Get-Content $outFile -Raw -ErrorAction SilentlyContinue) }
    if (Test-Path $errFile) { $err = (Get-Content $errFile -Raw -ErrorAction SilentlyContinue) }
    return @{ ExitCode = $code; Out = $out; Err = $err }
}

function Short-Text([string]$s, [int]$n = 240) {
    if (-not $s) { return "" }
    $t = $s.Trim() -replace "`r?`n", " "
    return $t.Substring(0, [Math]::Min($n, $t.Length))
}

Write-Host "--- TSA (RFC 3161) ---" -ForegroundColor Yellow
$tsaRun = $null
for ($i = 1; $i -le 2; $i++) {
    $tsaRun = Invoke-Rail "tsa$i" { & $Python -m proofpack anchor-tsa $pack --json }
    if ($tsaRun.ExitCode -eq 0) { break }
    Start-Sleep -Seconds 1
}
if ($tsaRun.ExitCode -eq 0) {
    $tsaStatus = "submitted"
    $tsaDetail = "commitment.tsr written"
} else {
    $tsaStatus = "refused"
    $tsaDetail = Short-Text ($(if ($tsaRun.Err) { $tsaRun.Err } else { "anchor-tsa exit $($tsaRun.ExitCode)" }))
}
Write-Host "  tsa=$tsaStatus  $tsaDetail"

Write-Host "--- Rekor (public) ---" -ForegroundColor Yellow
# Dedicated ECDSA key dir so we do not touch the operator Ed25519 seal key
$rekorPy = Join-Path $tmp "rekor_smoke.py"
$packPy = $pack.Replace("\", "/")
$keyPy = $keyDir.Replace("\", "/")
@"
from pathlib import Path
from proofpack.anchor_rekor import stamp_pack_rekor
import json, sys, time
pack = Path("$packPy")
keys = Path("$keyPy")
last = None
for attempt in range(2):
    try:
        state = stamp_pack_rekor(pack, key_dir=keys)
        print(json.dumps({"ok": True, "log_index": (state.rekor or {}).get("log_index"), "api": (state.rekor or {}).get("api")}, ensure_ascii=True))
        sys.exit(0)
    except Exception as exc:
        last = str(exc)
        time.sleep(1)
print(json.dumps({"ok": False, "error": last}, ensure_ascii=True), file=sys.stderr)
sys.exit(2)
"@ | Set-Content -Path $rekorPy -Encoding utf8
$rekorRun = Invoke-Rail "rekor" { & $Python $rekorPy }
if ($rekorRun.ExitCode -eq 0) {
    $rekorStatus = "submitted"
    $rekorDetail = Short-Text ($(if ($rekorRun.Out) { $rekorRun.Out } else { "rekor_entry.json written" }))
} else {
    $rekorStatus = "refused"
    $rekorDetail = Short-Text ($(if ($rekorRun.Err) { $rekorRun.Err } else { "stamp_pack_rekor exit $($rekorRun.ExitCode)" }))
}
Write-Host "  rekor=$rekorStatus  $rekorDetail"

$bothOk = ($tsaStatus -eq "submitted") -and ($rekorStatus -eq "submitted")
$anyOk = ($tsaStatus -eq "submitted") -or ($rekorStatus -eq "submitted")

Write-Host ""
if ($bothOk) {
    Write-Host "RESULT: OK" -ForegroundColor Green
} elseif ($anyOk) {
    Write-Host "RESULT: PARTIAL" -ForegroundColor Yellow
} else {
    Write-Host "RESULT: REFUSED_BOTH" -ForegroundColor Yellow
}
Write-Host "  pack=$pack"
Write-Host "  tsa=$tsaStatus rekor=$rekorStatus"
Write-Host "  note: optional rails only — refuse != local verify failure; not PASS / not soak"

if ($RequireLive -and -not $bothOk) {
    throw "RequireLive: need both rails submitted (tsa=$tsaStatus rekor=$rekorStatus)"
}
exit 0
