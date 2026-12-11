[CmdletBinding()]
param([switch]$NoShortcut)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root

Write-Host "ProofPack — Windows install" -ForegroundColor Cyan

$prefer = @(
    "$env:LocalAppData\Programs\Python\Python313\python.exe",
    "$env:LocalAppData\Programs\Python\Python312\python.exe",
    "$env:LocalAppData\Programs\Python\Python311\python.exe"
)
$py = $null
foreach ($p in $prefer) {
    if (Test-Path $p) { $py = $p; break }
}
if (-not $py) {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -notmatch "WindowsApps") { $py = $cmd.Source }
}
if (-not $py) { throw "Python 3.11+ not found. Install from python.org and re-run." }

Write-Host "Python: $py"
& $py -m pip install --upgrade pip
& $py -m pip install -e "$Root"
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }

$scripts = (& $py -c "import sysconfig; print(sysconfig.get_path('scripts'))").Trim()
$ui = Join-Path $scripts "proofpack-ui.exe"
$cli = Join-Path $scripts "proofpack.exe"
$startCmd = if (Test-Path $ui) { "`"$ui`"" } elseif (Test-Path $cli) { "`"$cli`" dashboard" } else { "`"$py`" -m proofpack.launcher" }

$desktop = [Environment]::GetFolderPath("Desktop")
$startMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\DUP Labs"
New-Item -ItemType Directory -Force -Path $startMenu | Out-Null
$bat = @"
@echo off
title ProofPack
cd /d "$Root"
$startCmd
"@
if (-not $NoShortcut) {
    Set-Content -Path (Join-Path $desktop "ProofPack.bat") -Value $bat -Encoding ASCII
    Set-Content -Path (Join-Path $startMenu "ProofPack.bat") -Value $bat -Encoding ASCII
    Write-Host "Desktop: ProofPack.bat" -ForegroundColor Green
}

& $py -c "import proofpack; print('version', proofpack.__version__)"
Write-Host "UI: http://127.0.0.1:8799/" -ForegroundColor Green
exit 0
