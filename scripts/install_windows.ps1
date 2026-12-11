# DUP ProofPack — Windows install
[CmdletBinding()]
param([switch]$NoShortcut)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if (-not (Test-Path (Join-Path $Root "pyproject.toml"))) {
    throw "Cannot find project root"
}

Write-Host "ProofPack — Windows install" -ForegroundColor Cyan
Write-Host "Folder: $Root"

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
if (-not $py) {
    Write-Host "Python 3.11+ required: https://www.python.org/downloads/" -ForegroundColor Red
    exit 2
}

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
$batBody = @"
@echo off
title ProofPack
cd /d "$Root"
$startCmd
"@
if (-not $NoShortcut) {
    Set-Content -Path (Join-Path $desktop "ProofPack.bat") -Value $batBody -Encoding ASCII
    Set-Content -Path (Join-Path $startMenu "ProofPack.bat") -Value $batBody -Encoding ASCII
    Write-Host "Desktop: ProofPack.bat" -ForegroundColor Green
}

& $py -c "import proofpack; print('version', proofpack.__version__)"
Write-Host "Open: http://127.0.0.1:8799/" -ForegroundColor Green
exit 0
