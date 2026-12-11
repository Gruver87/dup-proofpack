# Optional Windows Explorer context menu: "Seal with ProofPack"
# Run once from an elevated or user PowerShell after pip install.
$ErrorActionPreference = "Stop"
$proofpack = (Get-Command proofpack -ErrorAction SilentlyContinue)?.Source
if (-not $proofpack) {
  Write-Error "proofpack not on PATH. pip install -e . first."
}
$base = "HKCU:\Software\Classes\*\shell\DUPProofPackSeal"
New-Item -Path $base -Force | Out-Null
Set-ItemProperty -Path $base -Name "(default)" -Value "Seal with ProofPack"
Set-ItemProperty -Path $base -Name "Icon" -Value "shell32.dll,44"
New-Item -Path "$base\command" -Force | Out-Null
Set-ItemProperty -Path "$base\command" -Name "(default)" -Value "`"$proofpack`" seal `"%1`""
Write-Host "Context menu installed (HKCU). Right-click a file → Seal with ProofPack."
