# PowerShell: Clone PIGuard official repo
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Target = Join-Path $Root "vendor\PIGuard"

if (Test-Path (Join-Path $Target ".git")) {
    Write-Host "PIGuard already cloned at $Target"
    exit 0
}

New-Item -ItemType Directory -Force -Path (Join-Path $Root "vendor") | Out-Null
git clone --depth 1 https://github.com/leolee99/PIGuard.git $Target
Write-Host "Cloned PIGuard to $Target"
Write-Host "For inference use: python scripts/download_model.py"
