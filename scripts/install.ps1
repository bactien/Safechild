$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Vui long chay script nay bang PowerShell quyen Administrator (Run as Administrator)."
}

$RootDir = Split-Path -Parent $PSScriptRoot
$DistExe = Join-Path $RootDir "dist\WebGuard.exe"
$DistGuiExe = Join-Path $RootDir "dist\WebGuardManager.exe"

if (-not (Test-Path $DistExe) -or -not (Test-Path $DistGuiExe)) {
    Write-Host "[INFO] Chua du file trong dist\, dang tien hanh build..." -ForegroundColor Yellow
    & (Join-Path $PSScriptRoot "build.ps1")
}

Write-Host "[INSTALL] Dang cai dat va khoi chay WebGuardService..." -ForegroundColor Cyan
& $DistExe install
if ($LASTEXITCODE -ne 0) {
    throw "Cai dat that bai voi ma loi $LASTEXITCODE"
}

Copy-Item $DistGuiExe "C:\Program Files\WebGuard\WebGuardManager.exe" -Force

Write-Host ""
& $DistExe status
Write-Host ""
Write-Host "Ban co the mo giao dien quan tri (UAC Admin) bang cach chay:" -ForegroundColor Green
Write-Host "  `"C:\Program Files\WebGuard\WebGuardManager.exe`""
Write-Host ""
Write-Host "Hoac dung lenh CLI:" -ForegroundColor Green
Write-Host "  `"C:\Program Files\WebGuard\WebGuard.exe`" add facebook.com tiktok.com youtube.com"
Write-Host "  `"C:\Program Files\WebGuard\WebGuard.exe`" users"
Write-Host "  `"C:\Program Files\WebGuard\WebGuard.exe`" logs"
