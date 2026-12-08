param(
    [switch]$Purge
)

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Vui long chay script nay bang PowerShell quyen Administrator (Run as Administrator)."
}

$RootDir = Split-Path -Parent $PSScriptRoot
$InstalledExe = "C:\Program Files\WebGuard\WebGuard.exe"
$DistExe = Join-Path $RootDir "dist\WebGuard.exe"

$Exe = if (Test-Path $InstalledExe) { $InstalledExe } elseif (Test-Path $DistExe) { $DistExe } else { throw "Khong tim thay WebGuard.exe." }

$argsList = @("uninstall")
if ($Purge) {
    $argsList += "--purge"
}

& $Exe @argsList
if ($LASTEXITCODE -ne 0) {
    throw "Go cai dat that bai voi ma loi $LASTEXITCODE"
}

if ($Purge -and (Test-Path "C:\Program Files\WebGuard")) {
    Remove-Item "C:\Program Files\WebGuard" -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "[OK] Hoan tat go cai dat WebGuard." -ForegroundColor Green

