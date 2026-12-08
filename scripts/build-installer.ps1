param(
    [string]$Version = "1.0.0",
    [switch]$SkipDotNetPublish
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$distDir = Join-Path $root 'dist'
$issPath = Join-Path $root 'installer\Safechild.iss'

# Stop running Safechild GUI so publish does not hit file locks
Stop-Process -Name WebGuardManager -Force -ErrorAction SilentlyContinue

if (-not $SkipDotNetPublish) {
    Write-Host "[1/3] Publishing Self-Contained win-x64 binaries for offline installer..." -ForegroundColor Cyan
    & powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'build.ps1') -SelfContained
    if ($LASTEXITCODE -ne 0) {
        throw "Self-contained publish failed with exit code $LASTEXITCODE"
    }
}

$isccCandidates = @(
    (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
    'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
    'C:\Program Files\Inno Setup 6\ISCC.exe'
)

$iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) {
    $cmd = Get-Command iscc.exe -ErrorAction SilentlyContinue
    if ($cmd) { $iscc = $cmd.Source }
}

if (-not $iscc) {
    throw "Inno Setup 6 (ISCC.exe) not found. Install via: winget install --id JRSoftware.InnoSetup --source winget"
}

Write-Host "[2/3] Compiling Inno Setup installer using: $iscc" -ForegroundColor Cyan
& $iscc "/DMyAppVersion=$Version" $issPath
if ($LASTEXITCODE -ne 0) {
    throw "ISCC.exe failed with exit code $LASTEXITCODE"
}

$setupExe = Join-Path $distDir "Safechild-Setup-v$Version-x64.exe"
if (-not (Test-Path $setupExe)) {
    throw "Expected installer was not produced at $setupExe"
}

Write-Host "[3/3] Generating SHA-256 checksum..." -ForegroundColor Cyan
$hash = (Get-FileHash -Path $setupExe -Algorithm SHA256).Hash.ToLowerInvariant()
$shaPath = "$setupExe.sha256"
"$hash  $(Split-Path -Leaf $setupExe)" | Set-Content -Path $shaPath -Encoding ASCII

$sizeMb = [Math]::Round((Get-Item $setupExe).Length / 1MB, 2)
Write-Host "[OK] Installer created: $setupExe ($sizeMb MB)" -ForegroundColor Green
Write-Host "[OK] SHA-256          : $hash" -ForegroundColor Green
Write-Host "[OK] Checksum file    : $shaPath" -ForegroundColor Green

