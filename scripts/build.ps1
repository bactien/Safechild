param(
    [switch]$SelfContained
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$CliProjPath = Join-Path $RootDir "WebGuard.csproj"
$GuiProjPath = Join-Path $RootDir "gui\WebGuardManager.csproj"
$DistDir = Join-Path $RootDir "dist"

$DotnetCmd = Get-Command dotnet -ErrorAction SilentlyContinue
if ($DotnetCmd) {
    $DotnetExe = $DotnetCmd.Source
} elseif (Test-Path "C:\Program Files\dotnet\dotnet.exe") {
    $DotnetExe = "C:\Program Files\dotnet\dotnet.exe"
} else {
    throw "Khong tim thay dotnet.exe (.NET 7 SDK). Vui long cai dat .NET 7 SDK."
}

$scFlag = if ($SelfContained) { "true" } else { "false" }

Write-Host "[BUILD] Publishing WebGuard (Service + CLI, win-x64, SelfContained=$scFlag)..." -ForegroundColor Cyan
& $DotnetExe publish $CliProjPath `
    -c Release `
    -r win-x64 `
    --self-contained $scFlag `
    -p:PublishSingleFile=true `
    -o $DistDir

if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish WebGuard.csproj that bai voi ma loi $LASTEXITCODE"
}

Write-Host "[BUILD] Publishing WebGuardManager (Admin UAC GUI, win-x64, SelfContained=$scFlag)..." -ForegroundColor Cyan
& $DotnetExe publish $GuiProjPath `
    -c Release `
    -r win-x64 `
    --self-contained $scFlag `
    -p:PublishSingleFile=true `
    -o $DistDir

if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish WebGuardManager.csproj that bai voi ma loi $LASTEXITCODE"
}

$CliExeOut = Join-Path $DistDir "WebGuard.exe"
$GuiExeOut = Join-Path $DistDir "WebGuardManager.exe"
Write-Host "[OK] Build thanh cong:" -ForegroundColor Green
Write-Host "     - Service/CLI : $CliExeOut"
Write-Host "     - Admin GUI   : $GuiExeOut"
