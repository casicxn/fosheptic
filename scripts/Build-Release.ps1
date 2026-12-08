<#
.SYNOPSIS
    Builds Fosheptic Windows Installer (Fosheptic-Setup-<version>.exe) and SHA256SUMS.txt.
.DESCRIPTION
    1. Runs Release unit tests (unless -SkipTests is specified).
    2. Publishes scanner/Fosheptic.Scanner.csproj as a self-contained win-x64 directory into artifacts/publish/
       (PublishSingleFile=false for fast startup and optimal LZMA2 compression inside C:\Program Files\Fosheptic\).
    3. Compiles installer/Fosheptic.iss with Inno Setup 6 into artifacts/release/Fosheptic-Setup-<version>.exe
       and generates artifacts/release/SHA256SUMS.txt.
#>
[CmdletBinding()]
param(
    [string]$Version = "1.0.4",
    [string]$Configuration = "Release",
    [string]$Runtime = "win-x64",
    [string]$OutputDir = "",
    [switch]$SkipTests,
    [switch]$RequireInstaller
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "artifacts\release"
}

$cleanVersion = $Version.Trim().TrimStart("v", "V")
if ([string]::IsNullOrWhiteSpace($cleanVersion)) {
    $cleanVersion = "1.0.4"
}

$dotnetCmd = Get-Command dotnet -ErrorAction SilentlyContinue
$dotnet = if ($dotnetCmd) {
    $dotnetCmd.Source
} elseif (Test-Path "C:\Program Files\dotnet\dotnet.exe") {
    "C:\Program Files\dotnet\dotnet.exe"
} else {
    throw "dotnet SDK not found in PATH or C:\Program Files\dotnet\dotnet.exe."
}

$scannerProject = Join-Path $repoRoot "scanner\Fosheptic.Scanner.csproj"
$testProject = Join-Path $repoRoot "tests\Fosheptic.Scanner.Tests.csproj"
$issScript = Join-Path $repoRoot "installer\Fosheptic.iss"
$publishDir = Join-Path $repoRoot "artifacts\publish"

if (-not $SkipTests -and (Test-Path $testProject)) {
    Write-Host "==> Running Release unit tests..." -ForegroundColor Cyan
    & $dotnet run --project $testProject -c $Configuration
    if ($LASTEXITCODE -ne 0) {
        throw "Unit tests failed with exit code $LASTEXITCODE."
    }
}

if (Test-Path $publishDir) {
    Remove-Item -Recurse -Force $publishDir
}
if (Test-Path $OutputDir) {
    Remove-Item -Recurse -Force $OutputDir
}
New-Item -ItemType Directory -Force -Path $publishDir | Out-Null
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

$publishArgs = @(
    "publish", $scannerProject,
    "-c", $Configuration,
    "-r", $Runtime,
    "--self-contained", "true",
    "-p:PublishSingleFile=false",
    "-p:DebugType=none",
    "-p:DebugSymbols=false",
    "-p:Version=$cleanVersion",
    "-o", $publishDir
)

Write-Host "==> Publishing self-contained runtime payload ($Runtime, $Configuration, v$cleanVersion)..." -ForegroundColor Cyan
& $dotnet @publishArgs
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed with exit code $LASTEXITCODE."
}

$publishedExe = Join-Path $publishDir "FOSHEPTIC.exe"
if (-not (Test-Path $publishedExe)) {
    throw "Published payload missing FOSHEPTIC.exe in $publishDir."
}

$isccCmd = Get-Command iscc -ErrorAction SilentlyContinue
$iscc = if ($isccCmd) {
    $isccCmd.Source
} elseif (Test-Path "C:\Program Files (x86)\Inno Setup 6\ISCC.exe") {
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
} elseif (Test-Path "C:\Program Files\Inno Setup 6\ISCC.exe") {
    "C:\Program Files\Inno Setup 6\ISCC.exe"
} else {
    $null
}

if (-not $iscc) {
    $msg = "Inno Setup 6 (ISCC.exe) not found. Install it with: winget install JRSoftware.InnoSetup"
    if ($RequireInstaller) {
        throw $msg
    }
    Write-Warning $msg
    Write-Host "Publish staging succeeded at: $publishDir" -ForegroundColor Yellow
    return
}

if (-not (Test-Path $issScript)) {
    throw "Inno Setup script not found: $issScript"
}

Write-Host "==> Compiling Windows Installer via Inno Setup 6..." -ForegroundColor Cyan
& $iscc "/DMyAppVersion=$cleanVersion" "/DPublishDir=$publishDir" "/DOutputDir=$OutputDir" $issScript
if ($LASTEXITCODE -ne 0) {
    throw "ISCC.exe failed with exit code $LASTEXITCODE."
}

$setupName = "Fosheptic-Setup-$cleanVersion.exe"
$setupPath = Join-Path $OutputDir $setupName
if (-not (Test-Path $setupPath)) {
    throw "Expected installer not produced: $setupPath"
}

$hash = (Get-FileHash -Path $setupPath -Algorithm SHA256).Hash.ToLowerInvariant()
$sumsPath = Join-Path $OutputDir "SHA256SUMS.txt"
Set-Content -Path $sumsPath -Value "$hash  $setupName" -Encoding ascii -NoNewline
Add-Content -Path $sumsPath -Value "`n" -Encoding ascii -NoNewline

$sizeMb = [Math]::Round((Get-Item $setupPath).Length / 1MB, 2)
Write-Host ""
Write-Host "Release installer ready:" -ForegroundColor Green
Write-Host "  SETUP:  $setupPath ($sizeMb MB)"
Write-Host "  SHA256: $hash"
Write-Host "  SUMS:   $sumsPath"
