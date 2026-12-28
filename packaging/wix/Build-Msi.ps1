#Requires -Version 5.1
<#
.SYNOPSIS
    Build the RdpCraft Windows Installer (.msi) via WiX Toolset (v5/v6/v7).
.DESCRIPTION
    Stages rdpcraft.exe, rdpcraft.com (from rdpcraft-shim.exe), rdpcraft_shell_ext.dll,
    and rdpcraft.ico, then invokes `wix build` to produce a single self-contained x64 MSI
    suitable for silent Active Directory GPO Software Installation (`msiexec /i RdpCraft.msi /qn`).
.EXAMPLE
    .\packaging\wix\Build-Msi.ps1
.EXAMPLE
    .\packaging\wix\Build-Msi.ps1 -Version 0.1.0 -OutFile dist\RdpCraft-0.1.0-x64.msi
#>
[CmdletBinding()]
param(
    [string]$BinDir = "",
    [string]$Version = "",
    [string]$OutFile = "",
    [switch]$AcceptWixEula
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if ([string]::IsNullOrWhiteSpace($BinDir)) {
    $BinDir = Join-Path $repoRoot "target\release"
}
$BinDir = (Resolve-Path $BinDir).Path

if ([string]::IsNullOrWhiteSpace($Version)) {
    $cargoToml = Get-Content -Raw (Join-Path $repoRoot "Cargo.toml")
    if ($cargoToml -match '(?m)^version\s*=\s*"([^"]+)"') {
        $Version = $Matches[1]
    } else {
        throw "Could not determine workspace version from Cargo.toml; pass -Version."
    }
}

# Normalize semver (strip leading 'v' and pre-release tags) to 3- or 4-part MSI version.
$msiVersion = ($Version -replace '^v', '') -replace '-.*$', ''
if ($msiVersion -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') {
    throw "Invalid MSI version '$msiVersion' (expected Major.Minor.Patch[.Build])."
}

if ([string]::IsNullOrWhiteSpace($OutFile)) {
    $distDir = Join-Path $repoRoot "target\msi"
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
    $OutFile = Join-Path $distDir "RdpCraft-$msiVersion-x64.msi"
} else {
    $outParent = Split-Path -Parent $OutFile
    if (-not [string]::IsNullOrWhiteSpace($outParent)) {
        New-Item -ItemType Directory -Force -Path $outParent | Out-Null
    }
    $OutFile = [System.IO.Path]::GetFullPath($OutFile)
}

$wixCmd = Get-Command wix.exe -ErrorAction SilentlyContinue
if (-not $wixCmd) {
    $wixCmd = Get-Command wix -ErrorAction SilentlyContinue
}
if (-not $wixCmd) {
    throw "WiX Toolset CLI (wix.exe) not found in PATH. Install with: dotnet tool install --global wix"
}

$exeSrc = Join-Path $BinDir "rdpcraft.exe"
$dllSrc = Join-Path $BinDir "rdpcraft_shell_ext.dll"
$comSrc = Join-Path $BinDir "rdpcraft.com"
if (-not (Test-Path -LiteralPath $comSrc)) {
    $comSrc = Join-Path $BinDir "rdpcraft-shim.exe"
}
$assetsDir = Join-Path $repoRoot "packaging\assets"
$icoSrc = Join-Path $assetsDir "rdpcraft.ico"

foreach ($required in @($exeSrc, $comSrc, $dllSrc, $icoSrc)) {
    if (-not (Test-Path -LiteralPath $required)) {
        throw "Required build artifact missing: $required (run 'cargo build --workspace --release' first)"
    }
}

$stageDir = Join-Path ([System.IO.Path]::GetTempPath()) ("rdpcraft-wix-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

try {
    Copy-Item -LiteralPath $exeSrc -Destination (Join-Path $stageDir "rdpcraft.exe")
    Copy-Item -LiteralPath $comSrc -Destination (Join-Path $stageDir "rdpcraft.com")
    Copy-Item -LiteralPath $dllSrc -Destination (Join-Path $stageDir "rdpcraft_shell_ext.dll")
    Copy-Item -LiteralPath $icoSrc -Destination (Join-Path $stageDir "rdpcraft.ico")

    $wixVerText = (& $wixCmd.Source --version 2>&1 | Out-String).Trim()
    Write-Host "Using WiX Toolset: $wixVerText"

    $argsList = [System.Collections.Generic.List[string]]::new()
    if ($wixVerText -match '^(\d+)\.' -and ([int]$Matches[1] -ge 7)) {
        # WiX v7+ requires explicit OSMF EULA acceptance (e.g., --acceptEula wix7).
        $argsList.Add("--acceptEula")
        $argsList.Add("wix$($Matches[1])")
    } elseif ($AcceptWixEula) {
        $argsList.Add("--acceptEula")
        $argsList.Add("wix7")
    }
    $argsList.Add("build")
    $argsList.Add("-arch")
    $argsList.Add("x64")
    $argsList.Add("-pdbtype")
    $argsList.Add("none")
    $argsList.Add("-d")
    $argsList.Add("Version=$msiVersion")
    $argsList.Add("-d")
    $argsList.Add("StageDir=$stageDir")
    $argsList.Add("-d")
    $argsList.Add("AssetsDir=$assetsDir")
    $argsList.Add("-out")
    $argsList.Add($OutFile)
    $argsList.Add((Join-Path $PSScriptRoot "RdpCraft.wxs"))

    & $wixCmd.Source @argsList
    if ($LASTEXITCODE -ne 0) {
        throw "wix build failed with exit code $LASTEXITCODE"
    }

    $msiInfo = Get-Item -LiteralPath $OutFile
    Write-Host ("Built MSI successfully: {0} ({1:N0} bytes)" -f $msiInfo.FullName, $msiInfo.Length)
} finally {
    Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
}
