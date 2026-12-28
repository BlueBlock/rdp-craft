#Requires -Version 5.1
<#
.SYNOPSIS
    Download, SHA-256 verify, and install RdpCraft from GitHub Releases.
.DESCRIPTION
    Works from either a normal (non-elevated) or Administrator PowerShell window on Windows 10/11:
      - Default (MSI): Verifies SHA256SUMS, then runs `msiexec /i ... /qn` if already elevated
        or `msiexec /i ... /qb` if non-elevated (automatically showing the native Windows UAC
        elevation prompt without needing to restart PowerShell as Administrator).
      - -Portable: Zero-elevation per-user install into %LOCALAPPDATA%\Programs\RdpCraft + User PATH
        + HKCU classic .rdp context menu.
      - Automatically registers the Windows 11 top-level RdpCraft context menu if Windows Developer
        Mode is enabled (using `rdpcraft shell-menu status --json` cleanly on PS 5.1 and PS 7).
.EXAMPLE
    .\packaging\Install-RdpCraft.ps1
.EXAMPLE
    .\packaging\Install-RdpCraft.ps1 -Portable
.EXAMPLE
    .\packaging\Install-RdpCraft.ps1 -Version v0.1.1
#>
[CmdletBinding()]
param(
    [string]$Version = "latest",
    [switch]$Portable,
    [switch]$SkipMenu,
    [switch]$SkipDoctor
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Ensure TLS 1.2+ on Windows PowerShell 5.1
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # Ignore on platforms where SecurityProtocol is managed by the OS
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-ExpectedSha256 {
    param(
        [Parameter(Mandatory)][string]$SumsPath,
        [Parameter(Mandatory)][string]$AssetName
    )
    $pattern = "\s+" + [regex]::Escape($AssetName) + "$"
    $line = Get-Content -LiteralPath $SumsPath | Where-Object { $_ -match $pattern } | Select-Object -First 1
    if (-not $line) {
        throw "Checksum entry for '$AssetName' not found in SHA256SUMS."
    }
    return (($line -split '\s+')[0]).ToLowerInvariant()
}

$apiUrl = if ($Version -eq "latest") {
    "https://api.github.com/repos/BlueBlock/rdp-craft/releases/latest"
} else {
    $tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
    "https://api.github.com/repos/BlueBlock/rdp-craft/releases/tags/$tag"
}

$tmp = Join-Path $env:TEMP ("rdpcraft-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

try {
    Write-Host "Querying GitHub Releases ($Version)..."
    $rel = Invoke-RestMethod -Uri $apiUrl -Headers @{
        "User-Agent" = "RdpCraft-Installer"
        "Accept"     = "application/vnd.github+json"
    }

    $sumsAsset = $rel.assets | Where-Object { $_.name -eq "SHA256SUMS" } | Select-Object -First 1
    if (-not $sumsAsset) {
        throw "Release $($rel.tag_name) is missing SHA256SUMS."
    }
    $sumsPath = Join-Path $tmp "SHA256SUMS"
    Invoke-WebRequest -Uri $sumsAsset.browser_download_url -OutFile $sumsPath -UseBasicParsing

    if ($Portable) {
        $zipAsset = $rel.assets | Where-Object { $_.name -like "RdpCraft-*-windows-x64-portable.zip" } | Select-Object -First 1
        if (-not $zipAsset) {
            throw "Release $($rel.tag_name) is missing portable ZIP asset."
        }
        $zipPath = Join-Path $tmp $zipAsset.name
        Write-Host "Downloading $($zipAsset.name) ($($rel.tag_name))..."
        Invoke-WebRequest -Uri $zipAsset.browser_download_url -OutFile $zipPath -UseBasicParsing

        $expected = Get-ExpectedSha256 -SumsPath $sumsPath -AssetName $zipAsset.name
        $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "SHA-256 mismatch for $($zipAsset.name)! Expected $expected, got $actual"
        }
        Write-Host "SHA-256 verified: $actual"

        $installDir = Join-Path $env:LOCALAPPDATA "Programs\RdpCraft"
        New-Item -ItemType Directory -Force -Path $installDir | Out-Null
        Expand-Archive -LiteralPath $zipPath -DestinationPath $installDir -Force

        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $entries = @($userPath -split ";" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($entries -notcontains $installDir) {
            [Environment]::SetEnvironmentVariable("Path", (($entries + $installDir) -join ";"), "User")
        }
        $env:PATH = "$installDir;$env:PATH"
        $cli = Join-Path $installDir "rdpcraft.com"

        if (-not $SkipMenu) {
            & $cli shell-menu install --mode classic --scope user
        }
    } else {
        $msiAsset = $rel.assets | Where-Object { $_.name -like "RdpCraft-*-x64.msi" } | Select-Object -First 1
        if (-not $msiAsset) {
            throw "Release $($rel.tag_name) is missing x64 MSI asset."
        }
        $msiPath = Join-Path $tmp $msiAsset.name
        Write-Host "Downloading $($msiAsset.name) ($($rel.tag_name))..."
        Invoke-WebRequest -Uri $msiAsset.browser_download_url -OutFile $msiPath -UseBasicParsing

        $expected = Get-ExpectedSha256 -SumsPath $sumsPath -AssetName $msiAsset.name
        $actual = (Get-FileHash -LiteralPath $msiPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "SHA-256 mismatch for $($msiAsset.name)! Expected $expected, got $actual"
        }
        Write-Host "SHA-256 verified: $actual"

        $isAdmin = Test-IsAdministrator
        if ($isAdmin) {
            Write-Host "Installing $($msiAsset.name) silently (elevated session)..."
            $msiArgs = @("/i", "`"$msiPath`"", "/qn", "/norestart")
        } else {
            Write-Host "Launching $($msiAsset.name) installer (approve the Windows UAC prompt to install to Program Files)..."
            $msiArgs = @("/i", "`"$msiPath`"", "/qb", "/norestart")
        }

        $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList $msiArgs -Wait -PassThru
        if ($proc.ExitCode -eq 1602) {
            throw "Installation was canceled at the UAC or installer prompt."
        }
        if ($proc.ExitCode -notin 0, 3010) {
            throw "msiexec.exe exited with code $($proc.ExitCode)."
        }

        $env:PATH = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User")
        $cli = "C:\Program Files\RdpCraft\rdpcraft.com"
    }

    if (-not $SkipMenu -and (Test-Path -LiteralPath $cli)) {
        $menuJson = (& $cli shell-menu status --json | Out-String)
        if (-not [string]::IsNullOrWhiteSpace($menuJson)) {
            $menuStatus = $menuJson | ConvertFrom-Json
            if ($menuStatus.developer_mode_enabled) {
                Write-Host "Windows Developer Mode detected — registering Win11 top-level RdpCraft context menu..."
                & $cli shell-menu install --mode sparse --dev-mode
            } else {
                Write-Host "Classic .rdp context menu is registered (enable Windows Developer Mode and run 'rdpcraft shell-menu install --mode sparse --dev-mode' for the Win11 top-level menu)."
            }
        }
    }

    if (-not $SkipDoctor -and (Test-Path -LiteralPath $cli)) {
        Write-Host ""
        & $cli doctor
        Write-Host ""
        & $cli displays
    }

    Write-Host "`nRdpCraft $($rel.tag_name) installed cleanly."
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
