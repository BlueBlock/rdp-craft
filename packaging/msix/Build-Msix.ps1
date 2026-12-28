#Requires -Version 5.1
<#
.SYNOPSIS
    Build a Full or Sparse MSIX package for RdpCraft using Windows SDK MakeAppx + SignTool.
.DESCRIPTION
    Supports two MSIX packaging modes from the shared AppxManifest.template.xml:
      - Full   : Self-contained MSIX bundling rdpcraft.exe, rdpcraft.com, rdpcraft_shell_ext.dll,
                 rdpcraft.ico, and Assets (for Microsoft Store, SignPath, or Intune
                 Add-AppxProvisionedPackage).
      - Sparse : Lightweight manifest + Assets sparse package (AllowExternalContent=true) for
                 BYOC / Enterprise ADCS / self-signed Win11 top-level context menu registration
                 paired with an MSI or portable install (-ExternalLocation).

    When -CertThumbprint, -PfxPath, or -SelfSign is provided, Publisher is automatically
    templated from the signing certificate's Subject DN to satisfy MSIX signature matching.
    Zero outbound network requests are made unless -TimestampUrl is explicitly provided.
.EXAMPLE
    .\packaging\msix\Build-Msix.ps1 -Mode Full
.EXAMPLE
    .\packaging\msix\Build-Msix.ps1 -Mode Full -CertThumbprint <SHA256_OR_SHA1>
.EXAMPLE
    .\packaging\msix\Build-Msix.ps1 -Mode Sparse -SelfSign
#>
[CmdletBinding()]
param(
    [ValidateSet("Full", "Sparse")]
    [string]$Mode = "Full",

    [string]$BinDir = "",
    [string]$Version = "",
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",
    [string]$Publisher = "",
    [string]$OutFile = "",

    [string]$CertThumbprint = "",
    [string]$PfxPath = "",
    [SecureString]$PfxPassword,
    [switch]$SelfSign,
    [string]$TimestampUrl = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Find-WindowsSdkTool {
    param([Parameter(Mandatory)][string]$ToolName)

    $fromPath = Get-Command $ToolName -ErrorAction SilentlyContinue
    if ($fromPath) {
        return $fromPath.Source
    }

    $kitsBin = "C:\Program Files (x86)\Windows Kits\10\bin"
    if (Test-Path -LiteralPath $kitsBin) {
        $verDirs = Get-ChildItem -LiteralPath $kitsBin -Directory |
            Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
            Sort-Object { [version]$_.Name } -Descending
        foreach ($dir in $verDirs) {
            $candidate = Join-Path $dir.FullName "x64\$ToolName"
            if (Test-Path -LiteralPath $candidate) {
                return $candidate
            }
        }
    }

    throw "Windows SDK tool '$ToolName' not found in PATH or '$kitsBin'. Install the Windows 10/11 SDK."
}

function ConvertTo-XmlEscaped {
    param([Parameter(Mandatory)][string]$Text)
    return [System.Security.SecurityElement]::Escape($Text)
}

function Resolve-SigningCertificate {
    param(
        [string]$Thumbprint,
        [string]$PfxFile,
        [SecureString]$PfxPass,
        [switch]$CreateSelfSigned
    )

    $signModes = 0
    if (-not [string]::IsNullOrWhiteSpace($Thumbprint)) { $signModes++ }
    if (-not [string]::IsNullOrWhiteSpace($PfxFile)) { $signModes++ }
    if ($CreateSelfSigned) { $signModes++ }
    if ($signModes -gt 1) {
        throw "Specify at most one signing option: -CertThumbprint, -PfxPath, or -SelfSign."
    }
    if ($signModes -eq 0) {
        return $null
    }

    if (-not [string]::IsNullOrWhiteSpace($Thumbprint)) {
        $clean = ($Thumbprint -replace '[\s:]', '').ToUpperInvariant()
        $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
            Where-Object {
                $_.HasPrivateKey -and (
                    $_.Thumbprint -eq $clean -or
                    (([BitConverter]::ToString($_.GetCertHash([System.Security.Cryptography.HashAlgorithmName]::SHA256)) -replace '-', '') -eq $clean)
                )
            } |
            Select-Object -First 1
        if (-not $cert) {
            throw "Signing certificate matching '$clean' with private key not found in CurrentUser\My or LocalMachine\My."
        }
        return [pscustomobject]@{
            Kind    = "Store"
            Subject = $cert.Subject
            Sha1    = $cert.Thumbprint
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($PfxFile)) {
        $resolvedPfx = (Resolve-Path -LiteralPath $PfxFile).Path
        $plainPass = ""
        if ($PfxPass) {
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPass)
            try { $plainPass = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        } elseif (-not [string]::IsNullOrWhiteSpace($env:MSIX_PFX_PASSWORD)) {
            $plainPass = $env:MSIX_PFX_PASSWORD
        }
        $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($resolvedPfx, $plainPass, $flags)
        try {
            $subj = $cert.Subject
        } finally {
            $cert.Dispose()
        }
        return [pscustomobject]@{
            Kind     = "Pfx"
            Subject  = $subj
            PfxPath  = $resolvedPfx
            Password = $plainPass
        }
    }

    # -SelfSign: reuse or create a local per-user Code Signing certificate
    $selfSubject = "CN=RdpCraft Local Shell Extension"
    $cert = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -eq $selfSubject -and $_.HasPrivateKey } |
        Sort-Object NotAfter -Descending |
        Select-Object -First 1
    if (-not $cert) {
        Write-Host "Creating local self-signed Code Signing certificate ($selfSubject) in CurrentUser\My..."
        $cert = New-SelfSignedCertificate `
            -Type Custom `
            -Subject $selfSubject `
            -KeyUsage DigitalSignature `
            -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}') `
            -CertStoreLocation Cert:\CurrentUser\My `
            -FriendlyName "RdpCraft Local Shell Signing"
    }
    return [pscustomobject]@{
        Kind    = "Store"
        Subject = $cert.Subject
        Sha1    = $cert.Thumbprint
    }
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$templatePath = Join-Path $PSScriptRoot "AppxManifest.template.xml"
$assetsDir = Join-Path $repoRoot "packaging\assets"

if ([string]::IsNullOrWhiteSpace($Version)) {
    $cargoToml = Get-Content -Raw (Join-Path $repoRoot "Cargo.toml")
    if ($cargoToml -match '(?m)^version\s*=\s*"([^"]+)"') {
        $Version = $Matches[1]
    } else {
        throw "Could not determine workspace version from Cargo.toml; pass -Version."
    }
}

# MSIX requires strictly 4-part version: Major.Minor.Build.Revision
$cleanVer = ($Version -replace '^v', '') -replace '-.*$', ''
$parts = $cleanVer.Split('.')
if ($parts.Count -eq 3) {
    $msixVersion = "$cleanVer.0"
} elseif ($parts.Count -eq 4) {
    $msixVersion = $cleanVer
} else {
    throw "Invalid version '$Version' (expected Major.Minor.Patch or Major.Minor.Patch.Revision)."
}

$signingInfo = Resolve-SigningCertificate `
    -Thumbprint $CertThumbprint `
    -PfxFile $PfxPath `
    -PfxPass $PfxPassword `
    -CreateSelfSigned:$SelfSign

if ($signingInfo) {
    if (-not [string]::IsNullOrWhiteSpace($Publisher) -and $Publisher -ne $signingInfo.Subject) {
        throw "Explicit -Publisher '$Publisher' does not match signing certificate Subject '$($signingInfo.Subject)'."
    }
    $Publisher = $signingInfo.Subject
} elseif ([string]::IsNullOrWhiteSpace($Publisher)) {
    $Publisher = "CN=BlueBlock"
}

if ([string]::IsNullOrWhiteSpace($OutFile)) {
    $distDir = Join-Path $repoRoot "target\msix"
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
    $suffix = if ($Mode -eq "Sparse") { "-sparse" } else { "" }
    $OutFile = Join-Path $distDir "RdpCraft-$cleanVer-$Arch$suffix.msix"
} else {
    $outParent = Split-Path -Parent $OutFile
    if (-not [string]::IsNullOrWhiteSpace($outParent)) {
        New-Item -ItemType Directory -Force -Path $outParent | Out-Null
    }
    $OutFile = [System.IO.Path]::GetFullPath($OutFile)
}

$makeAppx = Find-WindowsSdkTool -ToolName "makeappx.exe"
$signTool = if ($signingInfo) { Find-WindowsSdkTool -ToolName "signtool.exe" } else { $null }

$stageDir = Join-Path ([System.IO.Path]::GetTempPath()) ("rdpcraft-msix-" + [System.Guid]::NewGuid().ToString("N"))
$stageAssets = Join-Path $stageDir "Assets"
New-Item -ItemType Directory -Force -Path $stageAssets | Out-Null

try {
    # Render AppxManifest.xml
    $manifest = Get-Content -Raw -LiteralPath $templatePath
    $extTag = if ($Mode -eq "Sparse") {
        "<uap10:AllowExternalContent>true</uap10:AllowExternalContent>"
    } else {
        ""
    }
    $manifest = $manifest.Replace("{{PUBLISHER}}", (ConvertTo-XmlEscaped $Publisher))
    $manifest = $manifest.Replace("{{VERSION}}", $msixVersion)
    $manifest = $manifest.Replace("{{ARCH}}", $Arch)
    $manifest = $manifest.Replace("{{EXTERNAL_CONTENT_TAG}}", $extTag)
    if ($Mode -eq "Full") {
        # Full MSIX should appear in Windows Start Menu / All Apps (Sparse stays hidden to avoid duplicating MSI shortcut).
        $manifest = $manifest -replace '\s*AppListEntry="none"', ''
    }
    [System.IO.File]::WriteAllText((Join-Path $stageDir "AppxManifest.xml"), $manifest, [System.Text.UTF8Encoding]::new($false))

    # Copy required MSIX visual assets
    foreach ($png in @("StoreLogo.png", "Square44x44Logo.png", "Square150x150Logo.png")) {
        $src = Join-Path $assetsDir $png
        if (-not (Test-Path -LiteralPath $src)) {
            throw "Missing required MSIX asset: $src"
        }
        Copy-Item -LiteralPath $src -Destination (Join-Path $stageAssets $png)
    }

    if ($Mode -eq "Full") {
        if ([string]::IsNullOrWhiteSpace($BinDir)) {
            $BinDir = Join-Path $repoRoot "target\release"
        }
        $BinDir = (Resolve-Path -LiteralPath $BinDir).Path

        $exeSrc = Join-Path $BinDir "rdpcraft.exe"
        $dllSrc = Join-Path $BinDir "rdpcraft_shell_ext.dll"
        $comSrc = Join-Path $BinDir "rdpcraft.com"
        if (-not (Test-Path -LiteralPath $comSrc)) {
            $comSrc = Join-Path $BinDir "rdpcraft-shim.exe"
        }
        $icoSrc = Join-Path $assetsDir "rdpcraft.ico"

        foreach ($req in @($exeSrc, $comSrc, $dllSrc, $icoSrc)) {
            if (-not (Test-Path -LiteralPath $req)) {
                throw "Missing Full MSIX payload file: $req (run 'cargo build --workspace --release' first)"
            }
        }

        Copy-Item -LiteralPath $exeSrc -Destination (Join-Path $stageDir "rdpcraft.exe")
        Copy-Item -LiteralPath $comSrc -Destination (Join-Path $stageDir "rdpcraft.com")
        Copy-Item -LiteralPath $dllSrc -Destination (Join-Path $stageDir "rdpcraft_shell_ext.dll")
        Copy-Item -LiteralPath $icoSrc -Destination (Join-Path $stageDir "rdpcraft.ico")
    }

    $packArgs = [System.Collections.Generic.List[string]]::new()
    $packArgs.Add("pack")
    $packArgs.Add("/o")
    if ($Mode -eq "Sparse") {
        # Sparse packages reference external executables/DLLs supplied via -ExternalLocation at install time.
        $packArgs.Add("/nv")
    }
    $packArgs.Add("/d")
    $packArgs.Add($stageDir)
    $packArgs.Add("/p")
    $packArgs.Add($OutFile)

    Write-Host "Packing $Mode MSIX (Version=$msixVersion, Arch=$Arch, Publisher=$Publisher)..."
    & $makeAppx @packArgs
    if ($LASTEXITCODE -ne 0) {
        throw "makeappx.exe failed with exit code $LASTEXITCODE"
    }

    if ($signingInfo) {
        $signArgs = [System.Collections.Generic.List[string]]::new()
        $signArgs.Add("sign")
        $signArgs.Add("/fd")
        $signArgs.Add("SHA256")
        if ($signingInfo.Kind -eq "Store") {
            $signArgs.Add("/sha1")
            $signArgs.Add($signingInfo.Sha1)
        } else {
            $signArgs.Add("/f")
            $signArgs.Add($signingInfo.PfxPath)
            if (-not [string]::IsNullOrWhiteSpace($signingInfo.Password)) {
                $signArgs.Add("/p")
                $signArgs.Add($signingInfo.Password)
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($TimestampUrl)) {
            $signArgs.Add("/tr")
            $signArgs.Add($TimestampUrl)
            $signArgs.Add("/td")
            $signArgs.Add("SHA256")
        }
        $signArgs.Add($OutFile)

        Write-Host "Signing MSIX with signtool.exe (Subject=$($signingInfo.Subject))..."
        & $signTool @signArgs
        if ($LASTEXITCODE -ne 0) {
            throw "signtool.exe failed with exit code $LASTEXITCODE"
        }
        if ($SelfSign) {
            Write-Host "Note: Before installing a self-signed MSIX, ensure the certificate ($($signingInfo.Sha1)) is trusted in LocalMachine\TrustedPeople or LocalMachine\Root."
        }
    } else {
        Write-Host "Built unsigned $Mode MSIX (ready for Microsoft Store, SignPath, or BYOC signtool signing)."
    }

    $msixInfo = Get-Item -LiteralPath $OutFile
    Write-Host ("Built MSIX successfully: {0} ({1:N0} bytes)" -f $msixInfo.FullName, $msixInfo.Length)
} finally {
    Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
}
