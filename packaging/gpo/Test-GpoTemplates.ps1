#Requires -Version 5.1
<#
.SYNOPSIS
    Validate RdpCraft Group Policy ADMX and en-US ADML templates.
.DESCRIPTION
    Verifies XML well-formedness, Microsoft PolicyDefinitions namespace, Computer+User
    (class="Both") scope, exact registry key/value mapping for all 12 v1 policies, and
    100% string/presentation/element reference integrity between RdpCraft.admx and RdpCraft.adml.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$admxPath = Join-Path $PSScriptRoot "RdpCraft.admx"
$admlPath = Join-Path $PSScriptRoot "en-US\RdpCraft.adml"

[xml]$admx = Get-Content -Raw -LiteralPath $admxPath
[xml]$adml = Get-Content -Raw -LiteralPath $admlPath

$policyNs = "http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions"
if ($admx.DocumentElement.NamespaceURI -ne $policyNs) {
    throw "RdpCraft.admx namespace mismatch: $($admx.DocumentElement.NamespaceURI)"
}
if ($adml.DocumentElement.NamespaceURI -ne $policyNs) {
    throw "RdpCraft.adml namespace mismatch: $($adml.DocumentElement.NamespaceURI)"
}

$ns = New-Object System.Xml.XmlNamespaceManager($admx.NameTable)
$ns.AddNamespace("p", $policyNs)
$nsL = New-Object System.Xml.XmlNamespaceManager($adml.NameTable)
$nsL.AddNamespace("p", $policyNs)

$strings = @{}
foreach ($s in $adml.SelectNodes("//p:stringTable/p:string", $nsL)) {
    if ($strings.ContainsKey($s.id)) {
        throw "Duplicate ADML string id: $($s.id)"
    }
    $strings[$s.id] = $s.InnerText
}

$presentations = @{}
foreach ($pr in $adml.SelectNodes("//p:presentationTable/p:presentation", $nsL)) {
    if ($presentations.ContainsKey($pr.id)) {
        throw "Duplicate ADML presentation id: $($pr.id)"
    }
    $presentations[$pr.id] = $pr
}

$admxRaw = Get-Content -Raw -LiteralPath $admxPath
$strRefs = [regex]::Matches($admxRaw, '\$\(string\.([^)]+)\)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
$presRefs = [regex]::Matches($admxRaw, '\$\(presentation\.([^)]+)\)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique

$missingStrings = @($strRefs | Where-Object { -not $strings.ContainsKey($_) })
$unusedStrings = @($strings.Keys | Where-Object { $_ -notin $strRefs })
$missingPres = @($presRefs | Where-Object { -not $presentations.ContainsKey($_) })
$unusedPres = @($presentations.Keys | Where-Object { $_ -notin $presRefs })

if ($missingStrings.Count -gt 0) { throw "Missing ADML strings: $($missingStrings -join ', ')" }
if ($unusedStrings.Count -gt 0) { throw "Unused ADML strings: $($unusedStrings -join ', ')" }
if ($missingPres.Count -gt 0) { throw "Missing ADML presentations: $($missingPres -join ', ')" }
if ($unusedPres.Count -gt 0) { throw "Unused ADML presentations: $($unusedPres -join ', ')" }

$expectedValues = @(
    "RdpSignCertThumbprint",
    "AllowedSigningThumbprints",
    "RequireSignedRdp",
    "DisplayKeysOnly",
    "EnforcedRdpKeys",
    "DefaultTemplatePath",
    "WatchedDirectories",
    "TrayAutoStart",
    "DisableLiveWindowMove",
    "DisableAiPromptCopy",
    "AuditEventLogEnabled",
    "LogLevel",
    "DisableUpdateCheck",
    "UpdateFeedUrl",
    "DisableSelfUpdate"
)

$categories = @($admx.SelectNodes("//p:categories/p:category", $ns) | ForEach-Object { $_.name })
$supported = @($admx.SelectNodes("//p:supportedOn/p:definitions/p:definition", $ns) | ForEach-Object { $_.name })
$policies = $admx.SelectNodes("//p:policies/p:policy", $ns)
$foundValues = @()

foreach ($pol in $policies) {
    if ($pol.class -ne "Both") {
        throw "Policy '$($pol.name)' has class='$($pol.class)' (expected 'Both' for HKLM + HKCU)."
    }
    if ($pol.key -ne "Software\Policies\RdpCraft") {
        throw "Policy '$($pol.name)' has unexpected key '$($pol.key)'."
    }
    $catRef = $pol.SelectSingleNode("p:parentCategory", $ns).ref
    if ($catRef -notin $categories) {
        throw "Policy '$($pol.name)' references unknown category '$catRef'."
    }
    $supRef = $pol.SelectSingleNode("p:supportedOn", $ns).ref
    if ($supRef -notin $supported) {
        throw "Policy '$($pol.name)' references unknown supportedOn '$supRef'."
    }

    if ($pol.HasAttribute("valueName")) {
        $foundValues += $pol.GetAttribute("valueName")
    }

    $elemIds = @()
    foreach ($el in $pol.SelectNodes("p:elements/*", $ns)) {
        $foundValues += $el.GetAttribute("valueName")
        $elemIds += $el.GetAttribute("id")
    }

    if ($pol.HasAttribute("presentation")) {
        $presId = $pol.GetAttribute("presentation") -replace '^\$\(presentation\.([^)]+)\)$', '$1'
        $pr = $presentations[$presId]
        $refIds = @($pr.SelectNodes("*[@refId]") | ForEach-Object { $_.GetAttribute("refId") })
        foreach ($r in $refIds) {
            if ($r -notin $elemIds) {
                throw "Presentation '$presId' references unknown element id '$r' in policy '$($pol.name)'."
            }
        }
        foreach ($e in $elemIds) {
            if ($e -notin $refIds) {
                throw "Element id '$e' in policy '$($pol.name)' is missing from presentation '$presId'."
            }
        }
    }
}

$diff = @(Compare-Object ($expectedValues | Sort-Object) ($foundValues | Sort-Object))
if ($diff.Count -gt 0) {
    throw "Policy valueName set mismatch:`n$($diff | Out-String)"
}

Write-Host ("GPO ADMX/ADML validation passed: {0} policies (HKLM+HKCU), {1} strings, {2} presentations." -f $policies.Count, $strings.Count, $presentations.Count)
