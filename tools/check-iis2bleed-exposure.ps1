#requires -Version 4.0
#requires -RunAsAdministrator
<#
.SYNOPSIS
    Read-only exposure check for CVE-2026-145705 ("IIS2Bleed") on a Windows/IIS host.

.DESCRIPTION
    IIS2Bleed is an http.sys out-of-bounds read reachable only over HTTP/2 or HTTP/3. The
    web.config (machineKey) leak that turns it into RCE needs three IIS defaults plus one
    config item. This script reports, WITHOUT changing anything, whether this host meets them:

      1. HTTP/2 / HTTP/3 enablement (HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters).
      2. An 8.3 short name on web.config (via the file's ShortName), which the leak reads.
      3. An explicit machineKey validationKey in the same web.config.
      4. runAllManagedModulesForAllRequests (if "true", the author's web.config read is blocked).
      5. Whether any of the fixing KBs are installed.

    All facts are DERIVED from Equixly's write-up; the KBs and affected list are theirs - verify
    on MSRC: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705

.PARAMETER SiteRoots
    Web-root paths to inspect. If omitted, enumerates IIS site/app/vdir physical paths.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\check-iis2bleed-exposure.ps1

.NOTES
    Read-only. Written and reviewed statically but NOT executed in CI (no Windows runner).
    Checks local sections only. Inheritance, location overrides and effective IIS settings
    require separate review. Dry-run on a non-production host first.
#>

[CmdletBinding()]
param([string[]]$SiteRoots)

$ErrorActionPreference = 'SilentlyContinue'
function State([object]$v) { if ($null -eq $v) { 'ENABLED (default; not set)' } elseif ($v -eq 0) { 'disabled' } else { 'ENABLED' } }

Write-Host "IIS2Bleed (CVE-2026-145705) exposure check - READ ONLY" -ForegroundColor Cyan
Write-Host "Host: $env:COMPUTERNAME`n"

# --- 1. HTTP/2 and HTTP/3 ---------------------------------------------------------------
$hp = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
$h2tls = (Get-ItemProperty -Path $hp -Name EnableHttp2Tls).EnableHttp2Tls
$h2clr = (Get-ItemProperty -Path $hp -Name EnableHttp2Cleartext).EnableHttp2Cleartext
$h3    = (Get-ItemProperty -Path $hp -Name EnableHttp3).EnableHttp3
Write-Host "[1] HTTP/2 TLS:       $(State $h2tls)"
Write-Host "    HTTP/2 Cleartext: $(State $h2clr)"
Write-Host "    HTTP/3:           $(State $h3)"
$h2or3 = (($null -eq $h2tls -or $h2tls -ne 0) -or ($null -eq $h2clr -or $h2clr -ne 0) -or ($null -eq $h3 -or $h3 -ne 0))

# --- 2-4. web.config: short name, machineKey, runAllManagedModules ----------------------
if (-not $SiteRoots) {
    $SiteRoots = @()
    if (Get-Module -ListAvailable WebAdministration) {
        Import-Module WebAdministration
        $SiteRoots += (Get-Website             | ForEach-Object { $_.physicalPath })
        $SiteRoots += (Get-WebApplication      | ForEach-Object { $_.physicalPath })
        $SiteRoots += (Get-WebVirtualDirectory | ForEach-Object { $_.physicalPath })
        $SiteRoots = $SiteRoots | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) }
    }
    if (-not $SiteRoots) { $SiteRoots = @("$env:SystemDrive\inetpub\wwwroot") }
}
$fso = New-Object -ComObject Scripting.FileSystemObject
$cfgCount = 0
$unknownCount = 0
$matchesFound = @()
$seen = @{}
Write-Host "`n[2-4] web.config inspection:"
foreach ($r in ($SiteRoots | Select-Object -Unique)) {
    if (-not $r) { continue }
    $scanErrors = @()
    Get-ChildItem -LiteralPath $r -Recurse -Filter web.config -File -ErrorVariable scanErrors | ForEach-Object {
        $path = $_.FullName
        if ($seen.ContainsKey($path)) { return }
        $seen[$path] = $true
        $cfgCount++
        try {
            $sn = $fso.GetFile($path).ShortName
            if (-not $sn) { throw 'Short name unavailable' }
            $shortName = $sn -match '~\d'

            # Inspect local settings only. Never print key material or XML parse errors.
            $doc = New-Object System.Xml.XmlDocument
            $doc.XmlResolver = $null
            $stream = [IO.File]::OpenRead($path)
            try {
                # XmlReader prohibits DTDs by default.
                $reader = [System.Xml.XmlReader]::Create($stream)
                try { $doc.Load($reader) } finally { $reader.Dispose() }
            } finally { $stream.Dispose() }
            if ($doc.DocumentElement.Name -ne 'configuration') { throw 'Unexpected root' }
            $key = $doc.SelectSingleNode('/configuration/system.web/machineKey')
            $explicit = $false
            if ($null -ne $key) {
                if ($key.HasAttribute('configSource') -or $key.HasAttribute('configProtectionProvider')) {
                    throw 'Key stored externally or encrypted'
                }
                $validation = $key.GetAttribute('validationKey').Trim()
                $explicit = $validation.Length -gt 0 -and $validation -notmatch '^AutoGenerate\b'
            }
            $modules = $doc.SelectSingleNode('/configuration/system.webServer/modules')
            if ($modules -and ($modules.HasAttribute('configSource') -or $modules.HasAttribute('configProtectionProvider'))) { throw 'External modules' }
            $ramm = $modules -and $modules.GetAttribute('runAllManagedModulesForAllRequests').Trim() -in 'true','1'
            Write-Host "    ${path} | 8.3 short name=$shortName | explicit validationKey=$explicit | runAllManagedModulesForAllRequests=$ramm"
            if ($shortName -and $explicit -and -not $ramm) { $matchesFound += $path }
        } catch {
            $unknownCount++
            Write-Host "    Inconclusive (could not inspect local settings or short name): $path" -ForegroundColor Yellow
        }
    }
    if ($scanErrors) {
        $unknownCount++
        Write-Host "    Incomplete directory scan: $r" -ForegroundColor Yellow
    }
}
Write-Host "    web.config files examined: $cfgCount"
if ($unknownCount -or -not $cfgCount) {
    Write-Host "    Inspection incomplete. Unchecked configurations remain unknown." -ForegroundColor Yellow
}

# --- 5. Fixing KBs ----------------------------------------------------------------------
$kbs = 'KB5134635','KB5134633','KB5133464','KB5134640','KB5135566','KB5135659','KB5135564','KB5134642'
$hot = Get-HotFix | Where-Object { $kbs -contains $_.HotFixID }
Write-Host "`n[5] Fixing KBs installed (Equixly's list; verify the right one for your OS on MSRC):"
if ($hot) { $hot | Select-Object HotFixID, InstalledOn | Format-Table -AutoSize }
else { Write-Host "    (none of the listed KBs found via Get-HotFix - NOT conclusive; verify via MSRC)" -ForegroundColor Yellow }

# --- Verdict ----------------------------------------------------------------------------
Write-Host "`n==================== EXPOSURE ====================" -ForegroundColor Cyan
if (-not $h2or3) {
    Write-Host "HTTP/2 and HTTP/3 appear DISABLED - verify effective protocol settings." -ForegroundColor Green
} else {
    Write-Host "HTTP/2 or HTTP/3 appears enabled. Verify patch status and protocol availability." -ForegroundColor Yellow
    if ($matchesFound.Count) {
        Write-Host "Potential RCE-chain exposure based on local settings in:" -ForegroundColor Red
        foreach ($path in $matchesFound) { Write-Host "    $path" -ForegroundColor Red }
        Write-Host "Verify patch status and effective IIS settings. Rotate exposed keys." -ForegroundColor Red
    } elseif ($unknownCount -or -not $cfgCount) {
        Write-Host "RCE-chain assessment inconclusive. No confirmed local match." -ForegroundColor Yellow
    } else {
        Write-Host "No single inspected web.config met all local RCE-chain conditions." -ForegroundColor Yellow
    }
    Write-Host "Information disclosure may still be possible on unpatched hosts." -ForegroundColor Yellow
}
Write-Host "`nMitigations: see detections/CVE-2026-145705-IOCs.md. Patch is authoritative - MSRC:"
Write-Host "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705"
