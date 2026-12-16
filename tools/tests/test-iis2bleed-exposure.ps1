# Run with powershell -NoProfile -File tools/tests/test-iis2bleed-exposure.ps1
# Only the in-memory test copy skips elevation. All host dependencies are stubbed.
$ErrorActionPreference = 'Stop'
$source = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../check-iis2bleed-exposure.ps1')
$checker = [scriptblock]::Create(($source -replace '(?im)^#requires -RunAsAdministrator', ''))
function Get-HotFix {}
function Get-ItemProperty($Path, $Name) { [pscustomobject]@{ $Name = $protocol } }
function New-Object($TypeName, $ComObject) {
    if ($ComObject -eq 'Scripting.FileSystemObject') {
        $stub = [pscustomobject]@{}
        $stub | Add-Member ScriptMethod GetFile {
            param($path)
            $name = if ($path -match 'short-') { 'WEB~1.CON' } else { 'web.config' }
            [pscustomobject]@{ ShortName = $name }
        }
        return $stub
    }
    Microsoft.PowerShell.Utility\New-Object $TypeName
}

$root = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
function Fixture($name, $body) {
    $dir = [IO.Directory]::CreateDirectory((Join-Path $root $name))
    [IO.File]::WriteAllText((Join-Path $dir.FullName 'web.config'), "<configuration>$body</configuration>")
    $dir.FullName
}
function Check([string[]]$roots, $expected, $protocol = 1) {
    $output = (& $checker -SiteRoots $roots 6>&1 | Out-String)
    $verdict = ($output -split '=== EXPOSURE ===')[-1]
    if ($verdict -notmatch $expected -or $output -match 'SECRET') { throw "Failed: $expected" }
    if ($expected -notmatch 'Potential' -and $verdict -match 'Potential RCE') { throw 'False positive' }
    $verdict
}
try {
    $key = '<system.web><machineKey validationKey="SECRET" /></system.web>'
    $block = "<system.webServer><modules runAllManagedModulesForAllRequests='true'/></system.webServer>"
    $a = Fixture short-only ''
    $b = Fixture long-key $key
    $c = Fixture short-blocked ($key + $block)
    $d = Fixture short-match ($key + "<!-- AutoGenerate $block -->")
    $e = Fixture short-auto '<system.web><machineKey validationKey="AutoGenerate,IsolateApps"/></system.web>'
    $f = Fixture short-empty '<system.web><machineKey /></system.web>'
    $g = Fixture short-comment "<!-- $key -->"
    $bad = Fixture short-invalid '<broken>'
    $null = Check @($a,$b) 'No single'
    $null = Check @($c,$e,$f,$g) 'No single'
    foreach ($pair in @(@($c,$d), @($d,$c))) {
        $result = Check $pair 'Potential RCE'
        if ($result -notmatch 'short-match' -or $result -match 'short-blocked') { throw 'Wrong file' }
    }
    $other = Fixture short-second $key
    $both = Check @($d,$other,$bad) 'Potential RCE'
    if ($both -notmatch 'short-match' -or $both -notmatch 'short-second') { throw 'Missing match' }
    $empty = [IO.Directory]::CreateDirectory((Join-Path $root 'empty'))
    $null = Check @($empty.FullName) 'inconclusive'
    $null = Check @($bad) 'inconclusive'
    $null = Check @($d) 'DISABLED' 0
    'IIS2Bleed exposure tests passed'
} finally {
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
