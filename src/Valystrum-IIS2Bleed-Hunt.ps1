<#
    Valystrum IIS2Bleed Hunt
    Copyright (c) 2026 Valystrum and contributors. Licensed under the MIT License.

.SYNOPSIS
    Valystrum IIS2Bleed Hunt - read-only exposure check and hunt for CVE-2026-145705 ("IIS2Bleed") on a Windows IIS server.

.DESCRIPTION
    IIS2Bleed is an out-of-bounds read in HTTP.sys. An HTTP/2 or HTTP/3 request with two byte ranges makes HTTP.sys
    return memory next to a cached static file. On IIS that memory can hold files IIS caches before it refuses them:
    web.config requested by its 8.3 short name (WEB~1.CON, answered 404), split .config files and backups requested by
    their real name (404.7, 404.3). An explicit machineKey in a leaked file lets the attacker forge ViewState and run
    code as the application pool.

    Step 1 checks the Windows revision against Microsoft's fixed builds and for a pending restart. Step 2 checks whether
    HTTP/2 or HTTP/3 is enabled in HTTP.sys. Step 3 lists which config and backup files the published routes can reach
    and what kind of secret they hold. Step 4 hunts the IIS logs for a staging request followed by a range reply, and
    for other traces of the public tools. Step 5 looks for HTTP.sys crash bugchecks in the event log and crash dumps.
    Step 6 looks for signs that a leaked key was used: ViewState events, processes started by w3wp.exe and new web files.

    The script changes NOTHING on the system. Its only write is the CSV report. It never writes secret values.

.PARAMETER Since
    Start of the hunt window. Default 2026-11-21, the day the bug was first reported to Microsoft (the fix shipped
    2026-12-08). Five researchers found it independently, so a quiet leak before disclosure cannot be ruled out.

.PARAMETER OutDir
    Folder for the CSV report. Default: current folder.

.PARAMETER ExitCode
    Set the process exit code for RMM tools (run it with powershell.exe -File): 0 clean, 1 Medium indicators,
    2 High indicators (urgent, not proof of compromise), 3 no indicators but something could not be read,
    4 no indicators but exposed (unpatched with HTTP/2 or HTTP/3 on, or a leakable secret).

.EXAMPLE
    # Elevated 64-bit Windows PowerShell:
    Set-ExecutionPolicy -Scope Process Bypass -Force
    .\Valystrum-IIS2Bleed-Hunt.ps1
    .\Valystrum-IIS2Bleed-Hunt.ps1 -Since '2026-11-01' -OutDir C:\IR

.NOTES
    Product:   Valystrum IIS2Bleed Hunt
    Version:   1.0.1
    Copyright: (c) 2026 Valystrum and contributors
    License:   MIT (see LICENSE)
    Project:   valystrum-iis2bleed-hunt - contributions welcome, see CONTRIBUTING.md
    Sources:   Microsoft MSRC, Equixly / HWG Sababa (iis2bleed.com), Kudelski, Elastic and others. See docs/SOURCES.md.
    Severity: High = the published exploitation pattern or a strong post-exploitation artifact; investigate urgently
              (high-urgency, not proof). Medium = suspicious, needs review. Info = context.
    No vendor has published indicators (IPs, hashes) for IIS2Bleed. The log hunt needs the default IIS fields
    sc-status, sc-substatus and sc-win32-status, and a leak that already happened leaves little trace on disk.
#>
[CmdletBinding()]
param(
    [datetime]$Since = [datetime]'2026-11-21',
    [string]$OutDir = (Get-Location).Path,
    [switch]$ExitCode
)

$ErrorActionPreference = 'Continue'

# ----------------------------------------------------------------- prerequisites
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Warning 'Not running elevated: the Security log, some web.config files and some registry keys will be skipped. Re-run as Administrator.' }
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) { Write-Warning '32-bit PowerShell: System32 paths are redirected. Re-run in 64-bit PowerShell.' }

# ----------------------------------------------------------------- data and pure functions
# December 8, 2026 fix for CVE-2026-145705, from Microsoft's MSRC update guide (revision 1): lowest fixed Windows revision (UBR) per build.
# Server 2025 and Win11 24H2+ also have a hotpatch KB with a lower revision; the lower number is used.
# shortcut: a non-hotpatch machine whose revision lies between the hotpatch and the regular fixed revision passes; revisit if Microsoft documents such builds.
# No row (no fix listed): Server 2016 / Win10 1607, Server 2012 / 2012 R2, Win11 23H2 and older client releases.
function Get-FixedHttpSysRevision {
    param([int]$OsBuild, [bool]$IsServer)
    switch ($OsBuild) {
        17763 { 9623 }
        { $_ -in 19044, 19045 } { 7940 }
        20348 { 6016 }
        26100 { if ($IsServer) { 33917 } else { 10185 } }
        { $_ -in 26200, 26300 } { 10185 }
        28000 { 3779 }
    }
}
$FixKBs = @{
    17763 = 'KB5134640'
    19044 = 'KB5134642'; 19045 = 'KB5134642'
    20348 = 'KB5133464'
    26100 = 'KB5134635 or hotpatch KB5134633 (Server 2025); KB5135566 or hotpatch KB5135659 (Windows 11)'
    26200 = 'KB5135566 or hotpatch KB5135659'; 26300 = 'KB5135566 or hotpatch KB5135659'
    28000 = 'KB5135564'
}
# Findings that say the server is exposed (unpatched, HTTP/2 or HTTP/3 on, a leakable secret), not that it was attacked.
$ExposureChecks = 'Patch', 'HTTP/2 or HTTP/3 enabled', 'web.config leak route', 'Config or backup leak route'

# The researchers' workaround: all three HTTP.sys values explicitly 0 (then a restart). A missing value is the Windows default, which is not "off".
# shortcut: only a DWORD 0 counts; a string "0" (a value created without the DWORD type) is treated as not set, as no source says HTTP.sys reads strings.
function Test-ProtocolsDisabled($Reg) {
    @('EnableHttp2Tls', 'EnableHttp2Cleartext', 'EnableHttp3' | Where-Object { $Reg[$_] -is [int] -and $Reg[$_] -eq 0 }).Count -eq 3
}
# IIS binding sslFlags (numeric, or flag names as IIS may write them). 4 = DisableHTTP2, 16 = DisableQUIC (Microsoft IIS binding reference).
function ConvertTo-SslFlags([string]$Value) {
    $Value = "$Value".Trim()
    if (-not $Value) { return 0 }
    $n = 0
    if ([int]::TryParse($Value, [ref]$n)) { return $n }
    $map = @{ none = 0; sni = 1; centralcertstore = 2; disablehttp2 = 4; disableocspstp = 8; disablequic = 16; disabletls13 = 32; disablelegacytls = 64 }
    foreach ($name in $Value -split '[,\s]+') { if ($map.ContainsKey($name.ToLowerInvariant())) { $n = $n -bor $map[$name.ToLowerInvariant()] } }
    $n
}
# An 8.3 alias exists when Windows reports a short name that differs from the long name (e.g. WEB~1.CON for web.config).
function Test-ShortName([string]$Name, [string]$ShortName) {
    [bool]($ShortName -and $ShortName -ne $Name -and $ShortName -match '~\d')
}
# What a config file holds that the leak would expose, and whether it closes the web.config route itself.
# Only the kind of secret is returned, never its value.
function Get-WebConfigLeakInfo([string]$Text) {
    $src = if ($Text -match '<machineKey[^>]*\bconfigSource\s*=\s*"([^"]+)"') { $Matches[1] } else { $null }
    [pscustomobject]@{
        ExplicitKey  = $Text -match '<machineKey[^>]*\b(validationKey|decryptionKey)\s*=\s*"[0-9A-Fa-f]{16,}'
        KeySource    = $src
        ConnPassword = $Text -match '=\s*"[^"]*\b(password|pwd)\s*=\s*[^";\s]'   # any attribute: connectionString="..." and appSettings value="..."
        AllManaged   = $Text -match 'runAllManagedModulesForAllRequests\s*=\s*"true"'
        DenyTilde    = $Text -match '<add\s+sequence\s*=\s*"~"'
    }
}
# Files the published routes can leak (iis2bleed.com): web.config by its 8.3 name, split .config files and backups by their real name.
$LeakFileRx = '\.(?:config|bak|old|orig)$'
# Whether a published route reaches a file that holds a secret. $HasShort: $true, $false, or $null when the 8.3 name could not be read.
function Get-LeakRoute([string]$Name, [long]$Length, $HasShort, [string]$ShortName, [bool]$Closed) {
    $text, $open = if ($Length -gt 256KB) { 'it is larger than 256 KB, so the IIS file cache does not hold it', $false }
        elseif ($Name -ne 'web.config') { "it is reachable by its real name: IIS caches it, then answers $(if ($Name -match '\.config$') { '404.7' } else { '404.3' }); neither a ""~"" rule nor runAllManagedModulesForAllRequests closes that", $true }
        elseif ($Closed) { 'runAllManagedModulesForAllRequests="true" or a "~" deny rule closes its 8.3 route', $false }
        elseif ($null -eq $HasShort) { 'its 8.3 name could not be read, so the route is taken as open', $true }
        elseif (-not $HasShort) { 'it has no 8.3 short name, so the published route does not reach it (other cached files can still leak)', $false }
        else { "its 8.3 name $ShortName exists and nothing closes the route", $true }
    [pscustomobject]@{ Text = $text; Open = $open }
}
# Files steps 3 and 6 look at, under one folder. Only these are kept (a web root can hold millions of uploads), and folder links
# (junctions, symlinks) are not followed: Windows PowerShell 5.1 would follow them, also into a loop.
$WebFileExt = '.aspx', '.ashx', '.asmx', '.asax', '.ascx', '.config', '.dll', '.cshtml'
function Get-WebFile([string]$Dir) {
    foreach ($i in Get-ChildItem -LiteralPath $Dir -Force -ErrorAction SilentlyContinue) {
        if ($i.PSIsContainer) { if (-not ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { Get-WebFile $i.FullName } }
        elseif ($i.Extension -in $WebFileExt -or $i.Name -match $LeakFileRx) { $i }
    }
}
# Range value with the trigger shape: two open-ended ranges, the first starting after the second (Elastic hunt; the public scanners send
# bytes=<size>-,<n>-). The two-range lookalike bytes=0-64,1000000000-1000000064 that Lupovis sees from scanners is not this shape.
function Test-OverreadRange([string]$Range) {
    if ("$Range" -notmatch 'bytes=(\d{1,18})-[,\s+]+(\d{1,18})-') { return $false }
    $first = [decimal]$Matches[1]; $second = [decimal]$Matches[2]
    ($first -gt $second) -and ($second -gt 0)
}
# Bugchecks on the HTTP.sys crash path (iis2bleed.com): 0x3B SYSTEM_SERVICE_EXCEPTION and 0x12E INVALID_MDL_RANGE. Both also have unrelated causes.
# Matches the first hex code of the event 1001 message ("... The bugcheck was: 0x0000003b (params)"), in 32- or 64-bit width, not a parameter.
$BugcheckRx = '^[^(]*\b0x0*(3b|12e)\b'
# Bugcheck code in the header of a 64-bit kernel dump: "PAGE" "DU64", code at offset 0x38 (the benyoungnz YARA rule reads the same field).
function Get-DumpBugcheck([byte[]]$Header) {
    if (-not $Header -or $Header.Count -lt 0x3C) { return $null }
    if ([Text.Encoding]::ASCII.GetString($Header, 0, 8) -ne 'PAGEDU64') { return $null }
    [BitConverter]::ToUInt32($Header, 0x38)
}

# Staging requests (iis2bleed.com): before the over-read the attacker makes IIS cache a protected file. Either its 8.3 short name answered
# 404 (WEB~1.CON; Elastic: *~?.* / *~??.*; ionsec also counts 405), or a split config or backup by its real name answered 404.7 / 404.3.
$ShortNameRx = '(?:~|%7e)\d+(?:\.|/|$)'
# Protected short names: config, backup and page-source files (.CON = .config, .ASP = .aspx, .ASA = .asax, .ASC = .ascx, .MAS = .master).
$ProtectedShortRx = '(?:~|%7e)\d+\.(?:con(?:fig)?|bak|old|asp|asa|asc|mas|cs|vb)(?![a-z0-9])'
$RealNameStageRx = '\.(?:config|bak|old|orig)$'
# Static file types the public tools use as the over-read vehicle (favicon.ico, logo.png, iisstart.png, robots.txt; 4 KB to 256 KB).
$VehicleExt = 'png|gif|jpe?g|ico|svg|webp|bmp|css|js|txt|html?|xml|json|woff2?|ttf|eot|map'
# Line-level prefilter for Select-String (IIS writes cs-uri-stem before sc-status): staging requests, Win32 status 998 (ERROR_NOACCESS),
# a logged Range value, and 206 responses for vehicle-type files.
$LogPrefilter = '(?:~|%7e)\d+(?:[./\s]|$)|\.(?:config|bak|old|orig)\s|\s998(?:\s|$)|bytes=\d+-|\.(?:' + $VehicleExt + ')\s.*\s206(?:\s|$)'
# A private c-ip is usually a reverse proxy or load balancer: every client then shares it.
function Test-PrivateIp([string]$Ip) {
    $Ip -match '^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|169\.254\.|::1$|f[cd][0-9a-f]{2}:|fe80:)'
}

# Event 1316 (WebEventCode 4009, AuditInvalidViewStateFailure). Mandiant reads "Viewstate was invalid" as: the key matched and the payload
# was deserialized; "failed integrity check" as: a wrong key. Elastic also saw "was invalid" with an old key, so neither proves a payload ran.
# Markers in the decoded PersistedState (zeroed.tech, Huntress, Kudelski, Mandiant, Unit 42): gadget types, a command line, an embedded
# assembly. An encrypted ViewState (usual with an explicit decryptionKey) shows no markers until it is decrypted with the key.
# Strong markers (a gadget type, an embedded program) do not occur in page state. Command words can: unencrypted ViewState holds page text.
$ViewStateStrongRx = 'TextFormattingRunProperties|ActivitySurrogateSelector|This program cannot be run in DOS mode'
$ViewStateMarkerRx = $ViewStateStrongRx + '|cmd(?:\.exe)?\s*/c|powershell'
function Get-ViewStateInfo([string]$Message) {
    $state = if ($Message -match 'PersistedState:\s*(\S+)') { $Matches[1] } else { '' }
    $markers = @()
    if ($state) {
        $b64 = $state.Replace('%2B', '+').Replace('%2F', '/').Replace('%3D', '=')
        $b64 = $b64.PadRight($b64.Length + (4 - $b64.Length % 4) % 4, '=')
        try {
            $bytes = [Convert]::FromBase64String($b64)
            $text = [Text.Encoding]::GetEncoding(28591).GetString($bytes) + [Text.Encoding]::Unicode.GetString($bytes)
            $markers = @([regex]::Matches($text, $ViewStateMarkerRx, 'IgnoreCase') | ForEach-Object { $_.Value } | Sort-Object -Unique)
        } catch { $markers = @() }
    }
    [pscustomobject]@{
        Reason      = if ($Message -match 'Reason:\s*([^\r\n]+)') { $Matches[1].Trim() } else { '' }
        ClientIp    = if ($Message -match '(?:Client IP|User host address):\s*(\S+)') { $Matches[1] } else { '' }
        Path        = if ($Message -match 'Request path:\s*(\S+)') { $Matches[1] } else { '' }   # not "Application Virtual Path:", which comes first
        StateLength = $state.Length
        Markers     = $markers
        Strong      = [bool](@($markers) -match $ViewStateStrongRx)
    }
}
# Command lines and log text can carry credentials (sqlcmd -P x, password="x", net user name x, mysql -px): the report keeps the kind, never the value.
function Hide-Secret([string]$Text) {
    $v = "(?:`"[^`"]*`"|'[^']*'|[^;\s`"']+)"   # a quoted or a bare value
    $t = $Text -replace ('(?i)\b(password|passwd|pwd)(\s*[=:]\s*)' + $v), '$1$2<redacted>'
    $t = $t -replace ('(?i)(\s[-/](?:password|passwd|pass|pwd)[\s:=]+)' + $v), '$1<redacted>'
    $t = $t -creplace ('(\s-P\s+)' + $v), '$1<redacted>'
    $t = $t -creplace '((?i:\bmysql\w*(?:\.exe)?)\b.*?\s-p)\S+', '$1<redacted>'
    $t -replace ('(?i)(\bnet1?(?:\.exe)?\s+user\s+(?:/\S+\s+)*[^\s/]+\s+(?:/\S+\s+)*)(?!/)' + $v), '$1<redacted>'
}

# Evidence category when a call site does not set -EvidenceType. The explicit property on a call overrides this; this is only the fallback.
function Get-DefaultEvidenceType([string]$Check, [string]$Severity) {
    if ($Check -in $ExposureChecks) { return 'Exposure' }
    if ($Check -match 'audit|scanned|not present|logging|setting|binding|Coverage|IIS config') { return 'Context' }
    if ($Check -match 'IIS log|bugcheck') { return 'ExploitationAttempt' }
    if ($Check -match 'web file') { return 'PotentialExecutionArtifact' }
    if ($Severity -eq 'Info') { return 'Context' }
    return 'PostExploitationActivity'
}
# A row is exposure if its own EvidenceType says so (explicit property), else by the check-name list (older rows and test fixtures).
function Test-ExposureRow($Row) {
    ($Row.PSObject.Properties['EvidenceType'] -and $Row.EvidenceType -eq 'Exposure') -or ($Row.Check -in $ExposureChecks)
}
function Get-FindingCounts($Rows) {
    [pscustomobject]@{
        High     = @($Rows | Where-Object { -not (Test-ExposureRow $_) -and $_.Severity -eq 'High' }).Count
        Medium   = @($Rows | Where-Object { -not (Test-ExposureRow $_) -and $_.Severity -eq 'Medium' }).Count
        Exposure = @($Rows | Where-Object { (Test-ExposureRow $_) -and $_.Severity -ne 'Info' }).Count
    }
}
# Excel runs a cell that starts with = + - or @ as a formula, and Detail can hold attacker-controlled log text.
function Get-SafeCsvText([string]$Text) { if ($Text -match '^\s*[=+\-@]') { "'" + $Text } else { $Text } }
# Exit code for -ExitCode. Order matters: an indicator outranks exposure, exposure outranks a coverage gap.
function Get-HuntExitCode($Counts, [bool]$HasGaps) {
    if ($Counts.High) { 2 } elseif ($Counts.Medium) { 1 } elseif ($Counts.Exposure) { 4 } elseif ($HasGaps) { 3 } else { 0 }
}

# ----------------------------------------------------------------- IIS W3C log reading
# Field by name from the current #Fields: map. Missing columns and "-" placeholders become ''.
function Get-W3CValue($Fields, $Tokens, [string]$Name) {
    if ($Fields.ContainsKey($Name)) {
        $i = $Fields[$Name]
        if ($i -lt $Tokens.Count) { $x = $Tokens[$i]; if ($x -eq '-') { return '' } else { return $x } }
    }
    ''
}
function ConvertTo-W3CTimestamp([string]$Date, [string]$Time) {
    if (-not $Date -or -not $Time) { return $null }
    $ts = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    if ([datetime]::TryParse(($Date + 'T' + $Time + 'Z'), [cultureinfo]::InvariantCulture, $styles, [ref]$ts)) { return $ts }
    $null
}
# Lines of each log that match $Pattern, mapped by that file's own #Fields: line (field order and optional columns do not matter).
# Select-String keeps large logs fast: only matching lines are parsed. $SeenFields collects every field name seen (coverage report).
function Select-W3CRecord([string[]]$Files, [string]$Pattern, [datetime]$SinceUtc, [hashtable]$SeenFields) {
    foreach ($file in $Files) {
        $fields = $null
        foreach ($m in Select-String -LiteralPath $file -Pattern "^#Fields:|$Pattern" -ErrorAction SilentlyContinue) {
            $line = $m.Line
            if ($line.StartsWith('#Fields:')) {
                $names = $line.Substring(8).Trim() -split '\s+'
                $fields = @{}; for ($i = 0; $i -lt $names.Count; $i++) { $fields[$names[$i]] = $i; if ($null -ne $SeenFields) { $SeenFields[$names[$i]] = $true } }
                continue
            }
            if (-not $fields -or $line.StartsWith('#')) { continue }   # data before any #Fields: cannot be mapped by name
            $v = $line -split '\s+'
            $ts = ConvertTo-W3CTimestamp (Get-W3CValue $fields $v 'date') (Get-W3CValue $fields $v 'time')
            if ($ts -and $ts -lt $SinceUtc) { continue }
            $range = Get-W3CValue $fields $v 'Range'; if (-not $range) { $range = Get-W3CValue $fields $v 'cs(Range)' }
            $cip = Get-W3CValue $fields $v 'c-ip'
            $xff = Get-W3CValue $fields $v 'X-Forwarded-For'; if (-not $xff) { $xff = Get-W3CValue $fields $v 'cs(X-Forwarded-For)' }
            # Behind a proxy (private c-ip) the last X-Forwarded-For address is the one the proxy added; earlier ones, and the whole header
            # from a public c-ip, are only the client's claim.
            $client = if ($xff -and (Test-PrivateIp $cip)) { ($xff -split ',')[-1].Trim('+', ' ') } else { $cip }
            [pscustomobject]@{
                TimestampUtc = $ts
                SiteId       = Get-W3CValue $fields $v 's-sitename'
                ClientIp     = $client
                Method       = Get-W3CValue $fields $v 'cs-method'
                UriStem      = Get-W3CValue $fields $v 'cs-uri-stem'
                Status       = Get-W3CValue $fields $v 'sc-status'
                SubStatus    = Get-W3CValue $fields $v 'sc-substatus'
                Win32        = Get-W3CValue $fields $v 'sc-win32-status'
                BytesSent    = Get-W3CValue $fields $v 'sc-bytes'
                Range        = $range
                File         = $file
                Where        = "$(Split-Path -Leaf $file):$($m.LineNumber)"
            }
        }
    }
}
function Format-LogRecord($r) {
    $st = if ($r.SubStatus) { "$($r.Status).$($r.SubStatus)" } else { $r.Status }
    "{0:yyyy-MM-dd HH:mm:ss}Z {1} {2} {3} -> {4} win32 {5}{6} ({7})" -f $r.TimestampUtc, $r.ClientIp, $r.Method, $r.UriStem, $st, $(if ($r.Win32) { $r.Win32 } else { '?' }), $(if ($r.BytesSent) { ", $($r.BytesSent) bytes" }), $r.Where
}
function Group-ByClient($Records) {
    $h = @{}
    foreach ($r in $Records) {
        if (-not $r.ClientIp) { continue }
        if (-not $h.ContainsKey($r.ClientIp)) { $h[$r.ClientIp] = New-Object System.Collections.Generic.List[object] }
        $h[$r.ClientIp].Add($r)
    }
    $h
}
function Test-StagingRequest($r) {
    [bool]$r.ClientIp -and $r.Status -in '404', '405' -and (($r.UriStem -match $ShortNameRx) -or ($r.UriStem -match $RealNameStageRx -and $r.SubStatus -in '3', '7'))
}
# A staging request that can have put the file in the cache: the name exists (Win32 0, or the field is not logged) and no "~" rule refused it (404.5).
# IIS refuses a .config name whether or not the file exists, so a real-name request does not count when $SizeOf says the file is not there (-1).
function Test-CachingStage($r, [scriptblock]$SizeOf) {
    if ($r.Win32 -notin '0', '' -or $r.SubStatus -eq '5') { return $false }
    if ($SizeOf -and $r.UriStem -notmatch $ShortNameRx) { return (& $SizeOf $r) -ne -1 }
    $true
}
# URL prefix -> physical folder for every application and virtual directory of every site (from applicationHost.config), longest prefix first.
function Get-IisSiteMap($Cfg) {
    $map = @{}
    if (-not $Cfg) { return $map }
    foreach ($s in $Cfg.SelectNodes('//sites/site')) {
        $list = foreach ($app in $s.SelectNodes('application')) {
            foreach ($vd in $app.SelectNodes('virtualDirectory')) {
                if (-not $vd.physicalPath) { continue }
                [pscustomobject]@{ Prefix = ("$($app.path)".TrimEnd('/') + '/' + "$($vd.path)".Trim('/')).TrimEnd('/'); Path = [Environment]::ExpandEnvironmentVariables($vd.physicalPath) }
            }
        }
        $map[[string]$s.id] = @($list | Sort-Object { $_.Prefix.Length } -Descending)
    }
    $map
}
# Physical file behind a logged request (site from s-sitename or the W3SVC<id> log folder). Never resolves "..", ":", backslashes or wildcards.
function Resolve-LogUriPath($SiteMap, $r) {
    $id = if ("$($r.SiteId)" -match '(\d+)$') { $Matches[1] } elseif ("$($r.File)" -match '\\W3SVC(\d+)\\') { $Matches[1] } else { $null }
    if (-not $id -or -not $SiteMap.ContainsKey($id)) { return $null }
    try { $u = [uri]::UnescapeDataString("$($r.UriStem)") } catch { return $null }
    if ($u -match '\.\.|[<>"|*?:\\]' -or -not $u.StartsWith('/')) { return $null }
    foreach ($e in $SiteMap[$id]) {
        if ($u -eq $e.Prefix -or $u.StartsWith($e.Prefix + '/', [StringComparison]::OrdinalIgnoreCase)) {
            return [IO.Path]::Combine($e.Path, ($u.Substring($e.Prefix.Length).TrimStart('/') -replace '/', '\'))
        }
    }
    $null
}
# A 206 larger than the file it names: bytes beyond the file were sent (the extra part is as long as the file, Equixly; the HoneyLabs lab
# saw a body larger than the file). shortcut: 4 KB of slack for headers and part boundaries; an over-read on a file under 4 KB can stay below it.
function Test-Oversize($r, [scriptblock]$SizeOf) {
    if (-not $SizeOf -or $r.Status -ne '206') { return $false }
    $sent = 0L
    if (-not [long]::TryParse([string]$r.BytesSent, [ref]$sent)) { return $false }
    $size = & $SizeOf $r
    ($null -ne $size) -and ($size -ge 0) -and ($sent -gt ([long]$size + 4096))
}

# The IIS2Bleed log hunt. Returns finding rows (Check, Severity, Detail, EvidenceType, Confidence); the caller reports them.
# $SizeOf (optional) returns the size on disk of the file a record names, -1 when the path resolves but no file is there, $null when unknown.
# 1) A staging request that can have cached a protected file, then a range reply to the same client within $WindowSeconds (iis2bleed.com,
#    Kudelski, Elastic, HoneyLabs). The reply must come after the staging request. Confidence High when the reply has Win32 status 998,
#    is larger than the file, or follows within 30 s (Elastic); Moderate otherwise. From a private c-ip (a proxy?) without such a marker:
#    Medium with Low confidence. A later POST to an .aspx page is reported with it (the forged-ViewState step is one unauthenticated POST).
# 2) A protected short name without a range reply: Medium. Other staging requests: Info (8.3 scanners).
# 3) Without a correlated staging request: a reply with Win32 status 998 (Elastic, one vendor), a 206 larger than the file, four or more
#    206 responses for one vehicle-type file within 60 s (the tools sweep several ranges): Medium. A 200 with Win32 998 counts in the
#    first of these only: one community lab saw malformed range replies logged as 200, which is not enough to correlate on.
#    A logged Range value with the trigger shape: High. (A tool user agent is not checked: no first-hand vendor list, see SOURCES.md.)
function Find-Iis2BleedLogHit {
    param([string[]]$Files, [datetime]$SinceUtc, [hashtable]$SeenFields, [scriptblock]$SizeOf, [int]$WindowSeconds = 600, [int]$MaxRows = 10, [int]$MaxClients = 250)
    $rows = New-Object System.Collections.Generic.List[object]
    $pass1 = @(Select-W3CRecord $Files $LogPrefilter $SinceUtc $SeenFields)
    $stageBy = Group-ByClient @($pass1 | Where-Object { Test-StagingRequest $_ })
    # Second pass, only for clients whose staging request can have cached a file, and only their range replies and POSTs.
    # shortcut: at most $MaxClients clients (protected short names first) so the address regex stays small; the rest are reported uncorrelated.
    $cand = @($stageBy.Keys | Where-Object { @($stageBy[$_] | Where-Object { Test-CachingStage $_ $SizeOf }).Count } |
        Sort-Object { @($stageBy[$_] | Where-Object { $_.UriStem -match $ProtectedShortRx }).Count } -Descending)
    $ips = @($cand | Select-Object -First $MaxClients)
    if ($cand.Count -gt $MaxClients) { $rows.Add([pscustomobject]@{ Check = 'IIS log coverage'; Severity = 'Info'; EvidenceType = 'CoverageGap'; Confidence = 'Low'; Detail = "$($cand.Count) clients sent staging requests; only $MaxClients were checked for a following range reply." }) }
    $restBy = @{}
    if ($ips.Count) {
        $want = @{}; foreach ($ip in $ips) { $want[$ip] = $true }
        # the lookahead rejects most lines before the address alternation runs
        $rx = '^(?=.*\s(?:206|POST)(?:\s|$)).*?(?<![\w.:])(?:' + (($ips | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?![\w.:])'
        $restBy = Group-ByClient @(Select-W3CRecord $Files $rx $SinceUtc $null | Where-Object { $want.ContainsKey($_.ClientIp) -and (($_.Status -eq '206') -or ($_.Method -eq 'POST' -and $_.UriStem -match '\.aspx$')) })
    }
    $correlated = @{}; $probes = New-Object System.Collections.Generic.List[string]; $otherStage = 0
    foreach ($ip in $stageBy.Keys) {
        $s = @($stageBy[$ip] | Where-Object { $_.TimestampUtc -and (Test-CachingStage $_ $SizeOf) } | Sort-Object TimestampUtc)
        $rest = @(if ($restBy.ContainsKey($ip)) { $restBy[$ip] | Where-Object TimestampUtc | Sort-Object TimestampUtc })
        $p = @($rest | Where-Object { $_.Status -eq '206' })
        $best = $null; $i = -1
        foreach ($b in $p) {
            # latest caching staging request at or before this reply (sorted sweep, linear); a reply before every staging request does not count
            while ($i + 1 -lt $s.Count -and $s[$i + 1].TimestampUtc -le $b.TimestampUtc) { $i++ }
            if ($i -lt 0) { continue }
            $gap = ($b.TimestampUtc - $s[$i].TimestampUtc).TotalSeconds
            if ($gap -gt $WindowSeconds) { continue }
            $mark = $b.Win32 -eq '998'   # prefer a reply with the over-read marker, then the shortest gap
            if ($null -eq $best -or ($mark -and -not $best.Marker) -or ($mark -eq $best.Marker -and $gap -lt $best.Gap)) { $best = [pscustomobject]@{ Stage = $s[$i]; Reply = $b; Gap = $gap; Marker = $mark } }
        }
        if ($best) {
            $correlated[$ip] = $true
            $over = @($p | Where-Object { Test-Oversize $_ $SizeOf })
            $t = $best.Reply.TimestampUtc
            $posts = @($rest | Where-Object { $_.Method -eq 'POST' -and $_.TimestampUtc -ge $t -and ($_.TimestampUtc - $t).TotalSeconds -le $WindowSeconds })
            $proxy = Test-PrivateIp $ip
            $sev = if ($proxy -and -not $best.Marker -and -not $over.Count) { 'Medium' } else { 'High' }
            $conf = if ($best.Marker -or $over.Count) { 'High' } elseif ($proxy) { 'Low' } elseif ($best.Gap -le 30) { 'High' } else { 'Moderate' }
            $extra = @()
            if ($over.Count) { $extra += "$($over.Count) of its 206 responses were larger than the file on disk, first [$(Format-LogRecord $over[0])]" }
            if ($posts.Count) { $extra += "it then sent $($posts.Count) POST(s) to .aspx pages, first [$(Format-LogRecord $posts[0])]: the forged-ViewState step is one such POST, see step 6" }
            if ($proxy) { $extra += 'c-ip is a private address (a proxy or load balancer?), so these requests may come from different clients: log X-Forwarded-For' }
            $rows.Add([pscustomobject]@{ Check = 'IIS log: staging request then range reply (IIS2Bleed pattern)'; Severity = $sev; EvidenceType = 'ExploitationAttempt'; Confidence = $conf
                Detail = "Client $ip asked for a protected file that IIS caches before refusing it, then got a range reply $([math]::Round($best.Gap)) s later: [$(Format-LogRecord $best.Stage)] then [$(Format-LogRecord $best.Reply)]. Staging requests: $($stageBy[$ip].Count), range replies: $($p.Count)$(if ($extra) { '; ' + ($extra -join '; ') }). This matches the published leak sequence; it does not show which bytes were returned." })
        } elseif (@($stageBy[$ip] | Where-Object { $_.UriStem -match $ProtectedShortRx }).Count) {
            $first = @($stageBy[$ip] | Where-Object { $_.UriStem -match $ProtectedShortRx })[0]
            $probes.Add("Client $ip, $($stageBy[$ip].Count) staging request(s), first protected short name: [$(Format-LogRecord $first)]")
        } else { $otherStage += $stageBy[$ip].Count }
    }
    foreach ($d in @($probes | Select-Object -First $MaxRows)) {
        $rows.Add([pscustomobject]@{ Check = 'IIS log: 8.3 short name of a protected file requested'; Severity = 'Medium'; EvidenceType = 'ExploitationAttempt'; Confidence = 'Moderate'
            Detail = "$d. No range reply to this client within $WindowSeconds s. Win32 status 0 means the short name exists, 2 a guess; 404.5 means a ""~"" rule refused it. 8.3 scanners also send these." })
    }
    if ($probes.Count -gt $MaxRows) { $rows.Add([pscustomobject]@{ Check = 'IIS log: 8.3 short name of a protected file requested'; Severity = 'Medium'; EvidenceType = 'ExploitationAttempt'; Confidence = 'Moderate'; Detail = "$($probes.Count - $MaxRows) more client(s) not listed." }) }
    if ($otherStage) {
        $rows.Add([pscustomobject]@{ Check = 'IIS log: 8.3 short-name or config requests'; Severity = 'Info'; EvidenceType = 'Context'; Confidence = 'Low'
            Detail = "$otherStage other short-name or config/backup request(s) answered 404 without a range reply to the same client (scanners do this)." })
    }
    $loose = @($pass1 | Where-Object { -not $correlated.ContainsKey($_.ClientIp) })
    foreach ($g in @($loose | Where-Object { $_.Win32 -eq '998' -and $_.Status -in '200', '206' } | Group-Object ClientIp | Select-Object -First $MaxRows)) {
        $rows.Add([pscustomobject]@{ Check = 'IIS log: reply with Win32 status 998'; Severity = 'Medium'; EvidenceType = 'ExploitationAttempt'; Confidence = 'Low'
            Detail = "Client $($g.Name): $($g.Count) reply(s) with Win32 status 998 (ERROR_NOACCESS), first [$(Format-LogRecord $g.Group[0])]. Elastic uses a 206 with this status as the over-read side of its rule (one vendor)." })
    }
    foreach ($g in @($loose | Where-Object { Test-Oversize $_ $SizeOf } | Group-Object ClientIp | Select-Object -First $MaxRows)) {
        $rows.Add([pscustomobject]@{ Check = 'IIS log: 206 larger than the file'; Severity = 'Medium'; EvidenceType = 'PotentialDataExfiltration'; Confidence = 'Moderate'
            Detail = "Client $($g.Name): $($g.Count) partial response(s) larger than the file on disk plus 4 KB, first [$(Format-LogRecord $g.Group[0])]. An over-read sends bytes beyond the file; a file changed since then, or overlapping ranges, can also cause this." })
    }
    $bursts = 0
    foreach ($g in @($loose | Where-Object { $_.Status -eq '206' -and $_.TimestampUtc -and $_.UriStem -match ('\.(?:' + $VehicleExt + ')$') } | Group-Object ClientIp, UriStem)) {
        $t = @($g.Group | Sort-Object TimestampUtc); $j = 0; $max = 0
        for ($k = 0; $k -lt $t.Count; $k++) {
            while (($t[$k].TimestampUtc - $t[$j].TimestampUtc).TotalSeconds -gt 60) { $j++ }
            $max = [math]::Max($max, $k - $j + 1)
        }
        if ($max -lt 4) { continue }
        $size = if ($SizeOf) { & $SizeOf $t[0] } else { $null }
        if ($null -ne $size -and $size -ge 0 -and ($size -lt 4KB -or $size -gt 256KB)) { continue }   # the tools use vehicles of 4 KB to 256 KB (iis2bleed.com)
        if (++$bursts -gt $MaxRows) { continue }
        $rows.Add([pscustomobject]@{ Check = 'IIS log: repeated 206 for one small static file'; Severity = 'Medium'; EvidenceType = 'ExploitationAttempt'; Confidence = 'Low'
            Detail = "Client $($t[0].ClientIp): $max partial responses for $($t[0].UriStem) within 60 s ($($t.Count) in total), first [$(Format-LogRecord $t[0])]. The public tools sweep several ranges over one cached file of 4 KB to 256 KB; browsers rarely ask for parts of small files." })
    }
    foreach ($g in @($pass1 | Where-Object { Test-OverreadRange $_.Range } | Group-Object ClientIp | Select-Object -First $MaxRows)) {
        $rows.Add([pscustomobject]@{ Check = 'IIS log: Range header with the IIS2Bleed trigger shape'; Severity = 'High'; EvidenceType = 'ExploitationAttempt'; Confidence = 'High'
            Detail = "Client $($g.Name): $($g.Count) request(s) with two open-ended ranges, the first starting after the second, first [$(Format-LogRecord $g.Group[0]) Range=$($g.Group[0].Range)]. This is an attempt (exposure scanners send it too); it does not show memory was returned." })
    }
    $rows
}

# ----------------------------------------------------------------- helpers
$Findings = New-Object System.Collections.Generic.List[object]
function Add-Finding {
    param(
        [string]$Check,
        [ValidateSet('High','Medium','Info')][string]$Severity,
        [string]$Detail,
        [ValidateSet('Exposure','ExploitationAttempt','PotentialExecutionArtifact','PostExploitationActivity','Persistence','PotentialDataExfiltration','ConfirmedCompromiseEvidence','CoverageGap','Context')][string]$EvidenceType,
        [ValidateSet('Low','Moderate','High')][string]$Confidence,
        [string]$RuleId
    )
    if (-not $EvidenceType) { $EvidenceType = Get-DefaultEvidenceType $Check $Severity }
    if (-not $Confidence) { $Confidence = @{ High = 'High'; Medium = 'Moderate'; Info = 'Low' }[$Severity] }
    $Detail = Hide-Secret $Detail
    $Findings.Add([pscustomobject]@{ Severity = $Severity; Check = $Check; Detail = $Detail; EvidenceType = $EvidenceType; Confidence = $Confidence; RuleId = $RuleId; Host = $env:COMPUTERNAME; Tool = 'Valystrum IIS2Bleed Hunt' })
    $color = @{ High = 'Red'; Medium = 'Yellow'; Info = 'Gray' }[$Severity]
    Write-Host ("  [{0}] {1}: {2}" -f $Severity, $Check, $Detail) -ForegroundColor $color
}
function Write-Section([string]$Title) { Write-Host "`n=== $Title ===" -ForegroundColor Cyan }

# Safe Get-WinEvent: never passes a null StartTime, never throws on "no events" / missing log.
function Get-Evt {
    param([string]$LogName, [int[]]$Id)
    $filter = @{ LogName = $LogName; StartTime = $Since }
    if ($Id) { $filter['Id'] = $Id }
    try { Get-WinEvent -FilterHashtable $filter -ErrorAction Stop }
    catch {
        $m = $_.Exception.Message
        if ($m -match 'No events were found') { return }
        if ($m -match 'There is not an event log|could not be found|does not exist') { Write-Host "  (log not present: $LogName)" -ForegroundColor DarkGray; return }
        Write-Host "  (could not read $LogName $($Id -join ','): $m)" -ForegroundColor DarkGray
    }
}
# Event fields by name (works on every OS version, no Properties[n] index guessing)
function Get-EvtData($Evt) {
    $d = @{}
    try { foreach ($n in ([xml]$Evt.ToXml()).Event.EventData.Data) { if ($n.Name) { $d[$n.Name] = [string]$n.'#text' } } } catch {}
    $d
}

Write-Host "Valystrum IIS2Bleed Hunt v1.0.1 - Copyright (c) 2026 Valystrum and contributors - MIT License" -ForegroundColor Cyan
Write-Host "IIS2Bleed (CVE-2026-145705) hunt on $env:COMPUTERNAME - window $($Since.ToString('yyyy-MM-dd')) to now" -ForegroundColor Cyan

# ================================================================= 1. Patch status
Write-Section '1. Patch status'
$os = Get-CimInstance Win32_OperatingSystem
$osBuild = [int]$os.BuildNumber
$ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).UBR
Add-Finding 'Patch' 'Info' "OS: $($os.Caption) build $osBuild.$ubr, last boot $($os.LastBootUpTime)"
$needUbr = Get-FixedHttpSysRevision $osBuild ($os.ProductType -ne 1)
$patched = $null   # $true at or above the fix, $false below it, $null when Microsoft lists no fix for this build
if ($needUbr -and $null -ne $ubr) {
    $patched = [int]$ubr -ge $needUbr
    if ($patched) { Add-Finding 'Patch' 'Info' "Windows $osBuild.$ubr is at or above the IIS2Bleed fix ($osBuild.$needUbr, $($FixKBs[$osBuild]); the December 10 out-of-band update also contains it)." }
    else { Add-Finding 'Patch' 'High' "Windows $osBuild.$ubr is BELOW the IIS2Bleed fix ($osBuild.$needUbr): install $($FixKBs[$osBuild]) or a later cumulative update (the December 10 out-of-band update also contains it), then restart." }
} elseif ($osBuild -lt 10240) {
    # Microsoft: HTTP/2 support is present in Windows 10 and Windows Server 2016 (IIS 10); the bug is in the HTTP/2 and HTTP/3 code.
    Add-Finding 'Patch' 'Info' "Microsoft lists no row for build $osBuild. Its HTTP.sys predates HTTP/2 (Windows 10 / Server 2016), so the published route does not apply."
} else {
    $patched = $false
    Add-Finding 'Patch' 'Medium' "Microsoft lists no fix for build $osBuild (Server 2016, Windows 11 23H2 and older client releases have no row). The researchers found the bug in every HTTP.sys build they examined; Truesec says these builds cannot be cleared. Turn off HTTP/2 and HTTP/3 (step 2) or move to a supported build."
}
# An installed update does nothing until the restart (Kudelski: restart required except for hotpatch KBs).
$pending = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
             'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') | Where-Object { Test-Path -LiteralPath $_ }
if ($pending -and $patched -eq $false) { Add-Finding 'Patch' 'Medium' 'A restart is pending. If it belongs to the December update, the old HTTP.sys is still running: restart the server.' }
elseif ($pending -and $patched) { Add-Finding 'Patch' 'Info' 'A restart is pending. If the fix was installed after the last boot shown above, the old HTTP.sys may still be running: restart the server.' }

# ================================================================= 2. HTTP/2 and HTTP/3
Write-Section '2. HTTP/2 and HTTP/3 (the attack surface)'
$httpParams = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
$reg = @{}
foreach ($n in 'EnableHttp2Tls', 'EnableHttp2Cleartext', 'EnableHttp3', 'EnableAltSvc') {
    $reg[$n] = if ($httpParams -and $httpParams.PSObject.Properties[$n]) { $httpParams.$n } else { $null }
    $shown = if ($null -eq $reg[$n]) { 'not set (Windows default)' } elseif ($reg[$n] -is [int]) { $reg[$n] } else { """$($reg[$n])"" (not a DWORD, treated as not set)" }
    Add-Finding 'HTTP.sys protocol setting' 'Info' "HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters\$n = $shown"
}
$protocolsOff = Test-ProtocolsDisabled $reg

$ahc = "$env:windir\System32\inetsrv\config\applicationHost.config"
$cfg = $null; $ahcText = ''
if (Test-Path -LiteralPath $ahc) {
    try { $ahcText = Get-Content -LiteralPath $ahc -Raw -ErrorAction Stop; $cfg = [xml]$ahcText }
    catch { Add-Finding 'IIS config' 'Info' "Could not read $ahc : $($_.Exception.Message)" }
} else {
    Add-Finding 'IIS config' 'Info' "$ahc not found (IIS not installed, or 32-bit PowerShell). Other programs that use HTTP.sys with range support can leak their own memory (iis2bleed.com); steps 1 and 2 still apply."
}
$https = @(); $httpBindings = 0
if ($cfg) {
    foreach ($b in $cfg.SelectNodes('//sites/site/bindings/binding')) {
        if ($b.protocol -eq 'https') { $https += [pscustomobject]@{ Site = $b.ParentNode.ParentNode.name; Binding = $b.bindingInformation; Flags = ConvertTo-SslFlags $b.sslFlags } }
        elseif ($b.protocol -eq 'http') { $httpBindings++ }
    }
    $noH2 = @($https | Where-Object { $_.Flags -band 4 }).Count
    $noQuic = @($https | Where-Object { $_.Flags -band 16 }).Count
    Add-Finding 'IIS binding' 'Info' "$($https.Count) HTTPS binding(s): $noH2 with DisableHTTP2 (sslFlags 4), $noQuic with DisableQUIC (sslFlags 16). $httpBindings HTTP binding(s)."
}
if ($patched -eq $true) {
    Add-Finding 'HTTP/2 or HTTP/3 enabled' 'Info' 'The fix is installed, so HTTP/2 and HTTP/3 can stay on.'
} elseif ($protocolsOff) {
    Add-Finding 'HTTP/2 or HTTP/3 enabled' 'Info' 'HTTP/2 and HTTP/3 are turned off in HTTP.sys (all three values are DWORD 0): the researchers'' workaround, which works only after a restart. Install the fix anyway.'
} elseif ($null -ne $patched) {
    Add-Finding 'HTTP/2 or HTTP/3 enabled' 'Medium' 'HTTP/2 or HTTP/3 is not turned off in HTTP.sys on a server without the fix, so the over-read is reachable (HTTP/2 is on by default for HTTPS on IIS 10), for IIS and every other HTTP.sys application on this host. Per-binding sslFlags cover only those bindings and no source says they stop the crash. Install the fix, or set EnableHttp2Tls, EnableHttp2Cleartext and EnableHttp3 to DWORD 0 and restart (this breaks gRPC and other HTTP/2-only clients).'
}

# ================================================================= 3. What the published routes can leak
# Read-only. Reports the kind of secret and where, never the value.
Write-Section '3. What the published routes can leak (config and backup files)'
$webRoots = New-Object System.Collections.Generic.List[string]
$webRoots.Add("$env:SystemDrive\inetpub\wwwroot")
if ($cfg) { foreach ($vd in $cfg.SelectNodes('//sites/site/application/virtualDirectory')) { if ($vd.physicalPath) { $webRoots.Add([Environment]::ExpandEnvironmentVariables($vd.physicalPath)) } } }
$webRoots = @($webRoots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)
foreach ($r in $webRoots) { Add-Finding 'Web root scanned' 'Info' $r }
# The config, backup and code files under the web roots, once (nested application roots and differently-cased paths would list one twice). Step 6 reuses the list.
$webFiles = @(foreach ($r in $webRoots) { Get-WebFile $r }) | Sort-Object FullName -Unique
# shortcut: a global runAllManagedModulesForAllRequests="true" or "~" deny rule in applicationHost.config is taken to cover every site; <location> scoping is not parsed.
$globalInfo = Get-WebConfigLeakInfo $ahcText
$fso = $null; try { $fso = New-Object -ComObject Scripting.FileSystemObject } catch {}
$rotate = New-Object System.Collections.Generic.List[string]
$leakFiles = @($webFiles | Where-Object { $_.Name -match $LeakFileRx })
foreach ($wc in $leakFiles) {
    if ($wc.Length -gt 5MB) { continue }
    $text = Get-Content -LiteralPath $wc.FullName -Raw -ErrorAction SilentlyContinue
    if ($null -eq $text) { Add-Finding 'web.config' 'Info' "Could not read $($wc.FullName)"; continue }
    $info = Get-WebConfigLeakInfo $text
    $keyWhere = $wc.FullName
    if ($info.KeySource) {
        $src = Join-Path $wc.DirectoryName $info.KeySource
        if (Test-Path -LiteralPath $src -PathType Leaf) { if ((Get-WebConfigLeakInfo (Get-Content -LiteralPath $src -Raw -ErrorAction SilentlyContinue)).ExplicitKey) { $info.ExplicitKey = $true; $keyWhere = $src } }
    }
    $secrets = @(); if ($info.ExplicitKey) { $secrets += 'explicit machineKey' }; if ($info.ConnPassword) { $secrets += 'connection string with a password' }
    if (-not $secrets) { continue }
    if ($info.ExplicitKey) { $rotate.Add($keyWhere) }
    $isWebConfig = $wc.Name -eq 'web.config'
    $short = $null; $hasShort = $null
    if ($isWebConfig -and $fso) { try { $short = $fso.GetFile($wc.FullName).ShortName; $hasShort = Test-ShortName $wc.Name $short } catch { $hasShort = $null } }
    $closed = $info.AllManaged -or $info.DenyTilde -or $globalInfo.AllManaged -or $globalInfo.DenyTilde
    $route = Get-LeakRoute $wc.Name $wc.Length $hasShort $short $closed
    $sev = if ($route.Open -and $patched -eq $false -and -not $protocolsOff) { 'Medium' } else { 'Info' }
    $detail = "$($wc.FullName) holds [$($secrets -join ', ')]; $($route.Text)." + $(if ($sev -eq 'Medium') { ' This server can leak it now: install the fix (step 1), then rotate these secrets.' } else { ' If the server was reachable over HTTP/2 or HTTP/3 without the fix, rotate them: patching does not invalidate a key that already leaked.' })
    if ($isWebConfig) { Add-Finding 'web.config leak route' $sev $detail } else { Add-Finding 'Config or backup leak route' $sev $detail }
}
Add-Finding 'web.config' 'Info' "$($leakFiles.Count) config or backup file(s) checked. Auto-generated keys are not stored in web.config and do not leak this way; any cached static file of up to 256 KB can."

# ================================================================= 4. IIS logs
Write-Section '4. IIS logs (staging request then range reply, tool traces)'
$logDirs = New-Object System.Collections.Generic.List[string]
$logDirs.Add("$env:SystemDrive\inetpub\logs\LogFiles")
if ($cfg) { foreach ($lf in $cfg.SelectNodes('//sites//logFile')) { if ($lf.directory) { $logDirs.Add([Environment]::ExpandEnvironmentVariables($lf.directory)) } } }
$logDirs = @($logDirs | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)
$logFiles = @(foreach ($ld in $logDirs) { Get-ChildItem -LiteralPath $ld -Recurse -File -Filter *.log -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since } }) | Sort-Object FullName -Unique
Add-Finding 'Logs scanned' 'Info' "$($logFiles.Count) IIS log file(s) in: $($logDirs -join '; ')"
# A log held open without read sharing (backup or AV) would otherwise look like an empty one.
$unreadableLogs = @($logFiles | Where-Object { try { [IO.File]::Open($_.FullName, 'Open', 'Read', 'ReadWrite').Dispose(); $false } catch { $true } })
if ($unreadableLogs) { Add-Finding 'IIS log coverage' 'Info' "$($unreadableLogs.Count) log file(s) could not be opened, first: $($unreadableLogs[0].FullName)" -EvidenceType CoverageGap }
$seenFields = @{}
$siteMap = Get-IisSiteMap $cfg
$sizeCache = @{}
# Size on disk today of the file a log record names; -1 when the path resolves but no file is there; $null when it cannot be resolved.
$sizeOf = {
    param($r)
    $f = Resolve-LogUriPath $siteMap $r
    if (-not $f) { return $null }
    if (-not $sizeCache.ContainsKey($f)) { $sizeCache[$f] = if (Test-Path -LiteralPath $f -PathType Leaf) { (Get-Item -LiteralPath $f -Force).Length } else { -1 } }
    $sizeCache[$f]
}
if ($logFiles.Count) {
    foreach ($row in Find-Iis2BleedLogHit -Files $logFiles.FullName -SinceUtc $Since.ToUniversalTime() -SeenFields $seenFields -SizeOf $sizeOf) {
        Add-Finding $row.Check $row.Severity $row.Detail -EvidenceType $row.EvidenceType -Confidence $row.Confidence
    }
    if (-not $seenFields.Count) { Add-Finding 'IIS log coverage' 'Info' 'No IIS log has a #Fields: line: they are not in W3C format, so step 4 could not read them. Switch the sites to W3C logging.' -EvidenceType CoverageGap }
    foreach ($f in 'c-ip', 'cs-uri-stem', 'sc-status', 'sc-substatus', 'sc-win32-status') {
        if ($seenFields.Count -and -not $seenFields.ContainsKey($f)) { Add-Finding 'IIS logging' 'Info' "The field $f is not logged on any site, so the staging-then-range-reply hunt is incomplete. Enable it in the IIS logging fields." }
    }
    if ($seenFields.Count -and -not $seenFields.ContainsKey('sc-bytes')) { Add-Finding 'IIS logging' 'Info' 'Bytes sent (sc-bytes) is not logged, so a 206 larger than its file cannot be seen. Consider enabling it.' }
    if ($seenFields.Count -and -not $seenFields.ContainsKey('cs-version')) { Add-Finding 'IIS logging' 'Info' 'The protocol version field (cs-version) is not logged, so HTTP/2 traffic cannot be told from HTTP/1.1. Consider enabling it.' }
}
Add-Finding 'IIS logging' 'Info' 'IIS does not log the Range header by default. To see the trigger itself, add a custom log field named Range (source type Request Header, source Range); step 4 checks it when present. Behind a proxy or load balancer, also log X-Forwarded-For so step 4 can tie requests to one client.'

# ================================================================= 5. HTTP.sys crashes
Write-Section '5. Crashes on the HTTP.sys crash path (bugcheck 0x3B / 0x12E)'
# shortcut: matched on the message text, which is English on most servers; read the event data instead if a localized server misses it.
foreach ($e in Get-Evt -LogName 'System' -Id 1001) {
    if ($e.ProviderName -match 'WER-SystemErrorReporting' -and $e.Message -match $BugcheckRx) {
        $msg = ($e.Message -replace '\s+', ' '); if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) + '...' }
        Add-Finding 'Unexpected restart: bugcheck 0x3B / 0x12E' 'Medium' "$($e.TimeCreated): $msg A failed over-read can crash the server with these codes; they also have unrelated causes. Check the dump for http.sys." -EvidenceType ExploitationAttempt -Confidence Low
    }
}
# Dumps keep the bugcheck code after the System log rolls over. Only the first 64 bytes are read.
$cc = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -ErrorAction SilentlyContinue
$dumpFile = if ($cc -and $cc.DumpFile) { $cc.DumpFile } else { "$env:SystemRoot\MEMORY.DMP" }
$miniDir = if ($cc -and $cc.MinidumpDir) { $cc.MinidumpDir } else { "$env:SystemRoot\Minidump" }
$dumps = @(Get-Item -LiteralPath $dumpFile -Force -ErrorAction SilentlyContinue) + @(Get-ChildItem -LiteralPath $miniDir -Filter *.dmp -File -Force -ErrorAction SilentlyContinue)
foreach ($d in @($dumps | Where-Object { $_ -and $_.LastWriteTime -ge $Since })) {
    $h = New-Object byte[] 64
    try { $fs = [IO.File]::Open($d.FullName, 'Open', 'Read', 'ReadWrite'); try { [void]$fs.Read($h, 0, 64) } finally { $fs.Dispose() } } catch { continue }
    $code = Get-DumpBugcheck $h
    if ($code -in 0x3B, 0x12E) {
        Add-Finding 'Crash dump: bugcheck 0x3B / 0x12E' 'Medium' ("{0} (written {1:yyyy-MM-dd HH:mm}): bugcheck 0x{2:X}. Possibly the same crash as an event 1001 row above; check whether http.sys is on the stack. Keep the dump: it can hold what was in memory." -f $d.FullName, $d.LastWriteTime, $code) -EvidenceType ExploitationAttempt -Confidence Low
    }
}

# ================================================================= 6. Signs that a leaked key was used
Write-Section '6. Use of a leaked key: ViewState, processes from w3wp.exe, new web files'
$vsRows = 0; $vsIntegrity = 0
foreach ($e in Get-Evt -LogName 'Application' -Id 1316) {
    if ($e.Message -notmatch 'ViewState|4009') { continue }
    $vs = Get-ViewStateInfo $e.Message
    $where = "$($e.TimeCreated) from $(if ($vs.ClientIp) { $vs.ClientIp } else { '?' }) on $(if ($vs.Path) { $vs.Path } else { '?' })"
    $wrongKey = $vs.Reason -match 'integrity'
    if ($vs.Strong) {
        # with a wrong key the payload was refused before deserialization: an attempt, not code that ran
        $ran = if ($wrongKey) { 'It failed the integrity check (a wrong key), so it was not deserialized.' } else { 'Check processes started by w3wp.exe around this time.' }
        Add-Finding 'ViewState payload with code-execution markers (1316)' 'High' "$where. The logged ViewState ($($vs.StateLength) characters) decodes to [$($vs.Markers -join ', ')]: a deserialization payload. $ran" -EvidenceType $(if ($wrongKey) { 'ExploitationAttempt' } else { 'PostExploitationActivity' }) -Confidence High
    } elseif ($wrongKey -and -not $vs.Markers.Count) {
        $vsIntegrity++
    } elseif (++$vsRows -le 10) {
        $seen = if ($vs.Markers.Count) { "it contains [$($vs.Markers -join ', ')], which page text can also hold" } else { 'no plain markers (an encrypted ViewState needs the machineKey to read)' }
        Add-Finding 'ViewState verification failed (1316)' 'Medium' "$where. Reason: $($vs.Reason) Mandiant reads ""Viewstate was invalid"" as: the key matched and the payload was deserialized; Elastic also saw it with an old key, and web farms with mismatched keys log it too. Logged ViewState: $($vs.StateLength) characters, $seen." -EvidenceType ExploitationAttempt -Confidence Moderate
    }
}
if ($vsRows -gt 10) { Add-Finding 'ViewState verification failed (1316)' 'Medium' "$($vsRows - 10) more ViewState event(s) not listed." -EvidenceType ExploitationAttempt -Confidence Moderate }
if ($vsIntegrity) { Add-Finding 'ViewState verification failed (1316)' 'Info' "$vsIntegrity event(s) with ""failed integrity check"": ViewState signed with a different key (stale pages, web-farm key mismatch, or a guessed public key). A payload signed with the leaked key does not give this reason." -EvidenceType Context -Confidence Low }
# Code run through forged ViewState starts as a child of w3wp.exe (Equixly, Kudelski, Elastic, Mandiant).
$ShellChild = '\\(cmd|powershell|pwsh|whoami|certutil|curl|nslookup|net|net1|ipconfig|systeminfo|tasklist|hostname|netsh|reg|schtasks|bitsadmin|mshta|rundll32|wmic|nltest|cscript|wscript|icacls)\.exe$'
# A busy Security log holds millions of 4688 events, so Windows filters on the parent (the match ignores letter case) and only those are read.
$n4688 = 0
try { $n4688 = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $Since } -MaxEvents 1 -ErrorAction Stop).Count } catch { $n4688 = 0 }
$w3Paths = "$env:windir\System32\inetsrv\w3wp.exe", "$env:windir\SysWOW64\inetsrv\w3wp.exe"
$xpath = "*[System[EventID=4688 and TimeCreated[@SystemTime>='{0}']] and EventData[{1}]]" -f $Since.ToUniversalTime().ToString('o'), (($w3Paths | ForEach-Object { "Data[@Name='ParentProcessName']='$_'" }) -join ' or ')
$w3Events = @(); if ($n4688) { try { $w3Events = @(Get-WinEvent -LogName Security -FilterXPath $xpath -ErrorAction Stop) } catch { if ($_.Exception.Message -notmatch 'No events were found') { Write-Host "  (could not read Security 4688: $($_.Exception.Message))" -ForegroundColor DarkGray } } }
foreach ($e in $w3Events) {
    $d = Get-EvtData $e
    $sev = if ([string]$d['NewProcessName'] -match $ShellChild) { 'High' } else { 'Medium' }
    Add-Finding 'Process started by w3wp.exe (4688)' $sev ("{0} | {1} | {2}" -f $e.TimeCreated, $d['NewProcessName'], $d['CommandLine'])
}
Add-Finding 'Process audit' 'Info' $(if ($n4688) { "Process-creation (4688) events are logged since $($Since.ToString('yyyy-MM-dd')); $($w3Events.Count) have w3wp.exe as the parent." } else { "No process-creation (4688) events since $($Since.ToString('yyyy-MM-dd')): process auditing is off, or the log could not be read." })
Get-Evt -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 1 | ForEach-Object {
    if (-not ($_.Properties.Value -match '\\w3wp\.exe$')) { return }
    $d = Get-EvtData $_
    if ([string]$d['ParentImage'] -match '\\w3wp\.exe$') {
        $sev = if ([string]$d['Image'] -match $ShellChild) { 'High' } else { 'Medium' }
        Add-Finding 'Process started by w3wp.exe (Sysmon)' $sev ("{0} | {1} | {2}" -f $_.TimeCreated, $d['Image'], $d['CommandLine'])
    }
}
$procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
$w3Ids = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { $_.ProcessId })
foreach ($p in $procs) {
    if ($w3Ids -contains $p.ParentProcessId) {
        $sev = if ("\$($p.Name)" -match $ShellChild) { 'High' } else { 'Info' }
        Add-Finding 'Child of w3wp.exe (running)' $sev "PID $($p.ProcessId) $($p.Name): $($p.CommandLine)"
    }
}
# Pages an attacker can call directly get a row each; the rest (.dll, .config, ...) one row per folder, or one deployment gives hundreds of rows.
$changedBy = @{}
foreach ($f in $webFiles) {
    if ($f.Extension -notin $WebFileExt) { continue }
    if ($f.CreationTime -lt $Since -and $f.LastWriteTime -lt $Since) { continue }
    if ($f.Extension -notin '.aspx', '.ashx', '.asmx') { $changedBy[$f.DirectoryName] = @($changedBy[$f.DirectoryName]) + $f.Name; continue }
    $sev = 'Medium'
    if ($f.Length -lt 1MB -and (Select-String -LiteralPath $f.FullName -Pattern 'ProcessStartInfo|Process\.Start|FromBase64String|Assembly\.Load' -Quiet -ErrorAction SilentlyContinue)) { $sev = 'High' }
    Add-Finding 'New/changed web file' $sev "$($f.FullName) (created $($f.CreationTime), modified $($f.LastWriteTime))"
}
foreach ($dir in ($changedBy.Keys | Sort-Object)) {
    $names = @($changedBy[$dir] | Where-Object { $_ })
    Add-Finding 'New/changed web file' 'Medium' "$dir : $($names.Count) code or config file(s) created or changed since $($Since.ToString('yyyy-MM-dd')), for example $(($names | Select-Object -First 5) -join ', '). A deployment does this too."
}

# ================================================================= Summary
Write-Section 'Summary'
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$csv = Join-Path $OutDir ("Valystrum-IIS2Bleed-Hunt_{0}_{1}.csv" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
$Findings | Select-Object Severity, Check, @{ n = 'Detail'; e = { Get-SafeCsvText $_.Detail } }, Host, Tool, EvidenceType, Confidence, RuleId | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
$cnt = Get-FindingCounts $Findings
Write-Host ("Indicators - High: {0}   Medium: {1}   Exposure (patch/config): {2}   Report: {3}" -f $cnt.High, $cnt.Medium, $cnt.Exposure, $csv) -ForegroundColor Cyan
$gaps = @()
if (-not $isAdmin) { $gaps += 'not elevated' }
if ($cfg -and -not $logFiles.Count) { $gaps += 'no IIS log files read' }
if ($unreadableLogs) { $gaps += "$($unreadableLogs.Count) IIS log file(s) could not be opened" }
if ($logFiles.Count -and -not $seenFields.Count) { $gaps += 'IIS logs not in W3C format' }
$missing = @('c-ip', 'cs-uri-stem', 'sc-status', 'sc-win32-status' | Where-Object { $seenFields.Count -and -not $seenFields.ContainsKey($_) })
if ($missing) { $gaps += "IIS log fields not logged: $($missing -join ', ')" }
if (-not $n4688) { $gaps += 'no 4688 process-creation events' }
if ($gaps) { Write-Host ('Coverage gaps: ' + ($gaps -join '; ') + '. Findings may be missing.') -ForegroundColor Yellow }
if ($rotate.Count) { Write-Host ("Explicit machine keys on this server (rotate them if it was reachable over HTTP/2 or HTTP/3 without the fix):`n  " + (($rotate | Sort-Object -Unique) -join "`n  ")) -ForegroundColor Yellow }
if ($cnt.High) {
    Write-Host @'
HIGH findings need urgent investigation (a High finding is high-urgency, not proof):
  1. Preserve evidence first: IIS logs, HTTPERR logs, the Application log (event 1316 holds the ViewState payload),
     crash dumps (C:\Windows\MEMORY.DMP, Minidump) and the web roots.
  2. Close the leak: install the December Windows update and restart, or set EnableHttp2Tls, EnableHttp2Cleartext and EnableHttp3
     to 0 and restart. A key rotated while the over-read still works can be read again.
  3. Then rotate every explicit machineKey listed above (the same new key on every web farm node) and the connection-string
     passwords. Old ViewState and forms tickets stop validating.
  4. If w3wp.exe started processes or new web files appeared, key rotation is not enough: investigate the server as a likely
     compromise and run a full post-exploitation sweep (for example Valystrum NemesIIS Hunt).
'@ -ForegroundColor Red
} elseif ($cnt.Medium) {
    Write-Host 'No published exploitation pattern matched, but review the Medium findings.' -ForegroundColor Yellow
} elseif ($gaps) {
    Write-Host 'No exploitation pattern matched in what could be read (see the coverage gaps). Not proof of a clean server.' -ForegroundColor Yellow
} else {
    Write-Host 'No exploitation pattern matched. A leak leaves little trace: this is not proof that no key leaked.' -ForegroundColor Green
}
if ($cnt.Exposure) {
    Write-Host @'
EXPOSURE: this server can be reached by IIS2Bleed, or holds a secret the published routes can leak. That alone does not mean it was attacked.
  1. Install the December Windows cumulative update (or the December 10 out-of-band update), then restart.
     If you cannot patch yet: set EnableHttp2Tls, EnableHttp2Cleartext and EnableHttp3 to DWORD 0 under
     HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters and restart.
  2. If it was reachable over HTTP/2 or HTTP/3 before that, rotate explicit machine keys and connection-string passwords
     afterwards: patching does NOT invalidate a key that already leaked.
'@ -ForegroundColor Yellow
}
if ($ExitCode) { exit (Get-HuntExitCode $cnt ([bool]$gaps)) }
