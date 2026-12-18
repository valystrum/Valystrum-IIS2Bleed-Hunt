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

    Step 1 checks the Windows revision against Microsoft's fixed builds, for a pending restart and for a feature-management override
    that names the fix's feature flag. Step 2 checks whether
    HTTP/2 or HTTP/3 is enabled in HTTP.sys and reads the size limit of the IIS file cache. Step 3 lists which config and backup files the published routes can reach
    and what kind of secret they hold. Step 4 hunts the IIS logs for a staging request followed by a range reply from
    the same client on the same site, and for other traces of the public tools. Step 5 looks for HTTP.sys crash
    bugchecks in the event log (1001 and Kernel-Power 41, read from the event data in any language) and crash dumps. Step 6 looks for signs that a leaked key was used: ViewState events,
    processes started by w3wp.exe and new web files, and ties them to step 4 by time. The report then lists which
    telemetry was available: a missing source is a coverage gap, never a negative finding.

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

.PARAMETER TrustedProxy
    IP addresses or CIDR ranges of your own reverse proxies and load balancers (for example 10.0.0.9, 10.1.0.0/24).
    Only when the logged c-ip is one of these does step 4 take the client from X-Forwarded-For, walking the chain from
    the right and skipping further trusted hops. Without it, X-Forwarded-For is never used: a private c-ip is then
    reported as an uncertain client identity, with lower confidence. A private address is never trusted automatically.

.EXAMPLE
    # Elevated 64-bit Windows PowerShell:
    Set-ExecutionPolicy -Scope Process Bypass -Force
    .\Valystrum-IIS2Bleed-Hunt.ps1
    .\Valystrum-IIS2Bleed-Hunt.ps1 -Since '2026-11-01' -OutDir C:\IR
    .\Valystrum-IIS2Bleed-Hunt.ps1 -TrustedProxy 10.0.0.9, 10.0.1.0/28

.NOTES
    Product:   Valystrum IIS2Bleed Hunt
    Version:   1.5.0
    Copyright: (c) 2026 Valystrum and contributors
    License:   MIT (see LICENSE)
    Project:   valystrum-iis2bleed-hunt - contributions welcome, see CONTRIBUTING.md
    Sources:   Microsoft MSRC, Equixly / HWG Sababa (iis2bleed.com), Kudelski, Elastic and others. See docs/SOURCES.md.
    Severity: High = the published exploitation pattern or a strong post-exploitation artifact; investigate urgently
              (high-urgency, not proof). Medium = suspicious, needs review. Info = context.
    Exploited in the wild (MSRC revision 1.1 and CISA KEV, 2026-12-16). The few published indicators (Lupovis, CISA,
    HoneyLabs: a tool user agent, four addresses, a query parameter, host artefacts) are checked as I2B-IOC rules. The
    log hunt needs the default IIS fields sc-status, sc-substatus and sc-win32-status, and a leak that already
    happened leaves little trace on disk.
#>
[CmdletBinding()]
param(
    [datetime]$Since = [datetime]'2026-11-21',
    [string]$OutDir = (Get-Location).Path,
    [switch]$ExitCode,
    [string[]]$TrustedProxy = @()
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
# Largest file the IIS file cache holds (Microsoft KB 954864, InetInfo\Parameters): MaxCachedFileSize in bytes, default 256 KB (the researchers'
# 256 KB), plus MaxCachedFileSizeInMB ("the effective maximum cached file size is the sum of both values"). The page also says that defining only
# MaxCachedFileSize adds 256 KB; the larger reading is taken. Only DWORD values count. Never below 256 KB: the result only widens what steps 3
# and 4 treat as cacheable, so a misread setting cannot hide a file.
function Get-FileCacheLimit($Reg) {
    $size = $Reg['MaxCachedFileSize']; $mb = $Reg['MaxCachedFileSizeInMB']
    $dword = { param($v) $n = [long]$v; if ($n -lt 0) { $n += 4294967296 }; $n }   # a DWORD above 2 GB reads as a negative Int32
    $limit = $(if ($size -is [int]) { & $dword $size } else { 256KB }) + $(if ($mb -is [int]) { (& $dword $mb) * 1MB } else { 0 })
    if ($size -is [int] -and $mb -isnot [int]) { $limit += 256KB }
    [math]::Max([long]256KB, $limit)
}
# An 8.3 alias exists when Windows reports a short name that differs from the long name (e.g. WEB~1.CON for web.config).
function Test-ShortName([string]$Name, [string]$ShortName) {
    [bool]($ShortName -and $ShortName -ne $Name -and $ShortName -match '~\d')
}
# What a config file holds that the leak would expose, and whether it closes the web.config route itself.
# Only the kind of secret is returned, never its value. KeyId is a SHA-256 of the key values, kept in memory only to see the same
# key in several files (a web farm or a copied config); it is never written to the report.
function Get-WebConfigLeakInfo([string]$Text) {
    $src = if ($Text -match '<machineKey[^>]*\bconfigSource\s*=\s*"([^"]+)"') { $Matches[1] } else { $null }
    $keyId = $null
    if ($Text -match '<machineKey[^>]*>') {
        $vals = @([regex]::Matches($Matches[0], '\b(?:validationKey|decryptionKey)\s*=\s*"([0-9A-Fa-f]{16,})') | ForEach-Object { $_.Groups[1].Value.ToUpperInvariant() })
        if ($vals.Count) {
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $keyId = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($vals -join '|'))).Replace('-', '') } finally { $sha.Dispose() }
        }
    }
    [pscustomobject]@{
        ExplicitKey  = [bool]$keyId
        KeyId        = $keyId
        KeySource    = $src
        ConnPassword = $Text -match '=\s*"[^"]*\b(password|pwd)\s*=\s*[^";\s]'   # any attribute: connectionString="..." and appSettings value="..."
        AppSecret    = $Text -match '<add\s+key\s*=\s*"[^"]*(?:secret|api_?key|token|accountkey|accesskey)[^"]*"\s+value\s*=\s*"[^"]{8,}"'
        AllManaged   = $Text -match 'runAllManagedModulesForAllRequests\s*=\s*"true"'
        DenyTilde    = $Text -match '<add\s+sequence\s*=\s*"~"'
    }
}
# Files the published routes can leak (iis2bleed.com): web.config by its 8.3 name, split .config files and backups by their real name.
$LeakFileRx = '\.(?:config|bak|old|orig)$'
# Whether a published route reaches a file that holds a secret. $HasShort: $true, $false, or $null when the 8.3 name could not be read.
# $CacheLimit: Get-FileCacheLimit for this server.
function Get-LeakRoute([string]$Name, [long]$Length, $HasShort, [string]$ShortName, [bool]$Closed, [long]$CacheLimit = 256KB) {
    $text, $open = if ($Length -gt $CacheLimit) { "it is larger than $([math]::Round($CacheLimit / 1KB)) KB, the largest file the IIS file cache holds here", $false }
        elseif ($Name -ne 'web.config') { "it is reachable by its real name: IIS caches it, then answers $(if ($Name -match '\.config$') { '404.7' } else { '404.3' }); neither a ""~"" rule nor runAllManagedModulesForAllRequests closes that", $true }
        elseif ($Closed) { 'runAllManagedModulesForAllRequests="true" or a "~" deny rule closes its 8.3 route', $false }
        elseif ($null -eq $HasShort) { 'its 8.3 name could not be read, so the route is taken as open', $true }
        elseif (-not $HasShort) { 'it has no 8.3 short name, so the published route does not reach it (other cached files can still leak)', $false }
        else { "its 8.3 name $ShortName exists and nothing closes the route", $true }
    [pscustomobject]@{ Text = $text; Open = $open; Known = -not ($Name -eq 'web.config' -and $Length -le $CacheLimit -and -not $Closed -and $null -eq $HasShort) }
}
# Conclusion for a file that holds a secret. It says whether a published route reaches it NOW; it never claims theft.
# $Patched: $true, $false, or $null (Microsoft lists no row: build predates HTTP/2). $Inherited: a framework config outside every web root.
function Get-KeyExposure($Route, $Patched, [bool]$ProtocolsOff, [bool]$Inherited) {
    if ($Inherited) { return [pscustomobject]@{ Conclusion = 'NoPublishedRouteDetected'; RuleId = 'I2B-KEY-003'; Why = 'it is a framework config outside every web root, so no published URL reaches it; every site without its own machineKey inherits it' } }
    if (-not $Route.Open) { return [pscustomobject]@{ Conclusion = 'NoPublishedRouteDetected'; RuleId = 'I2B-KEY-003'; Why = $Route.Text } }
    if ($Patched -ne $false -or $ProtocolsOff) {
        $why = if ($Patched) { 'the fix is installed' } elseif ($ProtocolsOff) { 'HTTP/2 and HTTP/3 are off in HTTP.sys' } else { 'this build predates HTTP/2 in HTTP.sys' }
        return [pscustomobject]@{ Conclusion = 'NoPublishedRouteDetected'; RuleId = 'I2B-KEY-003'; Why = "$($Route.Text), but $why, so the over-read does not reach it now" }
    }
    if (-not $Route.Known) { return [pscustomobject]@{ Conclusion = 'RouteNotEstablished'; RuleId = 'I2B-KEY-002'; Why = $Route.Text } }
    [pscustomobject]@{ Conclusion = 'PotentiallyLeakable'; RuleId = 'I2B-KEY-001'; Why = $Route.Text }
}
# HTTPS bindings: how many allow HTTP/2 and HTTP/3. Mixed means some bindings opted out and others did not.
function Get-BindingSummary($Https, [int]$HttpCount) {
    $all = @($Https); $noH2 = @($all | Where-Object { $_.Flags -band 4 }).Count; $noQuic = @($all | Where-Object { $_.Flags -band 16 }).Count
    $mixed = ($noH2 -and $noH2 -lt $all.Count) -or ($noQuic -and $noQuic -lt $all.Count)
    [pscustomobject]@{ Mixed = [bool]$mixed
        Text = "$($all.Count) HTTPS binding(s): $noH2 with DisableHTTP2 (sslFlags 4), $noQuic with DisableQUIC (sslFlags 16). $HttpCount HTTP binding(s)." + $(if ($mixed) { ' Mixed: the other HTTPS bindings still accept HTTP/2 or HTTP/3, and the HTTP.sys values in step 2 decide for all of them.' }) }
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
# A logged Range value parsed as an RFC 9110 byte-range set. $null when it is not well-formed, has more than 64 parts or is over
# 512 characters (no real client sends that; it is not worth parsing). IIS writes spaces as '+'. Every number is TryParse'd.
# Trigger: the shape the public tools send, two open-ended ranges, the first starting after the second (Elastic hunt; bytes=<size>-,<n>-).
# The two-range lookalike bytes=0-64,1000000000-1000000064 that Lupovis sees from scanners is not this shape. An exploit-shaped request
# is evidence of an attempt, not of disclosure.
function Get-RangeShape([string]$Range) {
    if (-not $Range -or $Range.Length -gt 512) { return $null }
    $v = $Range -replace '[+\s]', ''
    if ($v -notmatch '^(?i:bytes)=([0-9,-]+)$') { return $null }
    $parts = New-Object System.Collections.Generic.List[object]
    foreach ($p in $Matches[1].Split(',')) {
        if (-not $p) { continue }   # empty list elements are allowed
        if ($parts.Count -ge 64 -or $p -notmatch '^(\d{0,18})-(\d{0,18})$' -or -not ($Matches[1] + $Matches[2])) { return $null }
        $s = 0L; $e = 0L
        $start = if ($Matches[1] -and [long]::TryParse($Matches[1], [ref]$s)) { $s } else { $null }
        $end = if ($Matches[2] -and [long]::TryParse($Matches[2], [ref]$e)) { $e } else { $null }
        if ($null -ne $start -and $null -ne $end -and $end -lt $start) { return $null }
        $parts.Add([pscustomobject]@{ Start = $start; End = $end })   # Start $null = a suffix range (-500); End $null = open-ended (500-)
    }
    if (-not $parts.Count) { return $null }
    # OpenPair: two open-ended ranges in either order (ionsec, ET 2072942, Lupovis). Lupovis' audit check sends bytes=<favicon size>-,4096-,
    # which has the first start below the second when the favicon is under 4 KB. Only the a > b > 0 order is the published trigger.
    $openPair = $parts.Count -eq 2 -and $null -ne $parts[0].Start -and $null -ne $parts[1].Start -and $null -eq $parts[0].End -and $null -eq $parts[1].End -and
        $parts[0].Start -gt 0 -and $parts[1].Start -gt 0 -and $parts[0].Start -ne $parts[1].Start
    $trigger = $openPair -and $parts[0].Start -gt $parts[1].Start
    [pscustomobject]@{ Ranges = $parts.ToArray(); Count = $parts.Count; Trigger = $trigger; OpenPair = $openPair }
}
function Test-OverreadRange([string]$Range) { $s = Get-RangeShape $Range; [bool]($s -and $s.Trigger) }
# Body bytes a correct server sends for these ranges of a file of $Size bytes (unsatisfiable parts send nothing). Overlapping ranges
# count twice, as a server may send them so.
function Get-RangeBodyLength($Shape, [long]$Size) {
    $sum = 0L
    foreach ($r in $Shape.Ranges) {
        if ($null -eq $r.Start) { $sum += [math]::Min([long]$r.End, $Size); continue }
        if ($r.Start -ge $Size) { continue }
        $last = if ($null -eq $r.End) { $Size - 1 } else { [math]::Min([long]$r.End, $Size - 1) }
        $sum += $last - $r.Start + 1
    }
    $sum
}
# Bugchecks on the HTTP.sys crash path (iis2bleed.com): 0x3B SYSTEM_SERVICE_EXCEPTION and 0x12E INVALID_MDL_RANGE. Both also have unrelated causes.
# Matches the first hex code of the event 1001 message ("... The bugcheck was: 0x0000003b (params)"), in 32- or 64-bit width, not a parameter.
$BugcheckRx = '^[^(]*\b0x0*(3b|12e)\b'
# Bugcheck code from event data, the same in every display language: WER 1001 param1 ("0x0000003b (params)") or Kernel-Power 41
# BugcheckCode (written as a decimal number, 59 for 0x3B). $null when the text is not a code.
function ConvertTo-BugcheckCode([string]$Text) {
    $t = "$Text".Trim(); $n = [uint32]0
    if ($t -match '^0x([0-9a-f]{1,16})\b') { $h = $Matches[1].TrimStart('0'); if (-not $h) { return [uint32]0 }; if ($h.Length -gt 8) { return $null }; return [Convert]::ToUInt32($h, 16) }
    if ([uint32]::TryParse($t, [ref]$n)) { return $n }
    $null
}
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
# The default IIS start image: the first vehicle a public IIS2Bleed tool tries (Lupovis 2026-12-17: /_IISSTART.png, /iisstart.png).
$StartImageRx = '/_?iisstart\.png$'
# Published IIS2Bleed indicators (I2B-IOC-001 to 004), first-hand lists only; each check rests on one or two sources, so Medium.
# Lupovis, 2026-12-17, read from two operators' own servers. CISA's hunting rule for incident 261483 (2026-12-16, cisagov/Detection_Rules).
# HoneyLabs' honeypot log (2026-12-13). 001: the tool's user agent (Lupovis: "Every request carries the user agent iis2bleed-audit/2.0";
# CISA matches 'iis2bleed'). 002: addresses tied to IIS2Bleed (Lupovis' other addresses are NemesIIS servers, or never reach a target).
# 003: operator B's per-task query parameter, "i" and the task number with a step label and a Unix time (?i45243=r1_benign_<time>).
# 004: host artefacts in CISA's rule (step 6).
$IocAgentRx = 'iis2bleed'
$IocAddress = @{
    '172.86.118.64'  = @('Moderate', 'listed by Lupovis as operator A''s working server, the source of its IIS2Bleed probe and sweep (runs between 14 and 16 December 2026)')
    '85.155.15.3'    = @('Low', 'listed by Lupovis, with lower confidence, as a server that held IIS2Bleed output files (16 December 2026)')
    '58.151.88.135'  = @('Moderate', 'listed in CISA''s IIS2Bleed hunting rule; HoneyLabs logged it sending the IIS2Bleed sequence on 13 December 2026, 10:28 to 12:28 UTC, and NemesIIS from 12 December')
    '180.71.194.241' = @('Low', 'listed in CISA''s IIS2Bleed hunting rule (2026-12-16), which does not say what it did')
}
$IocQueryRx = '(?:^|&)i\d{3,6}=[a-z0-9_]*_\d{10}(?:&|$)'
$GsocketRx = '(?<![\w-])(?:gs-netcat|gsocket)(?![\w-])'
# Line-level prefilter for Select-String (IIS writes cs-uri-stem before sc-status): staging requests, Win32 status 998 (ERROR_NOACCESS),
# a logged Range value, 206 responses for vehicle-type files, and the published indicators.
$LogPrefilter = '(?:~|%7e)\d+(?:[./\s]|$)|\.(?:config|bak|old|orig)\s|\s998(?:\s|$)|bytes=\d+-|\.(?:' + $VehicleExt + ')\s.*\s206(?:\s|$)|' + $IocAgentRx +
    '|(?<![\d.])(?:' + (($IocAddress.Keys | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?!\d)|(?:\s|&)i\d{3,6}=\w*_\d{10}(?=[&\s]|$)'
# A W3C line with cs-version HTTP/2 or HTTP/3: clients reach this server over the protocols the bug needs (IIS writes "HTTP/2", "HTTP/3").
$Http2LineRx = '\sHTTP/[23](?:\.0)?(?:\s|$)'
# A private c-ip is usually a reverse proxy or load balancer: every client then shares it.
function Test-PrivateIp([string]$Ip) {
    $Ip -match '^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|169\.254\.|::1$|f[cd][0-9a-f]{2}:|fe80:)'
}
# One logged address in canonical form, or $null when it is not an IP address. Strips a port ("1.2.3.4:5", "[::1]:5") and the '+'
# IIS writes for a space. IPv4 must be a dotted quad: IPAddress.TryParse alone would read "1" as 0.0.0.1.
function ConvertTo-IpText([string]$Text) {
    $t = "$Text".Trim().Trim('+', '"', ' ')
    if (-not $t -or $t.Length -gt 64) { return $null }
    if ($t -match '^\[([0-9A-Fa-f:.]+)\](?::\d{1,5})?$') { $t = $Matches[1] }
    elseif ($t -match '^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$') { $t = $Matches[1] }
    if ($t -notmatch '^\d{1,3}(?:\.\d{1,3}){3}$' -and $t -notmatch '^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*$') { return $null }
    $a = $null
    if (-not [Net.IPAddress]::TryParse($t, [ref]$a)) { return $null }
    $a.ToString()
}
# -TrustedProxy entry: an address or address/prefix. $null when malformed. /0 is refused: it would trust every sender.
function ConvertTo-IpNet([string]$Text) {
    $addr, $len = "$Text".Trim() -split '/', 2
    $ip = ConvertTo-IpText $addr
    if (-not $ip) { return $null }
    $bytes = [Net.IPAddress]::Parse($ip).GetAddressBytes()
    $prefix = $bytes.Count * 8
    if ($null -ne $len) { $n = 0; if (-not [int]::TryParse($len, [ref]$n) -or $n -lt 1 -or $n -gt $prefix) { return $null }; $prefix = $n }
    [pscustomobject]@{ Bytes = $bytes; Prefix = $prefix; Text = "$ip/$prefix" }
}
function Test-IpInNet([string]$Ip, $Nets) {
    $a = $null
    if (-not $Ip -or -not $Nets -or -not [Net.IPAddress]::TryParse($Ip, [ref]$a)) { return $false }
    $b = $a.GetAddressBytes()
    foreach ($n in $Nets) {
        if ($n.Bytes.Count -ne $b.Count) { continue }
        $bits = $n.Prefix; $i = 0; $ok = $true
        while ($bits -gt 0) {
            $mask = if ($bits -ge 8) { 255 } else { (0xFF -shl (8 - $bits)) -band 0xFF }
            if (($b[$i] -band $mask) -ne ($n.Bytes[$i] -band $mask)) { $ok = $false; break }
            $i++; $bits -= 8
        }
        if ($ok) { return $true }
    }
    $false
}
# Who sent a request. The logged c-ip is always kept (Source). X-Forwarded-For is read only when c-ip is a trusted proxy (-TrustedProxy):
# the chain is walked from the right, skipping trusted hops, and the first untrusted address is the client. Entries left of it are the
# client's own claim and are ignored. Trust: Direct (public c-ip), Forwarded (from a trusted proxy), Uncertain (the client may be a proxy
# shared by many clients, or the forwarded chain was unusable): correlation on an Uncertain client gets lower confidence.
function Resolve-ClientIdentity([string]$CIp, [string]$Xff, $TrustedNets) {
    $src = ConvertTo-IpText $CIp
    if (-not $src) { return [pscustomobject]@{ Client = "$CIp"; Source = "$CIp"; Trust = 'Uncertain'; Note = 'c-ip is missing or not an IP address' } }
    if (Test-IpInNet $src $TrustedNets) {
        $hops = @("$Xff" -split ',' | Where-Object { $_.Trim('+', ' ') })
        for ($i = $hops.Count - 1; $i -ge 0; $i--) {
            $ip = ConvertTo-IpText $hops[$i]
            if (-not $ip) { return [pscustomobject]@{ Client = $src; Source = $src; Trust = 'Uncertain'; Note = "trusted proxy $src forwarded a malformed X-Forwarded-For entry, so the client is not known" } }
            if (-not (Test-IpInNet $ip $TrustedNets)) { return [pscustomobject]@{ Client = $ip; Source = $src; Trust = 'Forwarded'; Note = "forwarded by trusted proxy $src" } }
        }
        return [pscustomobject]@{ Client = $src; Source = $src; Trust = 'Uncertain'; Note = "trusted proxy $src sent no usable X-Forwarded-For, so requests from several clients share this address" }
    }
    if (Test-PrivateIp $src) {
        $x = if ($Xff) { '; its X-Forwarded-For was not used because the address is not in -TrustedProxy' } else { '' }
        return [pscustomobject]@{ Client = $src; Source = $src; Trust = 'Uncertain'; Note = "c-ip $src is a private address (a proxy or load balancer?), so requests from several clients may share it$x" }
    }
    [pscustomobject]@{ Client = $src; Source = $src; Trust = 'Direct'; Note = '' }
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
# Code run through forged ViewState starts as a child of w3wp.exe (Equixly, Kudelski, Elastic, Mandiant).
# Shells, discovery, download, LOLBAS proxy and credential tools (hpguru123 rules corroborate the list). Not csc.exe / cvtres.exe:
# ASP.NET starts those itself to compile pages.
$ShellChild = '\\(cmd|powershell|powershell_ise|pwsh|bash|wsl|whoami|certutil|certreq|curl|nslookup|net|net1|ipconfig|systeminfo|tasklist|hostname|quser|qwinsta|query|klist|dsquery|netstat|arp|route|netsh|reg|schtasks|bitsadmin|mshta|rundll32|regsvr32|regasm|regsvcs|installutil|msbuild|cmstp|wmic|nltest|cscript|wscript|icacls|takeown|wevtutil|bcdedit|vssadmin|ntdsutil|esentutl|diskshadow|cmdkey)\.exe$'
# Command lines and log text can carry credentials (sqlcmd -P x, password="x", net user name x, mysql -px, a machineKey or storage key,
# a bearer token): the report keeps the kind, never the value.
function Hide-Secret([string]$Text) {
    $v = "(?:`"[^`"]*`"|'[^']*'|[^;\s`"']+)"   # a quoted or a bare value
    $t = $Text -replace ('(?i)\b(password|passwd|pwd|validationKey|decryptionKey|AccountKey|SharedAccessKey|ClientSecret|client_secret|api_?key|access_?token)(\s*[=:]\s*)' + $v), '$1$2<redacted>'
    $t = $t -replace '(?i)(\bBearer\s+)[A-Za-z0-9._~+/-]{8,}=*', '$1<redacted>'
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
# Excel runs a cell that starts with = + - or @ (also after a tab or CR) as a formula, and Detail can hold attacker-controlled log text.
# Control characters (line breaks, tabs, NUL, escape sequences) become spaces, so one finding stays one line in every viewer.
function Get-SafeCsvText([string]$Text) {
    $t = $Text -replace '[\x00-\x1F\x7F]', ' '
    if ($t -match '^\s*[=+\-@]') { "'" + $t } else { $t }
}
# One finding row from a pure function; the caller reports it. Extra properties (ClientIp, TimeUtc, ...) feed the chain correlation.
function New-HuntRow([string]$Check, [string]$Severity, [string]$EvidenceType, [string]$Confidence, [string]$RuleId, [string]$Detail, [hashtable]$Extra) {
    $o = [ordered]@{ Check = $Check; Severity = $Severity; EvidenceType = $EvidenceType; Confidence = $Confidence; RuleId = $RuleId; Detail = $Detail }
    if ($Extra) { foreach ($k in $Extra.Keys) { $o[$k] = $Extra[$k] } }
    [pscustomobject]$o
}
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
# Lines over 32 KB are skipped: no real request line is that long, and it keeps hostile input cheap.
# Site: s-sitename, else the W3SVC<id> log folder (per-site logging, the IIS default). $TrustedNets: see Resolve-ClientIdentity.
function Select-W3CRecord([string[]]$Files, [string]$Pattern, [datetime]$SinceUtc, [hashtable]$SeenFields, $TrustedNets) {
    $ids = @{}   # identity per c-ip and X-Forwarded-For pair: the same pairs repeat on every line
    foreach ($file in $Files) {
        $fields = $null
        $folderSite = if ($file -match '\\(W3SVC\d+)\\') { $Matches[1] } else { '' }
        foreach ($m in Select-String -LiteralPath $file -Pattern "^#Fields:|$Pattern" -ErrorAction SilentlyContinue) {
            $line = $m.Line
            if ($line.StartsWith('#Fields:')) {
                $names = $line.Substring(8).Trim() -split '\s+'
                $fields = @{}; for ($i = 0; $i -lt $names.Count; $i++) { $fields[$names[$i]] = $i; if ($null -ne $SeenFields) { $SeenFields[$names[$i]] = $true } }
                continue
            }
            if (-not $fields -or $line.StartsWith('#') -or $line.Length -gt 32KB) { continue }   # data before any #Fields: cannot be mapped by name
            $v = $line -split '\s+'
            $ts = ConvertTo-W3CTimestamp (Get-W3CValue $fields $v 'date') (Get-W3CValue $fields $v 'time')
            if ($ts -and $ts -lt $SinceUtc) { continue }
            $range = Get-W3CValue $fields $v 'Range'; if (-not $range) { $range = Get-W3CValue $fields $v 'cs(Range)' }
            $cip = Get-W3CValue $fields $v 'c-ip'
            $xff = Get-W3CValue $fields $v 'X-Forwarded-For'; if (-not $xff) { $xff = Get-W3CValue $fields $v 'cs(X-Forwarded-For)' }
            $idKey = "$cip|$xff"
            if (-not $ids.ContainsKey($idKey)) { if ($ids.Count -ge 50000) { $ids.Clear() }; $ids[$idKey] = Resolve-ClientIdentity $cip $xff $TrustedNets }
            $id = $ids[$idKey]
            $site = Get-W3CValue $fields $v 's-sitename'
            [pscustomobject]@{
                TimestampUtc = $ts
                SiteId       = $site
                SiteKey      = if ($site) { $site } else { $folderSite }
                ClientIp     = $id.Client
                SourceIp     = $id.Source
                Trust        = $id.Trust
                TrustNote    = $id.Note
                Method       = Get-W3CValue $fields $v 'cs-method'
                UriStem      = Get-W3CValue $fields $v 'cs-uri-stem'
                Status       = Get-W3CValue $fields $v 'sc-status'
                SubStatus    = Get-W3CValue $fields $v 'sc-substatus'
                Win32        = Get-W3CValue $fields $v 'sc-win32-status'
                BytesSent    = Get-W3CValue $fields $v 'sc-bytes'
                Version      = Get-W3CValue $fields $v 'cs-version'
                Range        = $range
                UserAgent    = Get-W3CValue $fields $v 'cs(User-Agent)'
                Query        = Get-W3CValue $fields $v 'cs-uri-query'
                Xff          = $xff
                File         = $file
                Where        = "$(Split-Path -Leaf $file):$($m.LineNumber)"
            }
        }
    }
}
function Get-ShortText([string]$Text, [int]$Max) { if ($Text.Length -gt $Max) { $Text.Substring(0, $Max) + '...' } else { $Text } }
function Format-LogRecord($r) {
    $st = if ($r.SubStatus) { "$($r.Status).$($r.SubStatus)" } else { $r.Status }
    "{0:yyyy-MM-dd HH:mm:ss}Z {1} {2} {3}{8} -> {4} win32 {5}{6} ({7})" -f $r.TimestampUtc, $r.ClientIp, $r.Method, (Get-ShortText "$($r.UriStem)" 200), $st, $(if ($r.Win32) { $r.Win32 } else { '?' }), $(if ($r.BytesSent) { ", $($r.BytesSent) bytes" }), $r.Where, $(if ($r.Version) { " $($r.Version)" })
}
# Requests are tied together per client AND site: a staging request on one site and a range reply on another are not paired.
function Get-ContextKey($r) { "$($r.ClientIp)|$($r.SiteKey)" }
function Get-ClientText($r) {
    "Client $($r.ClientIp)" + $(if ($r.Trust -eq 'Forwarded') { " (via trusted proxy $($r.SourceIp))" }) + $(if ($r.SiteKey) { " on site $($r.SiteKey)" })
}
function Group-ByContext($Records) {
    $h = @{}
    foreach ($r in $Records) {
        if (-not $r.ClientIp) { continue }
        $k = Get-ContextKey $r
        if (-not $h.ContainsKey($k)) { $h[$k] = New-Object System.Collections.Generic.List[object] }
        $h[$k].Add($r)
    }
    $h
}
function Test-StagingRequest($r) {
    [bool]$r.ClientIp -and $r.Status -in '404', '405' -and (($r.UriStem -match $ShortNameRx) -or ($r.UriStem -match $RealNameStageRx -and $r.SubStatus -in '3', '7'))
}
# What $SizeOf says about the file a record names: $null when unknown, else Length (-1 = the path resolves but no file is there) and
# LastWriteUtc ($null when not known). $SizeOf may return a number or an object with Length and LastWriteUtc.
function Get-FileFact($r, [scriptblock]$SizeOf) {
    if (-not $SizeOf) { return $null }
    $x = & $SizeOf $r
    if ($null -eq $x) { return $null }
    if ($x -is [ValueType]) { return [pscustomobject]@{ Length = [long]$x; LastWriteUtc = $null } }
    $x
}
# A staging request that can have put the file in the cache: the name exists (Win32 0, or the field is not logged) and no "~" rule refused it (404.5).
# IIS refuses a .config name whether or not the file exists, so a real-name request does not count when $SizeOf says the file is not there (-1).
function Test-CachingStage($r, [scriptblock]$SizeOf) {
    if ($r.Win32 -notin '0', '' -or $r.SubStatus -eq '5') { return $false }
    if ($SizeOf -and $r.UriStem -notmatch $ShortNameRx) { $f = Get-FileFact $r $SizeOf; return -not ($f -and $f.Length -eq -1) }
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
# ASP.NET writes event 1316 (a Failure Audit) through the rule "Failure Audits Default" of the root web.config: EventLogProvider, at most one
# event a minute (minInterval 00:01:00; Microsoft, healthMonitoring element). A config that turns health monitoring off or drops that rule
# without another event-log rule for audits leaves step 6 without ViewState events (I2B-COV-019). Returns the reasons found in $Text.
function Get-HealthMonitoringGap([string]$Text) {
    if ($Text -notmatch '<healthMonitoring') { return }
    $x = $null; try { $x = [xml]$Text } catch { return }
    foreach ($hm in $x.SelectNodes('//system.web/healthMonitoring')) {
        if ("$($hm.GetAttribute('enabled'))$($hm.GetAttribute('Enabled'))" -eq 'false') { 'healthMonitoring enabled="false" turns off every health event, 1316 included' }
        $rules = $hm.SelectSingleNode('rules')
        if (-not $rules -or -not $rules.SelectSingleNode("clear | remove[@name='Failure Audits Default']")) { continue }
        $logged = @($rules.SelectNodes('add') | Where-Object { $_.GetAttribute('provider') -eq 'EventLogProvider' -and $_.GetAttribute('eventName') -in 'Failure Audits', 'All Audits', 'All Events' }).Count
        if (-not $logged) { 'healthMonitoring rules remove "Failure Audits Default" (or clear all rules) and add no event-log rule for audits, so 1316 is not written' }
    }
}
# IIS logging settings in applicationHost.config that keep the staging 404 or the 206 reply out of the W3C log files the hunt reads
# (I2B-COV-018). Microsoft Learn: httpLogging (dontLog, selectiveLogging), sites/site/logFile, system.applicationHost/log.
# shortcut: httpLogging set in a site's own web.config is not read, only applicationHost.config (server level and <location>).
function Get-IisLogSettingGap($Cfg) {
    if (-not $Cfg) { return }
    $hl = @(@{ Scope = 'server'; Node = $Cfg.SelectSingleNode('/configuration/system.webServer/httpLogging') }) +
        @(foreach ($loc in $Cfg.SelectNodes('/configuration/location')) {
            @{ Scope = $(if ($loc.GetAttribute('path')) { "location '$($loc.GetAttribute('path'))'" } else { 'location (all sites)' }); Node = $loc.SelectSingleNode('system.webServer/httpLogging') }
        })
    foreach ($h in $hl) {
        if (-not $h.Node) { continue }
        if ($h.Node.GetAttribute('dontLog') -eq 'true') { "$($h.Scope): httpLogging dontLog=""true"" leaves out every reply below 400, so the 206 replies are not logged; set dontLog to false" }
        switch ($h.Node.GetAttribute('selectiveLogging')) {
            'LogSuccessful' { "$($h.Scope): httpLogging selectiveLogging=""LogSuccessful"" logs only status 100-399, so the 404 staging requests are not logged; set it to LogAll" }
            'LogError' { "$($h.Scope): httpLogging selectiveLogging=""LogError"" logs only status 400-999, so the 206 replies are not logged; set it to LogAll" }
        }
    }
    $log = $Cfg.SelectSingleNode('/configuration/system.applicationHost/log')
    $mode = if ($log) { $log.GetAttribute('centralLogFileMode') } else { '' }
    # Central logging replaces the per-site log files, so their settings do not apply.
    if ($mode -eq 'CentralBinary') { return 'server: centralLogFileMode="CentralBinary" writes one binary log this script cannot read; use site or central W3C logging' }
    if ($mode -eq 'CentralW3C') {
        $cw = $log.SelectSingleNode('centralW3CLogFile')
        if ($cw -and $cw.GetAttribute('enabled') -eq 'false') { 'server: central W3C logging is turned off (centralW3CLogFile enabled="false"); turn it on' }
        return
    }
    $def = $Cfg.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/logFile')
    foreach ($s in $Cfg.SelectNodes('/configuration/system.applicationHost/sites/site')) {
        $lf = $s.SelectSingleNode('logFile')
        # A site attribute overrides the same attribute in siteDefaults.
        $attr = { param($n) $v = if ($lf) { $lf.GetAttribute($n) }; if (-not $v -and $def) { $v = $def.GetAttribute($n) }; "$v" }
        $name = "site '$($s.GetAttribute('name'))'"
        if ((& $attr 'enabled') -eq 'false') { "${name}: logging is off (logFile enabled=""false""); turn it on" }
        $fmt = & $attr 'logFormat'
        if ($fmt -and $fmt -ne 'W3C') { "${name}: logFormat=""$fmt""; this script reads W3C logs only, switch the site to W3C" }
        $target = & $attr 'logTargetW3C'
        if ($target -and $target -notmatch 'File') { "${name}: logTargetW3C=""$target"" sends the log to ETW only and writes no log file; add File" }
    }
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
# A 206 that sent more than a correct server can: the file's bytes for the logged ranges (all of the file when Range is not logged), plus
# 4 KB of headers and 256 bytes per multipart boundary. The over-read sends an extra part as long as the file (Equixly; HoneyLabs saw a body
# larger than the file). Not assessed when the file is unknown, missing, or written after the request (today's size says nothing then).
# Benign causes remain: overlapping ranges when Range is not logged, a module that transforms or compresses the response.
# shortcut: an over-read on a file under about 4 KB can stay below the slack.
function Get-Oversize($r, [scriptblock]$SizeOf) {
    if ($r.Status -ne '206') { return $null }
    $sent = 0L
    if (-not [long]::TryParse([string]$r.BytesSent, [ref]$sent)) { return $null }
    $f = Get-FileFact $r $SizeOf
    if (-not $f -or $f.Length -lt 0) { return $null }
    if ($f.LastWriteUtc -and $r.TimestampUtc -and $f.LastWriteUtc -gt $r.TimestampUtc) { return $null }
    $shape = Get-RangeShape $r.Range
    $body = if ($shape) { Get-RangeBodyLength $shape $f.Length } else { [long]$f.Length }
    $parts = if ($shape) { $shape.Count } else { 2 }
    if ($sent -le $body + 4096 + 256 * $parts) { return $null }
    [pscustomobject]@{ Sent = $sent; Size = [long]$f.Length; Expected = $body; RangeLogged = [bool]$shape }
}
# What on a range reply goes beyond its status: Win32 998 (Elastic), more bytes than the file can give, a trigger-shaped Range.
function Get-ReplyEvidence($r, [scriptblock]$SizeOf) {
    if ($r.Win32 -eq '998') { 'Win32 status 998 (ERROR_NOACCESS) on the reply (Elastic)' }
    $o = Get-Oversize $r $SizeOf
    if ($o) { "the reply sent $($o.Sent) bytes where a correct server sends at most $($o.Expected) of the $($o.Size)-byte file plus headers" }
    if (Test-OverreadRange $r.Range) { "its Range has the trigger shape ($(Get-ShortText $r.Range 80))" }
}
# I2B-LOG-008: two or more ranges, one starting at or past the end of the file, other than the open-ended pairs of I2B-LOG-005 / 007.
# The bug copies the range count before it drops the range it cannot satisfy (Equixly). Lupovis (2026-12-17) saw an operator send
# bytes=0-15, 999999999- and then a second range starting exactly at the file size; its rule: "a range starts at or beyond the end of the file".
function Test-PastEndRange($Shape, [long]$Size) {
    if (-not $Shape -or $Shape.Count -lt 2 -or $Shape.OpenPair -or $Size -lt 0) { return $false }
    [bool]@($Shape.Ranges | Where-Object { $null -ne $_.Start -and $_.Start -ge $Size }).Count
}
# The published indicators a log record matches (I2B-IOC-001 to 003, see $IocAddress): RuleId, Confidence, Text. Addresses are compared
# as logged (c-ip), as resolved (a trusted proxy's X-Forwarded-For) and as any X-Forwarded-For entry, IPv4-mapped IPv6 included.
function Get-IocMatch($r) {
    if ($r.UserAgent -match $IocAgentRx) { [pscustomobject]@{ RuleId = 'I2B-IOC-001'; Confidence = 'High'; Text = "user agent $(Get-ShortText $r.UserAgent 80)" } }
    $addrs = @(@($r.SourceIp, $r.ClientIp) + @("$($r.Xff)" -split ',' | ForEach-Object { ConvertTo-IpText $_ }) | Where-Object { $_ } | ForEach-Object { $_ -replace '^::ffff:(?=\d)', '' } | Sort-Object -Unique)
    foreach ($a in $addrs) { if ($IocAddress.ContainsKey($a)) { [pscustomobject]@{ RuleId = 'I2B-IOC-002'; Confidence = $IocAddress[$a][0]; Text = "address $a, $($IocAddress[$a][1])" } } }
    if ($r.Query -match $IocQueryRx) { [pscustomobject]@{ RuleId = 'I2B-IOC-003'; Confidence = 'Low'; Text = "query string $(Get-ShortText $r.Query 80)" } }
}

# The IIS2Bleed log hunt. Returns finding rows (New-HuntRow); the caller reports them. Requests are paired per client AND site.
# $SizeOf (optional): see Get-FileFact. $TrustedNets: parsed -TrustedProxy (see Resolve-ClientIdentity).
# I2B-LOG-001  a staging request that can have cached a protected file (iis2bleed.com, Kudelski, Elastic), then a 206 to the same client on
#              the same site within $StrongSeconds (30 s, Elastic's window). High; confidence High only with evidence on the reply beyond
#              its status (Get-ReplyEvidence), else Moderate. A 206 alone is never confirmation.
# I2B-LOG-002  the same pair $StrongSeconds to $WindowSeconds apart (600 s: ionsec and PenTestIT use 5 min, HoneyLabs about 10).
#              High / Moderate with reply evidence, else Medium / Low: never High on an address and a status alone.
#              For both: an Uncertain client identity (a shared proxy address) gives Medium / Low, or High / Moderate with reply evidence.
#              A reply logged as HTTP/1.x (cs-version) cannot be the over-read, which needs HTTP/2 or HTTP/3: Medium / Low.
#              A later POST to an .aspx page is reported with it (the forged-ViewState step is one unauthenticated POST).
# I2B-LOG-003  a staging request without a paired reply: a protected short name is Medium (recon or an attempt), the rest Info (scanners).
# I2B-LOG-004  a suspicious HTTP.sys range response without a paired staging request, one row per client and site listing each condition
#              seen: replies with Win32 998 (a 200 with 998 counts here only: one community lab saw malformed range replies logged as 200),
#              a 206 larger than the file and its ranges, four or more 206 within 60 s for one static file of 4 KB up to the file-cache
#              limit ($MaxCachedBytes: 256 KB unless the server raised it, see Get-FileCacheLimit). Medium; confidence
#              Low for one condition, Moderate for two or more.
# I2B-LOG-005  a logged Range value with the trigger shape: High / High, an attempt (exposure scanners send it too); Medium / Moderate
#              when every such request was HTTP/1.x. Distinct second offsets are listed: the tools sweep them (Elastic: 256, 512, 1024,
#              2048 on one file).
# I2B-LOG-007  a logged Range with two open-ended ranges, the first starting BEFORE the second: not the trigger order, but the shape Lupovis'
#              audit check sends to a favicon under 4 KB, and that ionsec and ET 2072942 match. Medium / Low: a probe, never a leak on its own.
# I2B-LOG-006  no pair in order, but a 206 logged at most $SkewSeconds (2 s) BEFORE a caching staging request of the same client and site.
#              IIS writes a line when the request completes and HTTP/2 runs requests side by side, so the order in the log can flip; Elastic
#              pairs +/-30 s. One vendor, and not the attack order on its face: Medium, confidence Moderate with reply evidence, else Low.
# I2B-LOG-008  a logged Range with two or more ranges, one starting at or past the end of the file on disk (Test-PastEndRange). Medium,
#              Moderate over HTTP/2 or HTTP/3, Low when the protocol is not logged; Info when every such request was HTTP/1.x (scanners
#              send bytes=0-64,1000000000-1000000064 over HTTP/1.1, Lupovis).
# I2B-IOC-001 to 003  a published indicator (Get-IocMatch): Medium, confidence per indicator. One row per indicator kind, client and site.
function Find-Iis2BleedLogHit {
    param([string[]]$Files, [datetime]$SinceUtc, [hashtable]$SeenFields, [scriptblock]$SizeOf, $TrustedNets,
        [int]$WindowSeconds = 600, [int]$StrongSeconds = 30, [int]$SkewSeconds = 2, [int]$MaxRows = 10, [int]$MaxClients = 250, [int]$MaxRecords = 500000,
        [long]$MaxCachedBytes = 256KB)
    $rows = New-Object System.Collections.Generic.List[object]
    # shortcut: at most $MaxRecords prefiltered lines are analysed (memory); a coverage row says so. Raise it for very busy servers.
    $pass1 = @(Select-W3CRecord $Files $LogPrefilter $SinceUtc $SeenFields $TrustedNets | Select-Object -First ($MaxRecords + 1))
    if ($pass1.Count -gt $MaxRecords) {
        $pass1 = @($pass1 | Select-Object -First $MaxRecords)
        $rows.Add((New-HuntRow 'IIS log coverage' 'Info' 'CoverageGap' 'Low' 'I2B-COV-016' "More than $MaxRecords candidate log lines; only the first $MaxRecords were analysed. Run again with a later -Since to cover the rest."))
    }
    $stageBy = Group-ByContext @($pass1 | Where-Object { Test-StagingRequest $_ })
    # Second pass, only for clients whose staging request can have cached a file, and only their range replies and POSTs.
    # shortcut: at most $MaxClients client and site pairs (protected short names first) so the address regex stays small; the rest are reported uncorrelated.
    $cand = @($stageBy.Keys | Where-Object { @($stageBy[$_] | Where-Object { Test-CachingStage $_ $SizeOf }).Count } |
        Sort-Object { @($stageBy[$_] | Where-Object { $_.UriStem -match $ProtectedShortRx }).Count } -Descending)
    $keys = @($cand | Select-Object -First $MaxClients)
    if ($cand.Count -gt $MaxClients) { $rows.Add((New-HuntRow 'IIS log coverage' 'Info' 'CoverageGap' 'Low' 'I2B-COV-017' "$($cand.Count) client and site pairs sent staging requests; only $MaxClients were checked for a following range reply.")) }
    $restBy = @{}
    if ($keys.Count) {
        $want = @{}; foreach ($k in $keys) { $want[$k] = $true }
        $ips = @($keys | ForEach-Object { $stageBy[$_][0].ClientIp } | Sort-Object -Unique)
        # the lookahead rejects most lines before the address alternation runs; the context key check below is exact
        $rx = '^(?=.*\s(?:206|POST)(?:\s|$)).*?(?<![\w.:])(?:' + (($ips | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?![\w.])'
        $restBy = Group-ByContext @(Select-W3CRecord $Files $rx $SinceUtc $null $TrustedNets |
            Where-Object { $want.ContainsKey((Get-ContextKey $_)) -and (($_.Status -eq '206') -or ($_.Method -eq 'POST' -and $_.UriStem -match '\.aspx$')) } | Select-Object -First $MaxRecords)
    }
    $correlated = @{}; $probes = New-Object System.Collections.Generic.List[string]; $otherStage = 0
    foreach ($k in $stageBy.Keys) {
        $s = @($stageBy[$k] | Where-Object { $_.TimestampUtc -and (Test-CachingStage $_ $SizeOf) } | Sort-Object TimestampUtc)
        $rest = @(if ($restBy.ContainsKey($k)) { $restBy[$k] | Where-Object TimestampUtc | Sort-Object TimestampUtc })
        $p = @($rest | Where-Object { $_.Status -eq '206' })
        $best = $null; $i = -1
        foreach ($b in $p) {
            # latest caching staging request at or before this reply (sorted sweep, linear); a reply before every staging request does not count
            while ($i + 1 -lt $s.Count -and $s[$i + 1].TimestampUtc -le $b.TimestampUtc) { $i++ }
            if ($i -lt 0) { continue }
            $gap = ($b.TimestampUtc - $s[$i].TimestampUtc).TotalSeconds
            if ($gap -gt $WindowSeconds) { continue }
            $ev = @(Get-ReplyEvidence $b $SizeOf)
            $near = $gap -le $StrongSeconds
            # prefer evidence within 30 s, then evidence, then 30 s, then the shortest gap
            $score = 4 * [int]($ev.Count -gt 0 -and $near) + 2 * [int]($ev.Count -gt 0) + [int]$near
            if ($null -eq $best -or $score -gt $best.Score -or ($score -eq $best.Score -and $gap -lt $best.Gap)) { $best = [pscustomobject]@{ Stage = $s[$i]; Reply = $b; Gap = $gap; Evidence = $ev; Near = $near; Score = $score } }
        }
        $flip = $null
        if (-not $best -and $SkewSeconds -gt 0) {
            # I2B-LOG-006: a reply logged just before a caching staging request (log order flipped by completion time)
            foreach ($b in $p) {
                $after = @($s | Where-Object { $_.TimestampUtc -gt $b.TimestampUtc -and ($_.TimestampUtc - $b.TimestampUtc).TotalSeconds -le $SkewSeconds })
                if (-not $after.Count) { continue }
                $ev = @(Get-ReplyEvidence $b $SizeOf); $skew = ($after[0].TimestampUtc - $b.TimestampUtc).TotalSeconds
                if ($null -eq $flip -or ($ev.Count -and -not $flip.Evidence.Count) -or ([bool]$ev.Count -eq [bool]$flip.Evidence.Count -and $skew -lt $flip.Skew)) { $flip = [pscustomobject]@{ Stage = $after[0]; Reply = $b; Skew = $skew; Evidence = $ev } }
            }
        }
        $r0 = $stageBy[$k][0]
        if ($flip) {
            $correlated[$k] = $true
            $marked = $flip.Evidence.Count -gt 0
            $unsure = @($flip.Stage, $flip.Reply | Where-Object { $_.Trust -eq 'Uncertain' })
            $h1 = "$($flip.Reply.Version)" -match '^HTTP/1'
            $notes = @(if ($marked) { 'evidence on the reply: ' + ($flip.Evidence -join '; ') } else { 'no evidence on the reply beyond its status (a 206 alone is not confirmation)' })
            if ($h1) { $notes += "the reply was $($flip.Reply.Version), which does not reach the bug (HTTP/2 or HTTP/3 only)" }
            if ($unsure.Count) { $notes += "client identity uncertain: $($unsure[0].TrustNote)" }
            $rows.Add((New-HuntRow 'IIS log: range reply logged just before a staging request' 'Medium' $(if ($marked) { 'PotentialDataExfiltration' } else { 'ExploitationAttempt' }) $(if ($marked -and -not $h1 -and -not $unsure.Count) { 'Moderate' } else { 'Low' }) 'I2B-LOG-006' `
                "$(Get-ClientText $r0) got a range reply logged $([math]::Round($flip.Skew)) s before a staging request for a protected file: [$(Format-LogRecord $flip.Reply)] then [$(Format-LogRecord $flip.Stage)]. IIS logs a request when it completes and HTTP/2 runs requests side by side, so the two can be logged out of order (Elastic pairs them within 30 s either way); $($notes -join '; '). Not the published order on its face: review it with the requests around it." `
                @{ ClientIp = $r0.ClientIp; SiteKey = $r0.SiteKey; TimeUtc = $flip.Stage.TimestampUtc; Trust = $(if ($unsure.Count) { 'Uncertain' } else { $r0.Trust }) }))
        } elseif ($best) {
            $correlated[$k] = $true
            $t = $best.Reply.TimestampUtc
            $posts = @($rest | Where-Object { $_.Method -eq 'POST' -and $_.TimestampUtc -ge $t -and ($_.TimestampUtc - $t).TotalSeconds -le $WindowSeconds })
            $unsure = @($best.Stage, $best.Reply | Where-Object { $_.Trust -eq 'Uncertain' })
            $h1 = "$($best.Reply.Version)" -match '^HTTP/1'
            $marked = $best.Evidence.Count -gt 0
            $sev, $conf = if ($h1) { 'Medium', 'Low' }
                elseif ($unsure.Count) { if ($marked) { 'High', 'Moderate' } else { 'Medium', 'Low' } }
                elseif ($marked) { 'High', $(if ($best.Near) { 'High' } else { 'Moderate' }) }
                elseif ($best.Near) { 'High', 'Moderate' }
                else { 'Medium', 'Low' }
            # IIS caches a file on its second request (iis2bleed.com); the researchers' chain sends GET /WEB~1.CON twice, Threadlinqs pairs 2+ short-name 404s
            $primed = @($stageBy[$k] | Where-Object { $_.UriStem -eq $best.Stage.UriStem -and $_.TimestampUtc -and $_.TimestampUtc -le $t }).Count
            if ($primed -ge 2 -and $conf -eq 'Low' -and -not $h1 -and -not $unsure.Count) { $conf = 'Moderate' }
            $notes = @(if ($marked) { 'evidence on the reply: ' + ($best.Evidence -join '; ') } else { 'no evidence on the reply beyond its status (a 206 alone is not confirmation)' })
            if ($primed -ge 2) { $notes += "the client asked for $(Get-ShortText $best.Stage.UriStem 80) $primed times before the reply: IIS caches a file on its second request, as in the published chain" }
            $notes += if ($h1) { "the reply was $($best.Reply.Version), which does not reach the bug (HTTP/2 or HTTP/3 only)" } elseif ($best.Reply.Version) { "protocol $($best.Reply.Version)" } else { 'protocol not logged (cs-version)' }
            if ($unsure.Count) { $notes += "client identity uncertain: $($unsure[0].TrustNote)" }
            if ($posts.Count) { $notes += "it then sent $($posts.Count) POST(s) to .aspx pages, first [$(Format-LogRecord $posts[0])]: the forged-ViewState step is one such POST, see step 6" }
            $within = if ($best.Near) { "$StrongSeconds s" } else { "$WindowSeconds s" }
            $rows.Add((New-HuntRow 'IIS log: staging request then range reply (IIS2Bleed pattern)' $sev $(if ($marked) { 'PotentialDataExfiltration' } else { 'ExploitationAttempt' }) $conf $(if ($best.Near) { 'I2B-LOG-001' } else { 'I2B-LOG-002' }) `
                "$(Get-ClientText $r0) asked for a protected file that IIS caches before refusing it, then got a range reply $([math]::Round($best.Gap)) s later (within $within): [$(Format-LogRecord $best.Stage)] then [$(Format-LogRecord $best.Reply)]. Staging requests: $($stageBy[$k].Count), range replies: $($p.Count); $($notes -join '; '). This matches the published leak sequence; it does not show which bytes were returned." `
                @{ ClientIp = $r0.ClientIp; SiteKey = $r0.SiteKey; TimeUtc = $t; Trust = $(if ($unsure.Count) { 'Uncertain' } else { $r0.Trust }) }))
        } elseif (@($stageBy[$k] | Where-Object { $_.UriStem -match $ProtectedShortRx }).Count) {
            $first = @($stageBy[$k] | Where-Object { $_.UriStem -match $ProtectedShortRx })[0]
            $probes.Add("$(Get-ClientText $r0), $($stageBy[$k].Count) staging request(s), first protected short name: [$(Format-LogRecord $first)]")
        } else { $otherStage += $stageBy[$k].Count }
    }
    foreach ($d in @($probes | Select-Object -First $MaxRows)) {
        $rows.Add((New-HuntRow 'IIS log: 8.3 short name of a protected file requested' 'Medium' 'ExploitationAttempt' 'Moderate' 'I2B-LOG-003' `
            "$d. No range reply to this client on the same site within $WindowSeconds s. Win32 status 0 means the short name exists, 2 a guess; 404.5 means a ""~"" rule refused it. 8.3 scanners also send these (recon or an attempt)."))
    }
    if ($probes.Count -gt $MaxRows) { $rows.Add((New-HuntRow 'IIS log: 8.3 short name of a protected file requested' 'Medium' 'ExploitationAttempt' 'Moderate' 'I2B-LOG-003' "$($probes.Count - $MaxRows) more client(s) not listed.")) }
    if ($otherStage) {
        $rows.Add((New-HuntRow 'IIS log: 8.3 short-name or config requests' 'Info' 'Context' 'Low' 'I2B-LOG-003' "$otherStage other short-name or config/backup request(s) answered 404 without a range reply to the same client on the same site (scanners do this)."))
    }
    # I2B-LOG-004: conditions per client and site, for requests not already in a paired row.
    $loose = @($pass1 | Where-Object { -not $correlated.ContainsKey((Get-ContextKey $_)) })
    $cond = @{}; $firstOf = @{}
    $note = { param($r, [string]$Text) $k = Get-ContextKey $r; if (-not $cond.ContainsKey($k)) { $cond[$k] = New-Object System.Collections.Generic.List[string]; $firstOf[$k] = $r }; $cond[$k].Add($Text) }
    foreach ($g in @($loose | Where-Object { $_.ClientIp -and $_.Win32 -eq '998' -and $_.Status -in '200', '206' } | Group-Object { Get-ContextKey $_ })) {
        $n200 = @($g.Group | Where-Object { $_.Status -eq '200' }).Count
        & $note $g.Group[0] ("$($g.Count) reply(s) with Win32 status 998 (ERROR_NOACCESS), first [$(Format-LogRecord $g.Group[0])]; Elastic uses a 206 with this status as the over-read side of its rule (one vendor)" + $(if ($n200) { "; $n200 of them logged as 200 (one community lab saw malformed range replies logged that way)" }))
    }
    $over = @(foreach ($r in $loose) { if ($r.ClientIp -and $r.Status -eq '206') { $o = Get-Oversize $r $SizeOf; if ($o) { [pscustomobject]@{ R = $r; O = $o } } } })
    foreach ($g in @($over | Group-Object { Get-ContextKey $_.R })) {
        $f = $g.Group[0]
        & $note $f.R ("$($g.Count) 206 reply(s) larger than the file and its ranges, first [$(Format-LogRecord $f.R)]: $($f.O.Sent) bytes sent where a correct server sends at most $($f.O.Expected) of the $($f.O.Size)-byte file plus headers" + $(if (-not $f.O.RangeLogged) { ' (Range not logged, so overlapping ranges cannot be ruled out)' }))
    }
    foreach ($g in @($loose | Where-Object { $_.ClientIp -and $_.Status -eq '206' -and $_.TimestampUtc -and $_.UriStem -match ('\.(?:' + $VehicleExt + ')$') } | Group-Object { (Get-ContextKey $_) + '|' + $_.UriStem })) {
        $t = @($g.Group | Sort-Object TimestampUtc); $j = 0; $max = 0
        for ($x = 0; $x -lt $t.Count; $x++) {
            while (($t[$x].TimestampUtc - $t[$j].TimestampUtc).TotalSeconds -gt 60) { $j++ }
            $max = [math]::Max($max, $x - $j + 1)
        }
        if ($max -lt 4) { continue }
        $f = Get-FileFact $t[0] $SizeOf
        # the tools use vehicles of 4 KB to 256 KB (iis2bleed.com); 256 KB is the default file-cache limit, so a server that raised it ($MaxCachedBytes) can cache larger ones
        if ($f -and $f.Length -ge 0 -and ($f.Length -lt 4KB -or $f.Length -gt $MaxCachedBytes)) { continue }
        & $note $t[0] "$max partial responses for $(Get-ShortText $t[0].UriStem 200) within 60 s ($($t.Count) in total), first [$(Format-LogRecord $t[0])]; the public tools sweep several ranges over one cached file of 4 KB to $([math]::Round($MaxCachedBytes / 1KB)) KB, browsers rarely ask for parts of small files"
    }
    foreach ($g in @($loose | Where-Object { $_.ClientIp -and $_.Status -eq '206' -and $_.UriStem -match $StartImageRx } | Group-Object { Get-ContextKey $_ })) {
        & $note $g.Group[0] "$($g.Count) partial response(s) for the default IIS start image, first [$(Format-LogRecord $g.Group[0])]; it is the first vehicle a public IIS2Bleed tool tries (Lupovis), and browsers do not ask for parts of it"
    }
    $susp = @($cond.Keys | Sort-Object { $cond[$_].Count } -Descending)
    foreach ($k in @($susp | Select-Object -First $MaxRows)) {
        $c = $cond[$k]; $r0 = $firstOf[$k]; $n = 0
        $list = ($c | ForEach-Object { $n++; "($n) $_" }) -join ' '
        $etype = if (@($c | Where-Object { $_ -match 'larger than the file' }).Count) { 'PotentialDataExfiltration' } else { 'ExploitationAttempt' }
        $rows.Add((New-HuntRow 'IIS log: suspicious HTTP.sys range response' 'Medium' $etype $(if ($c.Count -ge 2) { 'Moderate' } else { 'Low' }) 'I2B-LOG-004' `
            ("$(Get-ClientText $r0), without a paired staging request. Conditions observed ($($c.Count)): $list." + $(if ($r0.Trust -eq 'Uncertain') { " Client identity uncertain: $($r0.TrustNote)." }) + ' Each condition alone has benign causes; together they make an over-read more likely.') `
            @{ ClientIp = $r0.ClientIp; SiteKey = $r0.SiteKey; TimeUtc = $r0.TimestampUtc }))
    }
    if ($susp.Count -gt $MaxRows) { $rows.Add((New-HuntRow 'IIS log: suspicious HTTP.sys range response' 'Medium' 'ExploitationAttempt' 'Low' 'I2B-LOG-004' "$($susp.Count - $MaxRows) more client(s) not listed.")) }
    foreach ($g in @($pass1 | Where-Object { $_.ClientIp -and (Test-OverreadRange $_.Range) } | Group-Object { Get-ContextKey $_ } | Select-Object -First $MaxRows)) {
        $f = $g.Group[0]
        $h1 = @($g.Group | Where-Object { "$($_.Version)" -match '^HTTP/1' }).Count -eq $g.Count
        $answers = (@($g.Group | ForEach-Object { "$($_.Status)$(if ($_.Win32) { '/' + $_.Win32 })" }) | Sort-Object -Unique) -join ', '
        $offs = @($g.Group | ForEach-Object { (Get-RangeShape $_.Range).Ranges[1].Start } | Sort-Object -Unique)
        $sweep = if ($offs.Count -gt 1) { " Second offsets: $(($offs | Select-Object -First 10) -join ', ')$(if ($offs.Count -gt 10) { ', ...' }) ($($offs.Count) distinct: the tools sweep them over one file)." } else { '' }
        $proto = if ($h1) { ' All were HTTP/1.x, which does not reach the bug.' } elseif (-not $f.Version) { ' Protocol not logged (cs-version).' } else { " Protocol $($f.Version)." }
        $rows.Add((New-HuntRow 'IIS log: Range header with the IIS2Bleed trigger shape' $(if ($h1) { 'Medium' } else { 'High' }) 'ExploitationAttempt' $(if ($h1) { 'Moderate' } else { 'High' }) 'I2B-LOG-005' `
            "$(Get-ClientText $f): $($g.Count) request(s) with two open-ended ranges, the first starting after the second, first [$(Format-LogRecord $f) Range=$(Get-ShortText $f.Range 80)]. Answers (status/win32): $answers.$sweep$proto This is an attempt (exposure scanners send it too); it does not show memory was returned." `
            @{ ClientIp = $f.ClientIp; SiteKey = $f.SiteKey; TimeUtc = $f.TimestampUtc }))
    }
    foreach ($g in @($pass1 | Where-Object { $_.ClientIp -and $_.Range -and -not (Test-OverreadRange $_.Range) } | Where-Object { $s = Get-RangeShape $_.Range; $s -and $s.OpenPair } | Group-Object { Get-ContextKey $_ } | Select-Object -First $MaxRows)) {
        $f = $g.Group[0]
        $answers = (@($g.Group | ForEach-Object { "$($_.Status)$(if ($_.Win32) { '/' + $_.Win32 })" }) | Sort-Object -Unique) -join ', '
        $rows.Add((New-HuntRow 'IIS log: Range header with two open-ended ranges (probe shape)' 'Medium' 'ExploitationAttempt' 'Low' 'I2B-LOG-007' `
            "$(Get-ClientText $f): $($g.Count) request(s) with two open-ended ranges, the first starting before the second, first [$(Format-LogRecord $f) Range=$(Get-ShortText $f.Range 80)]. Answers (status/win32): $answers. Not the trigger order, but the shape a public audit check sends to a file smaller than its second offset (Lupovis); no browser sends it. A probe: check the answers for Win32 998 and step 5 for a crash." `
            @{ ClientIp = $f.ClientIp; SiteKey = $f.SiteKey; TimeUtc = $f.TimestampUtc }))
    }
    $pastEnd = @($pass1 | Where-Object { $_.ClientIp -and $_.Range } | Where-Object { $ff = Get-FileFact $_ $SizeOf; $ff -and (Test-PastEndRange (Get-RangeShape $_.Range) $ff.Length) })
    foreach ($g in @($pastEnd | Group-Object { Get-ContextKey $_ } | Select-Object -First $MaxRows)) {
        $f = $g.Group[0]
        $h1 = @($g.Group | Where-Object { "$($_.Version)" -match '^HTTP/1' }).Count -eq $g.Count
        $answers = (@($g.Group | ForEach-Object { "$($_.Status)$(if ($_.Win32) { '/' + $_.Win32 })" }) | Sort-Object -Unique) -join ', '
        $sev, $etype, $conf = if ($h1) { 'Info', 'Context', 'Low' } elseif ($f.Version) { 'Medium', 'ExploitationAttempt', 'Moderate' } else { 'Medium', 'ExploitationAttempt', 'Low' }
        $proto = if ($h1) { ' All were HTTP/1.x, which does not reach the bug (scanners send such ranges over HTTP/1.1).' } elseif (-not $f.Version) { ' Protocol not logged (cs-version).' } else { " Protocol $($f.Version)." }
        $rows.Add((New-HuntRow 'IIS log: Range header with a range past the end of the file' $sev $etype $conf 'I2B-LOG-008' `
            "$(Get-ClientText $f): $($g.Count) request(s) with two or more ranges, one starting at or past the end of the file on disk, first [$(Format-LogRecord $f) Range=$(Get-ShortText $f.Range 80)]. Answers (status/win32): $answers.$proto The bug copies the range count before it drops the range it cannot satisfy (Equixly); Lupovis saw an IIS2Bleed operator send bytes=0-15, 999999999- and then a range starting at the file size. An attempt: it does not show memory was returned." `
            @{ ClientIp = $f.ClientIp; SiteKey = $f.SiteKey; TimeUtc = $f.TimestampUtc }))
    }
    $iocWhy = @{
        'I2B-IOC-001' = @('IIS log: user agent of a published IIS2Bleed tool', 'Lupovis (2026-12-17) found the user agent iis2bleed-audit/2.0 on every request of an IIS2Bleed tool on an attacker''s server; a user agent that names the bug is reported with it. Authorised scanners can run the same tool. A staging request and a 206 with evidence from the same client (pattern rows above) mean a likely leak.')
        'I2B-IOC-002' = @('IIS log: request from an address tied to IIS2Bleed', 'Rented servers change hands: compare the time with the dates Lupovis gives before acting on it, and look at what this client asked for.')
        'I2B-IOC-003' = @('IIS log: query parameter of a published IIS2Bleed operator', 'Lupovis (2026-12-17) saw an IIS2Bleed operator add a parameter made of "i" and its task number, with a step label and a Unix time, to every request (i45243=r1_benign_<time>), which also defeats caches. One operator''s habit: weak on its own.')
    }
    $iocHits = @(foreach ($r in $pass1) { foreach ($i in @(Get-IocMatch $r)) { [pscustomobject]@{ R = $r; I = $i } } })
    foreach ($g in @($iocHits | Group-Object { "$($_.I.RuleId)|$(Get-ContextKey $_.R)" } | Select-Object -First (3 * $MaxRows))) {
        $f = $g.Group[0]; $r = $f.R
        $answers = (@($g.Group | ForEach-Object { "$($_.R.Status)$(if ($_.R.Win32) { '/' + $_.R.Win32 })" }) | Sort-Object -Unique) -join ', '
        $rows.Add((New-HuntRow $iocWhy[$f.I.RuleId][0] 'Medium' 'ExploitationAttempt' $f.I.Confidence $f.I.RuleId `
            "$(Get-ClientText $r): $($g.Count) request(s) with $($f.I.Text), first [$(Format-LogRecord $r)]. Answers (status/win32): $answers. $($iocWhy[$f.I.RuleId][1])" `
            @{ ClientIp = $r.ClientIp; SiteKey = $r.SiteKey; TimeUtc = $r.TimestampUtc }))
    }
    $rows
}

# I2B-CHAIN-001 / 002: ties step 4 to step 6 by time. The published chain is staging request -> range reply -> POST to an ASP.NET page ->
# ViewState event 1316 -> process started by w3wp.exe -> web shell. Stages reported: suspected information disclosure (a paired range reply; a trigger-shaped Range alone is an attempt),
# possible stolen-key reuse (a 1316 after it), post-exploitation (a w3wp.exe child after it), a local artifact (a new page; with code
# markers a confirmed artifact whose origin is not established). Order in time is overlap, not cause. Without request evidence nothing is
# attributed to IIS2Bleed: NemesIIS (CVE-2026-142748) and other ViewState attacks leave the same traces.
# $ViewStates: TimeUtc, ClientIp, Strong. $Children: TimeUtc, Name, Shell. $Pages: TimeUtc, Path, Strong.
function Get-ChainFinding($LogRows, $ViewStates, $Children, $Pages) {
    $vs = @($ViewStates | Where-Object { $_ } | Sort-Object TimeUtc); $ch = @($Children | Where-Object { $_ } | Sort-Object TimeUtc); $pg = @($Pages | Where-Object { $_ } | Sort-Object TimeUtc)
    $leaks = @($LogRows | Where-Object { $_.RuleId -in 'I2B-LOG-001', 'I2B-LOG-002', 'I2B-LOG-005', 'I2B-LOG-006', 'I2B-LOG-008', 'I2B-IOC-001', 'I2B-IOC-002' -and $_.Severity -ne 'Info' -and $_.TimeUtc } | Sort-Object TimeUtc)
    if (-not $leaks.Count) {
        if ($vs.Count + $ch.Count + $pg.Count) {
            New-HuntRow 'Chain: post-exploitation without IIS2Bleed request evidence' 'Info' 'Context' 'Low' 'I2B-CHAIN-002' `
                "Step 6 found $($vs.Count) ViewState event(s), $($ch.Count) process(es) started by w3wp.exe and $($pg.Count) new or changed page(s), but the IIS logs show no IIS2Bleed request (rules I2B-LOG-001, 002, 005, 006, 008, I2B-IOC-001, 002). They are not attributed to IIS2Bleed: NemesIIS (CVE-2026-142748) and other ViewState attacks leave the same traces, and a key can leak in other ways. Missing log fields can also hide the requests (see Telemetry coverage)."
        }
        return
    }
    foreach ($l in @($leaks | Select-Object -First 10)) {
        $t = $l.TimeUtc
        $v = @($vs | Where-Object { $_.TimeUtc -ge $t }); $same = @($v | Where-Object { $_.ClientIp -and $_.ClientIp -eq $l.ClientIp })
        $c = @($ch | Where-Object { $_.TimeUtc -ge $t }); $p = @($pg | Where-Object { $_.TimeUtc -ge $t })
        if (-not ($v.Count + $c.Count + $p.Count)) { continue }
        $first = switch ($l.RuleId) { { $_ -in 'I2B-LOG-005', 'I2B-LOG-008' } { 'exploit-shaped request, no paired reply' } 'I2B-LOG-006' { 'possible information disclosure, logged out of order' } 'I2B-IOC-001' { 'request from a published IIS2Bleed tool' } 'I2B-IOC-002' { 'request from an address tied to IIS2Bleed' } default { 'suspected information disclosure' } }
        $stages = @("$first ($($l.RuleId), $($t.ToString('yyyy-MM-dd HH:mm:ss'))Z, client $($l.ClientIp))")
        if ($v.Count) { $stages += "possible stolen-key reuse: $($v.Count) ViewState event(s) 1316 after it, $($same.Count) from the same client" + $(if (@($v | Where-Object { $_.Strong }).Count) { ', with a deserialization payload' }) }
        if ($c.Count) { $stages += "post-exploitation: $($c.Count) process(es) started by w3wp.exe after it, first $($c[0].Name) at $($c[0].TimeUtc.ToString('yyyy-MM-dd HH:mm:ss'))Z" }
        if ($p.Count) { $stages += "local artifact: $($p.Count) new or changed page(s) after it, first $($p[0].Path)" + $(if (@($p | Where-Object { $_.Strong }).Count) { ' (code markers: a confirmed local artifact, its origin not established)' }) }
        $sev = if ($same.Count -or @($v | Where-Object { $_.Strong }).Count -or @($c | Where-Object { $_.Shell }).Count -or @($p | Where-Object { $_.Strong }).Count) { 'High' } else { 'Medium' }
        New-HuntRow 'Chain: IIS2Bleed leak then use of a key' $sev $(if ($c.Count -or $p.Count) { 'PostExploitationActivity' } else { 'ExploitationAttempt' }) $(if ($same.Count -and $l.Trust -ne 'Uncertain') { 'Moderate' } else { 'Low' }) 'I2B-CHAIN-001' `
            ('Stages in time order: ' + ($stages -join ' -> ') + '. Order in time is not proof of cause; the same client sending the ViewState is the strongest link. If this holds, rotate the machineKey and treat the server as a likely compromise (step 6 rows).')
    }
}

# Which telemetry the hunt had (I2B-COV-001 to 014). A missing source is a coverage gap, never a negative finding. Core: without it the
# hunt cannot reliably establish whether exploitation occurred; a missing core source also sets exit code 3.
# $LogsExpected: IIS is installed or log files were found, so W3C logs should exist.
function Get-TelemetryCoverage([hashtable]$SeenFields, [bool]$LogsExpected, [bool]$TrustedProxy, [bool]$Has4688, [bool]$HasSysmon, [bool]$HasAppLog, [bool]$HasCrashData) {
    $w3c = [bool]$SeenFields.Count
    $xff = $SeenFields.ContainsKey('X-Forwarded-For') -or $SeenFields.ContainsKey('cs(X-Forwarded-For)')
    $items = @(
        @{ Id = '001'; Name = 'W3C IIS logs with a #Fields: line'; Ok = $w3c; Core = $LogsExpected; Fix = 'switch every site to W3C logging and keep the logs for the hunt window' }
        @{ Id = '002'; Log = 1; Name = 'c-ip (client address)'; Ok = $SeenFields.ContainsKey('c-ip'); Core = $true; Fix = 'enable the Client IP Address field' }
        @{ Id = '003'; Log = 1; Name = 'cs-uri-stem (requested path)'; Ok = $SeenFields.ContainsKey('cs-uri-stem'); Core = $true; Fix = 'enable the URI Stem field' }
        @{ Id = '004'; Log = 1; Name = 'sc-status'; Ok = $SeenFields.ContainsKey('sc-status'); Core = $true; Fix = 'enable the Protocol Status field' }
        @{ Id = '005'; Log = 1; Name = 'sc-substatus'; Ok = $SeenFields.ContainsKey('sc-substatus'); Core = $false; Fix = 'enable Protocol Substatus: it tells a refused short name (404.5) and split configs (404.7) apart' }
        @{ Id = '006'; Log = 1; Name = 'sc-win32-status'; Ok = $SeenFields.ContainsKey('sc-win32-status'); Core = $true; Fix = 'enable Win32 Status: 0 shows the short name exists, 998 is the over-read marker' }
        @{ Id = '007'; Log = 1; Name = 'sc-bytes (bytes sent)'; Ok = $SeenFields.ContainsKey('sc-bytes'); Core = $false; Fix = 'enable Bytes Sent: a 206 larger than its file cannot be seen without it' }
        @{ Id = '008'; Log = 1; Name = 'cs-version (protocol)'; Ok = $SeenFields.ContainsKey('cs-version'); Core = $false; Fix = 'enable Protocol Version: HTTP/2 and HTTP/3 replies cannot be told from HTTP/1.1 without it' }
        @{ Id = '009'; Log = 1; Name = 'Range request header'; Ok = $SeenFields.ContainsKey('Range') -or $SeenFields.ContainsKey('cs(Range)'); Core = $false; Fix = 'IIS does not log it by default; in IIS Manager > Logging > Select Fields > Add Field, add a field named Range (source type Request Header, source Range). This script does not change IIS' }
        @{ Id = '010'; Log = 1; Name = 'trusted forwarded client identity'; Ok = $xff -and $TrustedProxy; Core = $false; Fix = $(if ($xff) { 'X-Forwarded-For is logged but -TrustedProxy was not given, so it is not used; pass your proxy addresses' } else { 'behind a proxy or load balancer, log X-Forwarded-For (custom field, Request Header) and run with -TrustedProxy' }) }
        @{ Id = '011'; Name = 'process creation events (Security 4688)'; Ok = $Has4688; Core = $true; Fix = 'turn on Audit Process Creation, with command lines' }
        @{ Id = '012'; Name = 'Sysmon process events'; Ok = $HasSysmon; Core = $false; Fix = 'Sysmon event 1 adds the parent image and command line' }
        @{ Id = '013'; Name = 'ASP.NET ViewState events (Application log, 1316)'; Ok = $HasAppLog; Core = $false; Fix = 'the Application log could not be read; ASP.NET health monitoring writes 1316 by default' }
        @{ Id = '014'; Name = 'HTTP.sys crash data (System log 1001, crash dumps)'; Ok = $HasCrashData; Core = $false; Fix = 'the System log could not be read or crash dumps are off (CrashDumpEnabled 0)' }
    )
    foreach ($c in $items) {
        if ($c.Log -and -not $w3c) { continue }   # field coverage is unknown without a W3C log; I2B-COV-001 says so
        $detail = if ($c.Ok) { "$($c.Name): available." } else { "$($c.Name): not available - $($c.Fix). Missing telemetry is a coverage gap, not a negative finding." }
        [pscustomobject]@{ RuleId = "I2B-COV-$($c.Id)"; Name = $c.Name; Ok = [bool]$c.Ok; Core = [bool]$c.Core; Detail = $detail }
    }
}

# ----------------------------------------------------------------- helpers
$Findings = New-Object System.Collections.Generic.List[object]
$SeenFinding = New-Object 'System.Collections.Generic.HashSet[string]'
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
    $Detail = Get-ShortText (Hide-Secret $Detail) 4000
    if (-not $SeenFinding.Add("$Severity|$Check|$Detail")) { return }   # the same finding twice (e.g. one process in 4688 and Sysmon) is one row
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

# -TrustedProxy: a wrong entry would silently change who counts as one client, so it stops the run.
# powershell.exe -File passes "a,b" as one string, so entries are also split on commas.
$TrustedNets = @(foreach ($t in @($TrustedProxy | ForEach-Object { "$_" -split '[,\s]+' } | Where-Object { $_ })) { $n = ConvertTo-IpNet $t; if (-not $n) { throw "-TrustedProxy: '$t' is not an IP address or CIDR range (a /0 range is refused)." }; $n })

Write-Host "Valystrum IIS2Bleed Hunt v1.5.0 - Copyright (c) 2026 Valystrum and contributors - MIT License" -ForegroundColor Cyan
Write-Host "IIS2Bleed (CVE-2026-145705) hunt on $env:COMPUTERNAME - window $($Since.ToString('yyyy-MM-dd')) to now" -ForegroundColor Cyan

# ================================================================= 1. Patch status
Write-Section '1. Patch status'
$os = Get-CimInstance Win32_OperatingSystem
$osBuild = [int]$os.BuildNumber
$ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).UBR
Add-Finding 'Patch' 'Info' "OS: $($os.Caption) build $osBuild.$ubr, last boot $($os.LastBootUpTime)" -RuleId I2B-PATCH-001
$needUbr = Get-FixedHttpSysRevision $osBuild ($os.ProductType -ne 1)
# MSRC revision 1.1 and the CISA KEV entry, both 2026-12-16 (docs/SOURCES.md).
$ExploitedText = 'It is exploited in the wild: Microsoft has "reliable evidence of exploitation" (MSRC revision 1.1) and CISA added it to the KEV catalog, both on 2026-12-16.'
$patched = $null   # $true at or above the fix, $false below it, $null when Microsoft lists no fix for this build
if ($needUbr -and $null -ne $ubr) {
    $patched = [int]$ubr -ge $needUbr
    if ($patched) { Add-Finding 'Patch' 'Info' "Windows $osBuild.$ubr is at or above the IIS2Bleed fix ($osBuild.$needUbr, $($FixKBs[$osBuild]); the December 10 out-of-band update also contains it)." -RuleId I2B-PATCH-001 }
    else { Add-Finding 'Patch' 'High' "Windows $osBuild.$ubr is BELOW the IIS2Bleed fix ($osBuild.$needUbr): install $($FixKBs[$osBuild]) or a later cumulative update (the December 10 out-of-band update also contains it), then restart. $ExploitedText" -RuleId I2B-PATCH-001 }
} elseif ($osBuild -lt 10240) {
    # Microsoft: HTTP/2 support is present in Windows 10 and Windows Server 2016 (IIS 10); the bug is in the HTTP/2 and HTTP/3 code.
    Add-Finding 'Patch' 'Info' "Microsoft lists no row for build $osBuild. Its HTTP.sys predates HTTP/2 (Windows 10 / Server 2016), so the published route does not apply." -RuleId I2B-PATCH-001
} else {
    $patched = $false
    Add-Finding 'Patch' 'Medium' "Microsoft lists no fix for build $osBuild (Server 2016, Windows 11 23H2 and older client releases have no row). The researchers found the bug in every HTTP.sys build they examined; Truesec says these builds cannot be cleared. Turn off HTTP/2 and HTTP/3 (step 2) or move to a supported build. $ExploitedText" -RuleId I2B-PATCH-001
}
# An installed update does nothing until the restart (Kudelski: restart required except for hotpatch KBs).
$pending = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
             'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') | Where-Object { Test-Path -LiteralPath $_ }
# PenTestIT's patch diff: the fix runs behind feature flag Feature_348054843 (the descriptor holds 65368475), and an override could turn it
# off. No source confirms the default or the override key, so only an override that names one of these IDs is reported; none found proves nothing.
$FixFeatureIds = '348054843', '65368475'
$ovr = @(foreach ($root in 'HKLM:\SYSTEM\CurrentControlSet\Control\FeatureManagement\Overrides', 'HKLM:\SYSTEM\CurrentControlSet\Policies\Microsoft\FeatureManagement\Overrides') {
    if (-not (Test-Path -LiteralPath $root)) { continue }
    $k = Get-Item -LiteralPath $root -ErrorAction SilentlyContinue
    foreach ($v in @($k.Property | Where-Object { $_ -in $FixFeatureIds })) { "$root value $v = $($k.GetValue($v))" }
    foreach ($s in @(Get-ChildItem -LiteralPath $root -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -in $FixFeatureIds })) { "$($s.Name) EnabledState = $($s.GetValue('EnabledState'))" }
})
if ($ovr.Count -and $patched -eq $true) { Add-Finding 'Patch' 'Medium' "A feature-management override names the ID of the IIS2Bleed fix's feature flag (PenTestIT patch diff): $($ovr -join '; '). If it disables the feature, the old HTTP.sys code runs despite the update, from the next start of HTTP.sys (the flag is read once when the driver starts). The EnabledState value is shown as found: its meaning is not documented by Microsoft. No Microsoft source documents this override: check how it got there." -EvidenceType Exposure -Confidence Low -RuleId I2B-PATCH-003 }
elseif ($ovr.Count) { Add-Finding 'Patch' 'Info' "A feature-management override names the ID of the IIS2Bleed fix's feature flag: $($ovr -join '; '). Remove it when the update is installed." -EvidenceType Context -RuleId I2B-PATCH-003 }
if ($pending -and $patched -eq $false) { Add-Finding 'Patch' 'Medium' 'A restart is pending. If it belongs to the December update, the old HTTP.sys is still running: restart the server.' -RuleId I2B-PATCH-002 }
elseif ($pending -and $patched) { Add-Finding 'Patch' 'Info' 'A restart is pending. If the fix was installed after the last boot shown above, the old HTTP.sys may still be running: restart the server.' -RuleId I2B-PATCH-002 }

# ================================================================= 2. HTTP/2 and HTTP/3
Write-Section '2. HTTP/2 and HTTP/3 (the attack surface)'
$httpParams = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
$reg = @{}
foreach ($n in 'EnableHttp2Tls', 'EnableHttp2Cleartext', 'EnableHttp3', 'EnableAltSvc') {
    $reg[$n] = if ($httpParams -and $httpParams.PSObject.Properties[$n]) { $httpParams.$n } else { $null }
    $shown = if ($null -eq $reg[$n]) { 'not set (Windows default)' } elseif ($reg[$n] -is [int]) { $reg[$n] } else { """$($reg[$n])"" (not a DWORD, treated as not set)" }
    Add-Finding 'HTTP.sys protocol setting' 'Info' "HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters\$n = $shown" -RuleId I2B-EXP-002
}
$protocolsOff = Test-ProtocolsDisabled $reg
# The IIS file cache the over-read reads past (Microsoft KB 954864). Its size limit sets which files steps 3 and 4 treat as cacheable.
$inetInfo = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\InetInfo\Parameters' -ErrorAction SilentlyContinue
$cacheReg = @{}
foreach ($n in 'MaxCachedFileSize', 'MaxCachedFileSizeInMB', 'DisableMemoryCache') { $cacheReg[$n] = if ($inetInfo -and $inetInfo.PSObject.Properties[$n]) { $inetInfo.$n } else { $null } }
$cacheLimit = Get-FileCacheLimit $cacheReg
$cacheSet = @(foreach ($n in 'MaxCachedFileSize', 'MaxCachedFileSizeInMB', 'DisableMemoryCache') {
    $v = $cacheReg[$n]
    if ($null -eq $v) { continue }
    if ($v -is [int]) { "$n = $v" } else { "$n = ""$v"" (not a DWORD, ignored)" }
})
$cacheText = if ($cacheSet) { "IIS file cache settings in HKLM\SYSTEM\CurrentControlSet\Services\InetInfo\Parameters: $($cacheSet -join ', ')." } else { 'IIS file cache settings: none set, so the Windows default applies (files up to 256 KB are cached, the limit the researchers name).' }
if ($cacheLimit -gt 256KB) { $cacheText += " Files up to $([math]::Round($cacheLimit / 1KB)) KB can be cached here, more than the 256 KB default: steps 3 and 4 use this larger limit." }
if ($cacheReg['DisableMemoryCache'] -is [int] -and $cacheReg['DisableMemoryCache'] -ne 0) { $cacheText += ' DisableMemoryCache turns the IIS file cache off. No source has tested IIS2Bleed with it, so nothing else in this report relies on it.' }
Add-Finding 'IIS file cache' 'Info' $cacheText -EvidenceType Context -RuleId I2B-EXP-005

$ahc = "$env:windir\System32\inetsrv\config\applicationHost.config"
$cfg = $null; $ahcText = ''
if (Test-Path -LiteralPath $ahc) {
    try { $ahcText = Get-Content -LiteralPath $ahc -Raw -ErrorAction Stop; $cfg = [xml]$ahcText }
    catch { Add-Finding 'IIS config' 'Info' "Could not read $ahc : $($_.Exception.Message)" -EvidenceType CoverageGap -RuleId I2B-EXP-003 }
} else {
    Add-Finding 'IIS config' 'Info' "$ahc not found (IIS not installed, or 32-bit PowerShell). Other programs that use HTTP.sys with range support can leak their own memory (iis2bleed.com); steps 1 and 2 still apply." -RuleId I2B-EXP-003
}
$https = @(); $httpBindings = 0
if ($cfg) {
    foreach ($b in $cfg.SelectNodes('//sites/site/bindings/binding')) {
        if ($b.protocol -eq 'https') { $https += [pscustomobject]@{ Site = $b.ParentNode.ParentNode.name; Binding = $b.bindingInformation; Flags = ConvertTo-SslFlags $b.sslFlags } }
        elseif ($b.protocol -eq 'http') { $httpBindings++ }
    }
    Add-Finding 'IIS binding' 'Info' (Get-BindingSummary $https $httpBindings).Text -RuleId I2B-EXP-003
}
if ($patched -eq $true) {
    Add-Finding 'HTTP/2 or HTTP/3 enabled' 'Info' 'The fix is installed, so HTTP/2 and HTTP/3 can stay on.' -RuleId I2B-EXP-001
} elseif ($protocolsOff) {
    Add-Finding 'HTTP/2 or HTTP/3 enabled' 'Info' 'HTTP/2 and HTTP/3 are turned off in HTTP.sys (all three values are DWORD 0): the researchers'' workaround, which works only after a restart. Install the fix anyway.' -RuleId I2B-EXP-001
} elseif ($null -ne $patched) {
    Add-Finding 'HTTP/2 or HTTP/3 enabled' 'Medium' 'HTTP/2 or HTTP/3 is not turned off in HTTP.sys on a server without the fix, so the over-read is reachable (HTTP/2 is on by default for HTTPS on IIS 10), for IIS and every other HTTP.sys application on this host (an attacker''s target list seen by Lupovis covers ports 443, 80, 8443, 8080 and 5985, the WinRM port that HTTP.sys also serves). Per-binding sslFlags cover only those bindings and no source says they stop the crash. A load balancer or proxy that terminates HTTP/2 in front of this server is not counted: it protects only while nothing reaches the server directly over HTTP/2 or HTTP/3. Install the fix, or set EnableHttp2Tls, EnableHttp2Cleartext and EnableHttp3 to DWORD 0 and restart (this breaks gRPC and other HTTP/2-only clients).' -RuleId I2B-EXP-001
}

# ================================================================= 3. What the published routes can leak
# Read-only. Reports the kind of secret and where, never the value.
Write-Section '3. What the published routes can leak (config and backup files)'
$webRoots = New-Object System.Collections.Generic.List[string]
$webRoots.Add("$env:SystemDrive\inetpub\wwwroot")
if ($cfg) { foreach ($vd in $cfg.SelectNodes('//sites/site/application/virtualDirectory')) { if ($vd.physicalPath) { $webRoots.Add([Environment]::ExpandEnvironmentVariables($vd.physicalPath)) } } }
$webRoots = @($webRoots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)
foreach ($r in $webRoots) { Add-Finding 'Web root scanned' 'Info' $r -RuleId I2B-KEY-005 }
# The config, backup and code files under the web roots, once (nested application roots and differently-cased paths would list one twice). Step 6 reuses the list.
$webFiles = @(foreach ($r in $webRoots) { Get-WebFile $r }) | Sort-Object FullName -Unique
# shortcut: a global runAllManagedModulesForAllRequests="true" or "~" deny rule in applicationHost.config is taken to cover every site; <location> scoping is not parsed.
$globalInfo = Get-WebConfigLeakInfo $ahcText
# What a leaked explicit key gives, said on every key row (Equixly; Elastic: a stolen validation key still forges authentication cookies).
$KeyUseText = ' With this machineKey anyone can forge ViewState (code execution) and forms-authentication tickets for every application that uses it, on every web farm node with a copy, until it is rotated: the HTTP.sys fix does not change that. Rotating it signs users out and invalidates old ViewState and tickets, so plan a window: close the leak first, then put the same new key on every node.'
$fso = $null; try { $fso = New-Object -ComObject Scripting.FileSystemObject } catch {}
$rotate = New-Object System.Collections.Generic.List[string]
$keyFiles = @{}   # in-memory key fingerprint -> files that hold that explicit key; never written
function Add-KeyFile([string]$Id, [string]$Path) { if (-not $keyFiles.ContainsKey($Id)) { $keyFiles[$Id] = New-Object System.Collections.Generic.List[string] }; $keyFiles[$Id].Add($Path) }
$leakFiles = @($webFiles | Where-Object { $_.Name -match $LeakFileRx })
$hmGaps = New-Object System.Collections.Generic.List[string]   # I2B-COV-019, reported after the framework configs are read
foreach ($wc in $leakFiles) {
    if ($wc.Length -gt 5MB) { continue }
    $text = Get-Content -LiteralPath $wc.FullName -Raw -ErrorAction SilentlyContinue
    if ($null -eq $text) { Add-Finding 'web.config' 'Info' "Could not read $($wc.FullName)" -EvidenceType CoverageGap -RuleId I2B-KEY-005; continue }
    if ($wc.Name -eq 'web.config') { foreach ($g in @(Get-HealthMonitoringGap $text)) { $hmGaps.Add("$($wc.FullName): $g") } }
    $info = Get-WebConfigLeakInfo $text
    $keyWhere = $wc.FullName
    if ($info.KeySource) {
        $src = Join-Path $wc.DirectoryName $info.KeySource
        if (Test-Path -LiteralPath $src -PathType Leaf) {
            $srcInfo = Get-WebConfigLeakInfo (Get-Content -LiteralPath $src -Raw -ErrorAction SilentlyContinue)
            if ($srcInfo.ExplicitKey) { $info.ExplicitKey = $true; $info.KeyId = $srcInfo.KeyId; $keyWhere = $src }
        }
    }
    $secrets = @(); if ($info.ExplicitKey) { $secrets += 'explicit machineKey' }; if ($info.ConnPassword) { $secrets += 'connection string with a password' }
    if ($info.AppSecret) { $secrets += 'appSettings value named like a secret, key or token' }
    if (-not $secrets) { continue }
    if ($info.ExplicitKey) { $rotate.Add($keyWhere); Add-KeyFile $info.KeyId $keyWhere }
    $isWebConfig = $wc.Name -eq 'web.config'
    $short = $null; $hasShort = $null
    if ($isWebConfig -and $fso) { try { $short = $fso.GetFile($wc.FullName).ShortName; $hasShort = Test-ShortName $wc.Name $short } catch { $hasShort = $null } }
    $closed = $info.AllManaged -or $info.DenyTilde -or $globalInfo.AllManaged -or $globalInfo.DenyTilde
    $route = Get-LeakRoute $wc.Name $wc.Length $hasShort $short $closed $cacheLimit
    $exp = Get-KeyExposure $route $patched $protocolsOff $false
    $sev = if ($exp.Conclusion -eq 'NoPublishedRouteDetected') { 'Info' } else { 'Medium' }
    $detail = "$($wc.FullName) holds [$($secrets -join ', ')]. Conclusion: $($exp.Conclusion): $($exp.Why)." + $(if ($sev -eq 'Medium') { ' This server can leak it now: install the fix (step 1), then rotate these secrets.' } else { ' If the server was reachable over HTTP/2 or HTTP/3 without the fix, rotate them: patching does not invalidate a key that already leaked.' }) + $(if ($info.ExplicitKey) { $KeyUseText }) + ' A secret that can leak is not a secret that was taken; steps 4 and 6 look for use.'
    if ($isWebConfig) { Add-Finding 'web.config leak route' $sev $detail -RuleId $exp.RuleId } else { Add-Finding 'Config or backup leak route' $sev $detail -RuleId $exp.RuleId }
}
# Keys in the .NET framework config sit outside every web root: no published route reaches them, but every site without its own key inherits them.
foreach ($fc in @(Get-ChildItem -Path "$env:windir\Microsoft.NET\Framework*\v*\Config\*" -Include 'machine.config', 'web.config' -File -ErrorAction SilentlyContinue)) {
    $fcText = Get-Content -LiteralPath $fc.FullName -Raw -ErrorAction SilentlyContinue
    foreach ($g in @(Get-HealthMonitoringGap $fcText)) { $hmGaps.Add("$($fc.FullName): $g") }
    $fi = Get-WebConfigLeakInfo $fcText
    if (-not $fi.ExplicitKey) { continue }
    $rotate.Add($fc.FullName); Add-KeyFile $fi.KeyId $fc.FullName
    $exp = Get-KeyExposure $null $patched $protocolsOff $true
    Add-Finding 'Inherited machineKey' 'Info' "$($fc.FullName) holds [explicit machineKey]. Conclusion: $($exp.Conclusion): $($exp.Why). A site-local machineKey overrides it.$KeyUseText" -EvidenceType Context -RuleId $exp.RuleId
}
# An explicit key in applicationHost.config (server level or a <location> for one site) is outside every web root too, and inherited the same way.
if ($globalInfo.ExplicitKey) {
    $rotate.Add($ahc); Add-KeyFile $globalInfo.KeyId $ahc
    $exp = Get-KeyExposure $null $patched $protocolsOff $true
    Add-Finding 'Inherited machineKey' 'Info' "$ahc holds [explicit machineKey]. Conclusion: $($exp.Conclusion): $($exp.Why). It applies to the sites its <location> covers (all sites when it has none); a site-local machineKey overrides it.$KeyUseText" -EvidenceType Context -RuleId $exp.RuleId
}
foreach ($id in $keyFiles.Keys) {
    $same = @($keyFiles[$id] | Sort-Object -Unique)
    if ($same.Count -gt 1) { Add-Finding 'Shared machineKey' 'Info' "The same explicit machineKey is in $($same.Count) files: $($same -join '; '). One leak exposes every site that uses it (and every web farm node with a copy, which this host cannot see): rotate it everywhere at once. Compared in memory; no key or fingerprint is written." -EvidenceType Context -RuleId I2B-KEY-004 }
}
foreach ($g in $hmGaps) { Add-Finding 'ASP.NET health monitoring' 'Info' "$g. Step 6 then cannot see forged ViewState (event 1316): a coverage gap, not a negative finding. With the default rule ASP.NET writes at most one such event a minute, so counts understate attempts." -EvidenceType CoverageGap -RuleId I2B-COV-019 }
Add-Finding 'web.config' 'Info' "$($leakFiles.Count) config or backup file(s) checked. Auto-generated keys are not stored in web.config and do not leak this way; any cached static file of up to $([math]::Round($cacheLimit / 1KB)) KB can." -RuleId I2B-KEY-005

# ================================================================= 4. IIS logs
Write-Section '4. IIS logs (staging request then range reply, tool traces)'
$logDirs = New-Object System.Collections.Generic.List[string]
$logDirs.Add("$env:SystemDrive\inetpub\logs\LogFiles")
if ($cfg) { foreach ($lf in $cfg.SelectNodes('//sites//logFile | //system.applicationHost/log/centralW3CLogFile')) { if ($lf.directory) { $logDirs.Add([Environment]::ExpandEnvironmentVariables($lf.directory)) } } }
$logDirs = @($logDirs | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)
$logFiles = @(foreach ($ld in $logDirs) { Get-ChildItem -LiteralPath $ld -Recurse -File -Filter *.log -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since } }) | Sort-Object FullName -Unique
Add-Finding 'Logs scanned' 'Info' "$($logFiles.Count) IIS log file(s) in: $($logDirs -join '; ')" -RuleId I2B-COV-015
# A log held open without read sharing (backup or AV) would otherwise look like an empty one.
$unreadableLogs = @($logFiles | Where-Object { try { [IO.File]::Open($_.FullName, 'Open', 'Read', 'ReadWrite').Dispose(); $false } catch { $true } })
if ($unreadableLogs) { Add-Finding 'IIS log coverage' 'Info' "$($unreadableLogs.Count) log file(s) could not be opened, first: $($unreadableLogs[0].FullName)" -EvidenceType CoverageGap -RuleId I2B-COV-015 }
$logSettingGaps = @(Get-IisLogSettingGap $cfg)
foreach ($g in $logSettingGaps) { Add-Finding 'IIS logging settings' 'Info' "$g. The pattern cannot be seen in what is not logged: a coverage gap, not a negative finding. This script does not change IIS." -EvidenceType CoverageGap -RuleId I2B-COV-018 }
$seenFields = @{}
$siteMap = Get-IisSiteMap $cfg
$sizeCache = @{}
# The file a log record names, as it is on disk today: Length and LastWriteUtc; Length -1 when the path resolves but no file is there; $null when it cannot be resolved.
$sizeOf = {
    param($r)
    $f = Resolve-LogUriPath $siteMap $r
    if (-not $f) { return $null }
    if (-not $sizeCache.ContainsKey($f)) {
        $sizeCache[$f] = if (Test-Path -LiteralPath $f -PathType Leaf) { $i = Get-Item -LiteralPath $f -Force; [pscustomobject]@{ Length = $i.Length; LastWriteUtc = $i.LastWriteTimeUtc } } else { [pscustomobject]@{ Length = -1; LastWriteUtc = $null } }
    }
    $sizeCache[$f]
}
$logRows = @()
if ($logFiles.Count) {
    $logRows = @(Find-Iis2BleedLogHit -Files $logFiles.FullName -SinceUtc $Since.ToUniversalTime() -SeenFields $seenFields -SizeOf $sizeOf -TrustedNets $TrustedNets -MaxCachedBytes $cacheLimit)
    foreach ($row in $logRows) { Add-Finding $row.Check $row.Severity $row.Detail -EvidenceType $row.EvidenceType -Confidence $row.Confidence -RuleId $row.RuleId }
    if (-not $seenFields.Count) { Add-Finding 'IIS log coverage' 'Info' 'No IIS log has a #Fields: line: they are not in W3C format, so step 4 could not read them. Switch the sites to W3C logging.' -EvidenceType CoverageGap -RuleId I2B-COV-001 }
    # Whether clients reach this server over HTTP/2 or HTTP/3 directly, not only through a front-end that terminates it. Newest logs first, stop at the first hit.
    # shortcut: only the newest 30 log files are searched (each search reads the whole file when nothing matches); raise it for a full answer.
    if ($seenFields.ContainsKey('cs-version')) {
        $h2File = $null; $h2Checked = 0
        foreach ($lf in @($logFiles | Sort-Object LastWriteTime -Descending | Select-Object -First 30)) {
            $h2Checked++
            if (Select-String -LiteralPath $lf.FullName -Pattern $Http2LineRx -Quiet -ErrorAction SilentlyContinue) { $h2File = $lf; break }
        }
        if ($h2File) { Add-Finding 'HTTP/2 or HTTP/3 in IIS logs' 'Info' "Clients reached this server over HTTP/2 or HTTP/3 (cs-version), for example in $($h2File.FullName). A load balancer or proxy that terminates HTTP/2 does not shield it: requests arrive here over the protocols the bug needs." -EvidenceType Context -RuleId I2B-EXP-004 }
        else { Add-Finding 'HTTP/2 or HTTP/3 in IIS logs' 'Info' "No HTTP/2 or HTTP/3 request (cs-version) in the newest $h2Checked IIS log file(s): clients seem to reach this server over HTTP/1.x only (a front-end that terminates HTTP/2?). That holds only while nothing reaches it directly; it is not a fix." -EvidenceType Context -RuleId I2B-EXP-004 }
    }
}
if ($TrustedNets.Count) { Add-Finding 'Trusted proxies' 'Info' "X-Forwarded-For is read only for requests from: $(($TrustedNets | ForEach-Object { $_.Text }) -join ', ')." -EvidenceType Context -RuleId I2B-COV-010 }

# ================================================================= 5. HTTP.sys crashes
Write-Section '5. Crashes on the HTTP.sys crash path (bugcheck 0x3B / 0x12E)'
# The code is read from the event data (any display language); the message text is the fallback for an event without it.
# Kernel-Power 41 is written at the next boot and keeps the code even when WER wrote no 1001 (no dump, a dump that failed).
foreach ($e in Get-Evt -LogName 'System' -Id 1001, 41) {
    $d = Get-EvtData $e
    if ($e.Id -eq 1001 -and $e.ProviderName -match 'WER-SystemErrorReporting') {
        $code = ConvertTo-BugcheckCode $d['param1']
        if (-not ($code -in 0x3B, 0x12E -or ($null -eq $code -and $e.Message -match $BugcheckRx))) { continue }
        $msg = ($e.Message -replace '\s+', ' '); if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) + '...' }
        Add-Finding 'Unexpected restart: bugcheck 0x3B / 0x12E' 'Medium' "$($e.TimeCreated): $msg A failed over-read can crash the server with these codes; they also have unrelated causes. Check the dump for http.sys." -EvidenceType ExploitationAttempt -Confidence Low -RuleId I2B-CRASH-001
    } elseif ($e.Id -eq 41 -and $e.ProviderName -match 'Kernel-Power') {
        $code = ConvertTo-BugcheckCode $d['BugcheckCode']
        if ($code -notin 0x3B, 0x12E) { continue }
        Add-Finding 'Unexpected restart: bugcheck 0x3B / 0x12E' 'Medium' ("{0}: Kernel-Power 41 (the system restarted without a clean shutdown) recorded bugcheck 0x{1:X}. Possibly the same crash as an event 1001 or dump row; a failed over-read can crash the server with this code, which also has unrelated causes." -f $e.TimeCreated, $code) -EvidenceType ExploitationAttempt -Confidence Low -RuleId I2B-CRASH-003
    }
}
# Dumps keep the bugcheck code after the System log rolls over. Only the first 64 bytes are read.
$cc = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -ErrorAction SilentlyContinue
$hasCrashData = [bool](Get-WinEvent -ListLog 'System' -ErrorAction SilentlyContinue) -and -not ($cc -and $cc.PSObject.Properties['CrashDumpEnabled'] -and $cc.CrashDumpEnabled -eq 0)
$dumpFile = if ($cc -and $cc.DumpFile) { $cc.DumpFile } else { "$env:SystemRoot\MEMORY.DMP" }
$miniDir = if ($cc -and $cc.MinidumpDir) { $cc.MinidumpDir } else { "$env:SystemRoot\Minidump" }
$dumps = @(Get-Item -LiteralPath $dumpFile -Force -ErrorAction SilentlyContinue) + @(Get-ChildItem -LiteralPath $miniDir -Filter *.dmp -File -Force -ErrorAction SilentlyContinue)
foreach ($d in @($dumps | Where-Object { $_ -and $_.LastWriteTime -ge $Since })) {
    $h = New-Object byte[] 64
    try { $fs = [IO.File]::Open($d.FullName, 'Open', 'Read', 'ReadWrite'); try { [void]$fs.Read($h, 0, 64) } finally { $fs.Dispose() } } catch { continue }
    $code = Get-DumpBugcheck $h
    if ($code -in 0x3B, 0x12E) {
        Add-Finding 'Crash dump: bugcheck 0x3B / 0x12E' 'Medium' ("{0} (written {1:yyyy-MM-dd HH:mm}): bugcheck 0x{2:X}. Possibly the same crash as an event 1001 row above; check whether http.sys is on the stack. Keep the dump: it can hold what was in memory." -f $d.FullName, $d.LastWriteTime, $code) -EvidenceType ExploitationAttempt -Confidence Low -RuleId I2B-CRASH-002
    }
}

# ================================================================= 6. Signs that a leaked key was used
Write-Section '6. Use of a leaked key: ViewState, processes from w3wp.exe, new web files'
$vsRows = 0; $vsIntegrity = 0
$vsEvents = New-Object System.Collections.Generic.List[object]; $childEvents = New-Object System.Collections.Generic.List[object]; $pageArtifacts = New-Object System.Collections.Generic.List[object]
$hasAppLog = [bool](Get-WinEvent -ListLog 'Application' -ErrorAction SilentlyContinue)
foreach ($e in Get-Evt -LogName 'Application' -Id 1316) {
    if ($e.Message -notmatch 'ViewState|4009') { continue }
    $vs = Get-ViewStateInfo $e.Message
    $where = "$($e.TimeCreated) from $(if ($vs.ClientIp) { $vs.ClientIp } else { '?' }) on $(if ($vs.Path) { $vs.Path } else { '?' })"
    $wrongKey = $vs.Reason -match 'integrity'
    if (-not $wrongKey -or $vs.Strong) { $vsEvents.Add([pscustomobject]@{ TimeUtc = $e.TimeCreated.ToUniversalTime(); ClientIp = (ConvertTo-IpText $vs.ClientIp); Strong = $vs.Strong }) }
    if ($vs.Strong) {
        # with a wrong key the payload was refused before deserialization: an attempt, not code that ran
        $ran = if ($wrongKey) { 'It failed the integrity check (a wrong key), so it was not deserialized.' } else { 'Check processes started by w3wp.exe around this time.' }
        Add-Finding 'ViewState payload with code-execution markers (1316)' 'High' "$where. The logged ViewState ($($vs.StateLength) characters) decodes to [$($vs.Markers -join ', ')]: a deserialization payload. $ran" -EvidenceType $(if ($wrongKey) { 'ExploitationAttempt' } else { 'PostExploitationActivity' }) -Confidence High -RuleId I2B-VS-001
    } elseif ($wrongKey -and -not $vs.Markers.Count) {
        $vsIntegrity++
    } elseif (++$vsRows -le 10) {
        $seen = if ($vs.Markers.Count) { "it contains [$($vs.Markers -join ', ')], which page text can also hold" } else { 'no plain markers (an encrypted ViewState needs the machineKey to read)' }
        Add-Finding 'ViewState verification failed (1316)' 'Medium' "$where. Reason: $($vs.Reason) Mandiant reads ""Viewstate was invalid"" as: the key matched and the payload was deserialized; Elastic also saw it with an old key, and web farms with mismatched keys log it too. Logged ViewState: $($vs.StateLength) characters, $seen." -EvidenceType ExploitationAttempt -Confidence Moderate -RuleId I2B-VS-002
    }
}
if ($vsRows -gt 10) { Add-Finding 'ViewState verification failed (1316)' 'Medium' "$($vsRows - 10) more ViewState event(s) not listed." -EvidenceType ExploitationAttempt -Confidence Moderate -RuleId I2B-VS-002 }
if ($vsIntegrity) { Add-Finding 'ViewState verification failed (1316)' 'Info' "$vsIntegrity event(s) with ""failed integrity check"": ViewState signed with a different key (stale pages, web-farm key mismatch, or a guessed public key). A payload signed with the leaked key does not give this reason." -EvidenceType Context -Confidence Low -RuleId I2B-VS-003 }
# A busy Security log holds millions of 4688 events, so Windows filters on the parent (the match ignores letter case) and only those are read.
$n4688 = 0
try { $n4688 = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $Since } -MaxEvents 1 -ErrorAction Stop).Count } catch { $n4688 = 0 }
$w3Paths = "$env:windir\System32\inetsrv\w3wp.exe", "$env:windir\SysWOW64\inetsrv\w3wp.exe"
$xpath = "*[System[EventID=4688 and TimeCreated[@SystemTime>='{0}']] and EventData[{1}]]" -f $Since.ToUniversalTime().ToString('o'), (($w3Paths | ForEach-Object { "Data[@Name='ParentProcessName']='$_'" }) -join ' or ')
$w3Events = @(); if ($n4688) { try { $w3Events = @(Get-WinEvent -LogName Security -FilterXPath $xpath -ErrorAction Stop) } catch { if ($_.Exception.Message -notmatch 'No events were found') { Write-Host "  (could not read Security 4688: $($_.Exception.Message))" -ForegroundColor DarkGray } } }
foreach ($e in $w3Events) {
    $d = Get-EvtData $e
    $shell = [string]$d['NewProcessName'] -match $ShellChild
    $childEvents.Add([pscustomobject]@{ TimeUtc = $e.TimeCreated.ToUniversalTime(); Name = Split-Path -Leaf ([string]$d['NewProcessName']); Shell = $shell })
    Add-Finding 'Process started by w3wp.exe (4688)' $(if ($shell) { 'High' } else { 'Medium' }) ("{0} | {1} | {2}" -f $e.TimeCreated, $d['NewProcessName'], $d['CommandLine']) -RuleId I2B-PROC-001
}
Add-Finding 'Process audit' 'Info' $(if ($n4688) { "Process-creation (4688) events are logged since $($Since.ToString('yyyy-MM-dd')); $($w3Events.Count) have w3wp.exe as the parent." } else { "No process-creation (4688) events since $($Since.ToString('yyyy-MM-dd')): process auditing is off, or the log could not be read." }) -RuleId I2B-PROC-004
$hasSysmon = [bool](Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue)
Get-Evt -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 1 | ForEach-Object {
    if ($_.Properties.Value -match $GsocketRx) { $d = Get-EvtData $_; Add-Finding 'Host artefact in a published IIS2Bleed indicator list' 'High' ("{0} | {1} | {2}. gsocket (gs-netcat) is in CISA's IIS2Bleed rule and in the command history of a crew that used IIS2Bleed inside a network (Lupovis)." -f $_.TimeCreated, $d['Image'], $d['CommandLine']) -EvidenceType PostExploitationActivity -Confidence Moderate -RuleId I2B-IOC-004 }
    if (-not ($_.Properties.Value -match '\\w3wp\.exe$')) { return }
    $d = Get-EvtData $_
    if ([string]$d['ParentImage'] -match '\\w3wp\.exe$') {
        $shell = [string]$d['Image'] -match $ShellChild
        $childEvents.Add([pscustomobject]@{ TimeUtc = $_.TimeCreated.ToUniversalTime(); Name = Split-Path -Leaf ([string]$d['Image']); Shell = $shell })
        Add-Finding 'Process started by w3wp.exe (Sysmon)' $(if ($shell) { 'High' } else { 'Medium' }) ("{0} | {1} | {2}" -f $_.TimeCreated, $d['Image'], $d['CommandLine']) -RuleId I2B-PROC-002
    }
}
$procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
$w3Ids = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { $_.ProcessId })
foreach ($p in $procs) {
    if ($w3Ids -contains $p.ParentProcessId) {
        $shell = "\$($p.Name)" -match $ShellChild
        if ($p.CreationDate) { $childEvents.Add([pscustomobject]@{ TimeUtc = $p.CreationDate.ToUniversalTime(); Name = $p.Name; Shell = $shell }) }
        Add-Finding 'Child of w3wp.exe (running)' $(if ($shell) { 'High' } else { 'Info' }) "PID $($p.ProcessId) $($p.Name): $($p.CommandLine)" -RuleId I2B-PROC-003
    }
}
# I2B-IOC-004: host artefacts in CISA's IIS2Bleed hunting rule (2026-12-16). gsocket (gs-netcat) is also in the command history of a crew
# that ran IIS2Bleed inside a network (Lupovis, 2026-12-14): two sources, High. The two files are CISA's alone, and b.bat is a common name.
# shortcut: running processes, Sysmon and the files on disk only; the Security log is read for w3wp.exe children alone, so search 4688 for gs-netcat in a SIEM.
foreach ($p in @($procs | Where-Object { "$($_.Name) $($_.CommandLine)" -match $GsocketRx })) {
    Add-Finding 'Host artefact in a published IIS2Bleed indicator list' 'High' "Running process PID $($p.ProcessId) $($p.Name): $($p.CommandLine). gsocket (gs-netcat) is in CISA's IIS2Bleed rule and in the command history of a crew that used IIS2Bleed inside a network (Lupovis): a remote shell through a relay that needs no inbound port." -EvidenceType PostExploitationActivity -Confidence Moderate -RuleId I2B-IOC-004
}
foreach ($f in @(@("$env:SystemDrive\Users\Public\pwsh.exe", "$env:ProgramData\b.bat") | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Get-Item -Force -ErrorAction SilentlyContinue)) {
    $what = if ($f.Name -eq 'pwsh.exe') { 'PowerShell 7 is installed under Program Files, not in the public profile' } else { 'a common file name, so check what it runs' }
    Add-Finding 'Host artefact in a published IIS2Bleed indicator list' 'Medium' "$($f.FullName) exists (created $($f.CreationTime), modified $($f.LastWriteTime)). It is in CISA's IIS2Bleed hunting rule (2026-12-16); $what." -EvidenceType PostExploitationActivity -Confidence $(if ($f.Name -eq 'pwsh.exe') { 'Moderate' } else { 'Low' }) -RuleId I2B-IOC-004
}
# Pages an attacker can call directly get a row each; the rest (.dll, .config, ...) one row per folder, or one deployment gives hundreds of rows.
$changedBy = @{}
foreach ($f in $webFiles) {
    if ($f.Extension -notin $WebFileExt) { continue }
    if ($f.CreationTime -lt $Since -and $f.LastWriteTime -lt $Since) { continue }
    if ($f.Extension -notin '.aspx', '.ashx', '.asmx') { $changedBy[$f.DirectoryName] = @($changedBy[$f.DirectoryName]) + $f.Name; continue }
    $sev = 'Medium'
    if ($f.Length -lt 1MB -and (Select-String -LiteralPath $f.FullName -Pattern 'ProcessStartInfo|Process\.Start|FromBase64String|Assembly\.Load' -Quiet -ErrorAction SilentlyContinue)) { $sev = 'High' }
    $pageArtifacts.Add([pscustomobject]@{ TimeUtc = $(if ($f.CreationTimeUtc -gt $f.LastWriteTimeUtc) { $f.CreationTimeUtc } else { $f.LastWriteTimeUtc }); Path = $f.FullName; Strong = $sev -eq 'High' })
    Add-Finding 'New/changed web file' $sev "$($f.FullName) (created $($f.CreationTime), modified $($f.LastWriteTime))" -RuleId I2B-FILE-001
}
foreach ($dir in ($changedBy.Keys | Sort-Object)) {
    $names = @($changedBy[$dir] | Where-Object { $_ })
    Add-Finding 'New/changed web file' 'Medium' "$dir : $($names.Count) code or config file(s) created or changed since $($Since.ToString('yyyy-MM-dd')), for example $(($names | Select-Object -First 5) -join ', '). A deployment does this too." -RuleId I2B-FILE-002
}

# ================================================================= 7. Chain and telemetry coverage
Write-Section '7. Chain from leak to key use, and telemetry coverage'
foreach ($row in @(Get-ChainFinding $logRows $vsEvents $childEvents $pageArtifacts)) { Add-Finding $row.Check $row.Severity $row.Detail -EvidenceType $row.EvidenceType -Confidence $row.Confidence -RuleId $row.RuleId }
$coverage = @(Get-TelemetryCoverage $seenFields ([bool]$cfg -or [bool]$logFiles.Count) ([bool]$TrustedNets.Count) ([bool]$n4688) $hasSysmon $hasAppLog $hasCrashData)
foreach ($c in $coverage) { Add-Finding 'Telemetry coverage' 'Info' $c.Detail -EvidenceType $(if ($c.Ok) { 'Context' } else { 'CoverageGap' }) -RuleId $c.RuleId }

# ================================================================= Summary
Write-Section 'Summary'
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$csv = Join-Path $OutDir ("Valystrum-IIS2Bleed-Hunt_{0}_{1}.csv" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
$Findings | Select-Object Severity, Check, @{ n = 'Detail'; e = { Get-SafeCsvText $_.Detail } }, Host, Tool, EvidenceType, Confidence, RuleId | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
$cnt = Get-FindingCounts $Findings
Write-Host ("Indicators - High: {0}   Medium: {1}   Exposure (patch/config): {2}   Report: {3}" -f $cnt.High, $cnt.Medium, $cnt.Exposure, $csv) -ForegroundColor Cyan
$gaps = @()
if (-not $isAdmin) { $gaps += 'not elevated' }
if ($unreadableLogs) { $gaps += "$($unreadableLogs.Count) IIS log file(s) could not be opened" }
# Missing core telemetry is a gap (exit code 3 when nothing else is found), never a clean result. Range, sc-bytes and the like are not core.
$coreGaps = @($coverage | Where-Object { $_.Core -and -not $_.Ok } | ForEach-Object { $_.Name })
if ($coreGaps) { $gaps += "not available: $($coreGaps -join ', ')" }
if ($logSettingGaps) { $gaps += "$($logSettingGaps.Count) IIS logging setting(s) leave out the staging request or the range reply (I2B-COV-018)" }
if ($hmGaps.Count) { $gaps += "$($hmGaps.Count) ASP.NET health monitoring setting(s) stop event 1316 (I2B-COV-019)" }
if ($gaps) { Write-Host ('Coverage gaps: ' + ($gaps -join '; ') + '. Findings may be missing.') -ForegroundColor Yellow }
if ($coreGaps -or $unreadableLogs -or $logSettingGaps) { Write-Host 'With this telemetry the hunt could not reliably establish whether exploitation occurred. Missing data is not a negative finding.' -ForegroundColor Yellow }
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
