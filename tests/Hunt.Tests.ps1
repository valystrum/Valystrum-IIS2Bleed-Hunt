# Copyright (c) 2026 Valystrum and contributors. Licensed under the MIT License.
# Pester 5 tests for Valystrum IIS2Bleed Hunt. They load only the pure functions and do not run the Windows checks.

BeforeAll {
    $script:ScriptPath = Join-Path $PSScriptRoot '..\src\Valystrum-IIS2Bleed-Hunt.ps1'
    $script:Source = Get-Content -LiteralPath $ScriptPath -Raw

    # Load only the data and pure functions (between the data header and the helpers header).
    $start = $Source.IndexOf('# ----------------------------------------------------------------- data and pure functions')
    $end = $Source.IndexOf('# ----------------------------------------------------------------- helpers')
    . ([scriptblock]::Create($Source.Substring($start, $end - $start)))
}

Describe 'Script file' {
    It 'parses without errors' {
        $tokens = $null; $errors = $null
        [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$tokens, [ref]$errors) | Out-Null
        $errors | Should -BeNullOrEmpty
    }
    It 'carries the Valystrum copyright and MIT license notice' {
        $Source | Should -Match 'Copyright \(c\) 2026 Valystrum and contributors'
        $Source | Should -Match 'MIT'
    }
    It 'declares the same version in the header and the banner' {
        $Source -match 'Version:\s+(\d+\.\d+\.\d+)' | Should -BeTrue
        $Source | Should -Match ('IIS2Bleed Hunt v' + [regex]::Escape($Matches[1]))
    }
    It 'is ASCII-only so Windows PowerShell 5.1 reads it correctly' {
        [IO.File]::ReadAllBytes($ScriptPath) | Where-Object { $_ -gt 127 } | Should -BeNullOrEmpty
    }
    It 'does not assert compromise from an attempt' {
        $Source | Should -Not -Match 'treat the server as compromised'
        $Source | Should -Not -Match 'assume these secrets were stolen'
    }
    It 'stays read-only: no cmdlets or calls that change the system' {
        # $ShellChild names tools to look for (wevtutil among them); it runs none of them
        ($Source -replace '(?m)^\$ShellChild = .*$', '') | Should -Not -Match '\b(Set-ItemProperty|New-ItemProperty|Remove-Item|Remove-ItemProperty|Set-Content|Add-Content|Stop-Service|Restart-Service|Stop-Process|Invoke-WebRequest|Invoke-RestMethod|Copy-Item|Move-Item|Rename-Item|Out-File|Start-Process|Clear-EventLog|wevtutil|appcmd)\b'
        $Source | Should -Not -Match '\[IO\.File\]::(Write|Append|Delete|Move|Copy|Create|Replace)'
        $Source | Should -Not -Match '\breg(\.exe)?\s+(add|delete|import|copy)\b'
    }
    It 'opens files for reading only' {
        $opens = @([regex]::Matches($Source, '\[IO\.File\]::Open\([^)]*\)') | ForEach-Object { $_.Value })
        $opens.Count | Should -BeGreaterThan 0
        foreach ($o in $opens) { $o | Should -Match "'Open', 'Read', 'ReadWrite'" }
    }
}

Describe 'Patch build checks (MSRC fixed revisions for CVE-2026-145705)' {
    It 'maps Windows build <Os> (server: <Server>) to the fixed revision <Fixed>' -ForEach @(
        @{ Os = 17763; Server = $true;  Fixed = 9623 }    # Server 2019 / Win10 1809, KB5134640
        @{ Os = 19044; Server = $false; Fixed = 7940 }    # Win10 21H2, KB5134642
        @{ Os = 19045; Server = $false; Fixed = 7940 }    # Win10 22H2
        @{ Os = 20348; Server = $true;  Fixed = 6016 }    # Server 2022, KB5133464
        @{ Os = 26100; Server = $true;  Fixed = 33917 }   # Server 2025 hotpatch KB5134633 (regular KB5134635 = 34029)
        @{ Os = 26100; Server = $false; Fixed = 10185 }   # Win11 24H2 hotpatch KB5135659 (regular KB5135566 = 10248)
        @{ Os = 26200; Server = $false; Fixed = 10185 }   # Win11 25H2
        @{ Os = 26300; Server = $false; Fixed = 10185 }   # Win11 26H2
        @{ Os = 28000; Server = $false; Fixed = 3779 }    # Win11 26H1, KB5135564
    ) {
        (Get-FixedHttpSysRevision $Os $Server) | Should -Be $Fixed
    }
    It 'has no fixed revision for builds MSRC does not list (<Os>)' -ForEach @(
        @{ Os = 14393 }, @{ Os = 9600 }, @{ Os = 9200 }, @{ Os = 22631 }, @{ Os = 22621 }
    ) {
        Get-FixedHttpSysRevision $Os $true | Should -BeNullOrEmpty
    }
    It 'accepts the December 10 out-of-band update: its revision is at or above the IIS2Bleed fix on build <Os>' -ForEach @(
        @{ Os = 17763; Server = $true;  Oob = 9625 }
        @{ Os = 19045; Server = $false; Oob = 7943 }
        @{ Os = 20348; Server = $true;  Oob = 6019 }
        @{ Os = 26100; Server = $true;  Oob = 33922 }
        @{ Os = 26100; Server = $false; Oob = 10187 }
        @{ Os = 28000; Server = $false; Oob = 3782 }
    ) {
        # MSRC CVE-2026-105519 lowest fixed revisions; the OOB KBs supersede the December 8 KBs.
        $Oob | Should -BeGreaterOrEqual (Get-FixedHttpSysRevision $Os $Server)
    }
    It 'names a fix KB for every build it knows' {
        foreach ($b in 17763, 19044, 19045, 20348, 26100, 26200, 26300, 28000) { $FixKBs[$b] | Should -Match 'KB\d{7}' -Because $b }
    }
}

Describe 'HTTP/2 and HTTP/3 state' {
    It 'calls the workaround complete only when all three values are DWORD 0' {
        Test-ProtocolsDisabled @{ EnableHttp2Tls = 0; EnableHttp2Cleartext = 0; EnableHttp3 = 0 } | Should -BeTrue
    }
    It 'does not treat <Name> as disabled' -ForEach @(
        @{ Name = 'missing values (Windows default)'; Reg = @{ EnableHttp2Tls = $null; EnableHttp2Cleartext = $null; EnableHttp3 = $null } }
        @{ Name = 'HTTP/3 left on';                    Reg = @{ EnableHttp2Tls = 0; EnableHttp2Cleartext = 0; EnableHttp3 = 1 } }
        @{ Name = 'cleartext not set';                 Reg = @{ EnableHttp2Tls = 0; EnableHttp2Cleartext = $null; EnableHttp3 = 0 } }
        @{ Name = 'REG_SZ "0" values (reg add without /t)'; Reg = @{ EnableHttp2Tls = '0'; EnableHttp2Cleartext = '0'; EnableHttp3 = '0' } }
        @{ Name = 'empty strings';                     Reg = @{ EnableHttp2Tls = ''; EnableHttp2Cleartext = ''; EnableHttp3 = '' } }
    ) {
        Test-ProtocolsDisabled $Reg | Should -BeFalse
    }
    It 'reads sslFlags <Value> as <Flags>' -ForEach @(
        @{ Value = ''; Flags = 0 }
        @{ Value = '1'; Flags = 1 }
        @{ Value = '20'; Flags = 20 }
        @{ Value = 'Sni, DisableHTTP2'; Flags = 5 }
        @{ Value = 'DisableQUIC'; Flags = 16 }
    ) {
        ConvertTo-SslFlags $Value | Should -Be $Flags
    }
}

Describe 'Leak routes (step 3)' {
    It 'sees an 8.3 alias only when Windows reports a different short name' {
        Test-ShortName 'web.config' 'WEB~1.CON' | Should -BeTrue
        Test-ShortName 'web.config' 'web.config' | Should -BeFalse
        Test-ShortName 'web.config' '' | Should -BeFalse
    }
    It 'finds an explicit machineKey, a password connection string and route closers' {
        $i = Get-WebConfigLeakInfo @'
<configuration><system.web><machineKey validationKey="0123456789ABCDEF0123456789ABCDEF" decryptionKey="0123456789ABCDEF0123456789ABCDEF" validation="HMACSHA256" /></system.web>
<connectionStrings><add name="db" connectionString="Server=x;User ID=u;Password=p" /></connectionStrings>
<system.webServer><modules runAllManagedModulesForAllRequests="true" /><security><requestFiltering><denyUrlSequences><add sequence="~" /></denyUrlSequences></requestFiltering></security></system.webServer></configuration>
'@
        $i.ExplicitKey | Should -BeTrue
        $i.ConnPassword | Should -BeTrue
        $i.AllManaged | Should -BeTrue
        $i.DenyTilde | Should -BeTrue
    }
    It 'does not call an auto-generated or integrated-security config explicit' {
        $i = Get-WebConfigLeakInfo '<machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" /><add connectionString="Server=x;Integrated Security=true" /><modules runAllManagedModulesForAllRequests="false" />'
        $i.ExplicitKey | Should -BeFalse
        $i.ConnPassword | Should -BeFalse
        $i.AllManaged | Should -BeFalse
        $i.DenyTilde | Should -BeFalse
    }
    It 'sees a password in an appSettings value, not only in connectionString' {
        (Get-WebConfigLeakInfo '<appSettings><add key="Db" value="Server=x;User ID=u;Password=p" /></appSettings>').ConnPassword | Should -BeTrue
        (Get-WebConfigLeakInfo '<appSettings><add key="PasswordPolicy" value="strict" /></appSettings>').ConnPassword | Should -BeFalse
    }
    It 'decides the route for <Case>: open <Open>' -ForEach @(
        @{ Case = 'a web.config with a short name';           Name = 'web.config'; Len = 6KB;   Short = $true;  Closed = $false; Open = $true;  Text = 'WEB~1\.CON exists' }
        @{ Case = 'a web.config without a short name';        Name = 'web.config'; Len = 6KB;   Short = $false; Closed = $false; Open = $false; Text = 'no 8\.3 short name' }
        @{ Case = 'a web.config whose short name is unknown'; Name = 'web.config'; Len = 6KB;   Short = $null;  Closed = $false; Open = $true;  Text = 'could not be read' }
        @{ Case = 'a web.config behind a "~" rule';           Name = 'web.config'; Len = 6KB;   Short = $true;  Closed = $true;  Open = $false; Text = 'closes its 8\.3 route' }
        @{ Case = 'a split config, "~" rule or not';          Name = 'keys.config'; Len = 1KB;  Short = $null;  Closed = $true;  Open = $true;  Text = '404\.7' }
        @{ Case = 'a backup';                                 Name = 'web.config.bak'; Len = 1KB; Short = $null; Closed = $true; Open = $true;  Text = '404\.3' }
        @{ Case = 'a file too large for the cache';           Name = 'web.config'; Len = 300KB; Short = $true;  Closed = $false; Open = $false; Text = '256 KB' }
    ) {
        $r = Get-LeakRoute $Name $Len $Short 'WEB~1.CON' $Closed
        $r.Open | Should -Be $Open
        $r.Text | Should -Match $Text
    }
    It 'reads the file-cache limit as <Limit> bytes for <Case> (KB 954864)' -ForEach @(
        @{ Case = 'no values (Windows default)';            Reg = @{};                                                       Limit = 262144 }
        @{ Case = 'MaxCachedFileSizeInMB only';             Reg = @{ MaxCachedFileSizeInMB = 2 };                            Limit = 262144 + 2097152 }
        @{ Case = 'both values: their sum';                  Reg = @{ MaxCachedFileSize = 524288; MaxCachedFileSizeInMB = 1 }; Limit = 524288 + 1048576 }
        @{ Case = 'MaxCachedFileSize only: plus 256 KB';     Reg = @{ MaxCachedFileSize = 1048576 };                           Limit = 1048576 + 262144 }
        @{ Case = 'a lower MaxCachedFileSize: never below 256 KB'; Reg = @{ MaxCachedFileSize = 0; MaxCachedFileSizeInMB = 0 }; Limit = 262144 }
        @{ Case = 'a DWORD above 2 GB (read as a negative Int32)'; Reg = @{ MaxCachedFileSize = -1; MaxCachedFileSizeInMB = 0 }; Limit = 4294967295 }
        @{ Case = 'a string value (not a DWORD)';            Reg = @{ MaxCachedFileSize = '1048576' };                         Limit = 262144 }
    ) {
        Get-FileCacheLimit $Reg | Should -Be $Limit
    }
    It 'keeps a web.config over 256 KB reachable when the server caches larger files' {
        $r = Get-LeakRoute 'web.config' 300KB $true 'WEB~1.CON' $false 1MB
        $r.Open | Should -BeTrue
        (Get-LeakRoute 'web.config' 2MB $true 'WEB~1.CON' $false 1MB).Text | Should -Match 'larger than 1024 KB'
    }
    It 'lists only config, backup and code files and does not follow folder links' {
        $root = Join-Path $TestDrive 'site'; $out = Join-Path $TestDrive 'outside'
        New-Item -ItemType Directory -Force -Path "$root\sub", $out | Out-Null
        foreach ($f in "$root\web.config", "$root\sub\a.aspx", "$root\sub\old.bak", "$root\sub\photo.png", "$out\secret.config") { [IO.File]::WriteAllText($f, 'x') }
        New-Item -ItemType Junction -Path "$root\link" -Target $out | Out-Null
        $names = @(Get-WebFile $root | ForEach-Object { $_.Name } | Sort-Object)
        ($names -join ',') | Should -Be 'a.aspx,old.bak,web.config'
    }
    It 'follows a machineKey configSource' {
        (Get-WebConfigLeakInfo '<machineKey configSource="keys.config" />').KeySource | Should -Be 'keys.config'
    }
    It 'checks config and backup files: <Name> is <Hit>' -ForEach @(
        @{ Name = 'web.config'; Hit = $true }, @{ Name = 'machineKey.config'; Hit = $true }, @{ Name = 'web.config.bak'; Hit = $true }
        @{ Name = 'web.old'; Hit = $true }, @{ Name = 'web.config.orig'; Hit = $true }, @{ Name = 'web.configx'; Hit = $false }, @{ Name = 'logo.png'; Hit = $false }
    ) {
        ($Name -match $LeakFileRx) | Should -Be $Hit
    }
}

Describe 'Patterns' {
    It 'flags the short-name request <Uri>' -ForEach @(
        @{ Uri = '/WEB~1.CON' }, @{ Uri = '/app/WEB~1.CON' }, @{ Uri = '/WEB%7E1.CON' }, @{ Uri = '/PROGRA~1/' }
    ) {
        $Uri | Should -Match $ShortNameRx
    }
    It 'does not flag <Uri>' -ForEach @(
        @{ Uri = '/~user/index.html' }, @{ Uri = '/web.config' }, @{ Uri = '/a~b.png' }
    ) {
        $Uri | Should -Not -Match $ShortNameRx
    }
    It 'knows the protected short name <Uri>' -ForEach @(
        @{ Uri = '/WEB~1.CON' }, @{ Uri = '/APP~12.CONFIG' }, @{ Uri = '/DEFAUL~1.ASP' }, @{ Uri = '/WEB~1.BAK' }, @{ Uri = '/GLOBAL~1.ASA' }, @{ Uri = '/SITE~1.MAS' }, @{ Uri = '/web%7e1.con' }
        # Split config files and machine.config (Velociraptor Windows.Detection.NemesIIS, Khatim-Aly README)
        @{ Uri = '/CONNEC~1.CON' }, @{ Uri = '/APPSET~1.CON' }, @{ Uri = '/MACHIN~1.CON' }
    ) {
        $Uri | Should -Match $ProtectedShortRx
    }
    It 'does not call <Uri> protected' -ForEach @(
        @{ Uri = '/PROGRA~1/x.png' }, @{ Uri = '/IMAGE~1.PNG' }, @{ Uri = '/WEB~1.CONX' }, @{ Uri = '/web.config' }
    ) {
        $Uri | Should -Not -Match $ProtectedShortRx
    }
    It 'flags the trigger Range <Range>' -ForEach @(
        @{ Range = 'bytes=99710-,512-' }, @{ Range = 'bytes=1024-,+256-' }
    ) {
        Test-OverreadRange $Range | Should -BeTrue
    }
    It 'does not flag the ordinary Range <Range>' -ForEach @(
        @{ Range = 'bytes=0-99' }, @{ Range = 'bytes=512-,99710-' }, @{ Range = 'bytes=100-,0-' }, @{ Range = '' }, @{ Range = 'bytes=0-0,100-200' }
        @{ Range = 'bytes=0-64,1000000000-1000000064' }   # Lupovis: the two-range scanner lookalike
    ) {
        Test-OverreadRange $Range | Should -BeFalse
    }
    It 'matches the bugcheck code, not a parameter: <Name>' -ForEach @(
        @{ Name = '32-bit 0x3B'; Msg = 'The computer has rebooted from a bugcheck.  The bugcheck was: 0x0000003b (0x00000000c0000005, 0xfffff80412345678, 0x0, 0x0). A dump was saved in: C:\Windows\MEMORY.DMP.'; Hit = $true }
        @{ Name = '64-bit 0x12E'; Msg = 'The bugcheck was: 0x000000000000012e (0x1, 0x2, 0x3, 0x4).'; Hit = $true }
        @{ Name = 'other code'; Msg = 'The bugcheck was: 0x0000001e (0xffffffffc0000096, 0x000000000000003b, 0x0, 0x0).'; Hit = $false }
        @{ Name = '0x3B0 is not 0x3B'; Msg = 'The bugcheck was: 0x000003b0 (0x0).'; Hit = $false }
    ) {
        ($Msg -match $BugcheckRx) | Should -Be $Hit
    }
    It 'rates <Path> as a shell or tool child of w3wp.exe: <Hit>' -ForEach @(
        @{ Path = 'C:\Windows\System32\cmd.exe'; Hit = $true }, @{ Path = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe'; Hit = $true }
        @{ Path = 'C:\Windows\System32\vssadmin.exe'; Hit = $true }, @{ Path = 'C:\Windows\System32\regsvr32.exe'; Hit = $true }
        @{ Path = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'; Hit = $false }     # ASP.NET compiles pages with it
        @{ Path = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\cvtres.exe'; Hit = $false }
        @{ Path = 'C:\Tools\notcmd.exe'; Hit = $false }, @{ Path = 'C:\Windows\System32\netshell.exe'; Hit = $false }
    ) {
        ($Path -match $ShellChild) | Should -Be $Hit
    }
    It 'reads the bugcheck code from event data in any language: <Text>' -ForEach @(
        @{ Text = '0x0000003b (0x00000000c0000005, 0xfffff80412345678, 0x0, 0x0)'; Code = 0x3B }   # WER 1001 param1
        @{ Text = '0x000000000000012e (0x1, 0x2, 0x3, 0x4)'; Code = 0x12E }
        @{ Text = '59'; Code = 0x3B }                                                              # Kernel-Power 41 BugcheckCode, decimal
        @{ Text = '302'; Code = 0x12E }
        @{ Text = '0'; Code = 0 }
        @{ Text = '0x0000000000000000'; Code = 0 }
        @{ Text = ''; Code = $null }
        @{ Text = 'Der Computer wurde neu gestartet'; Code = $null }
        @{ Text = '0x1234567890abcdef (0x0)'; Code = $null }                                      # wider than 32 bits: not a code
    ) {
        ConvertTo-BugcheckCode $Text | Should -Be $Code
    }
    It 'reads the bugcheck code from a 64-bit dump header' {
        $h = New-Object byte[] 64
        [Text.Encoding]::ASCII.GetBytes('PAGEDU64').CopyTo($h, 0)
        [BitConverter]::GetBytes([uint32]0x3B).CopyTo($h, 0x38)
        Get-DumpBugcheck $h | Should -Be 0x3B
        Get-DumpBugcheck (New-Object byte[] 64) | Should -BeNullOrEmpty
        Get-DumpBugcheck (New-Object byte[] 16) | Should -BeNullOrEmpty
    }
    It 'sees <Ip> as private: <Hit>' -ForEach @(
        @{ Ip = '10.1.2.3'; Hit = $true }, @{ Ip = '172.16.0.1'; Hit = $true }, @{ Ip = '192.168.1.1'; Hit = $true }, @{ Ip = '100.64.0.1'; Hit = $true }
        @{ Ip = '::1'; Hit = $true }, @{ Ip = 'fd00::1'; Hit = $true }, @{ Ip = '203.0.113.5'; Hit = $false }, @{ Ip = '172.32.0.1'; Hit = $false }
        @{ Ip = '100.128.0.1'; Hit = $false }, @{ Ip = '2001:db8::1'; Hit = $false }
    ) {
        Test-PrivateIp $Ip | Should -Be $Hit
    }
}

Describe 'Secrets stay out of the report' {
    It 'redacts <Name>' -ForEach @(
        @{ Name = 'sqlcmd -P'; Text = 'C:\x\sqlcmd.exe -S db -U sa -P Secr3t! -Q "select 1"'; Secret = 'Secr3t!' }
        @{ Name = 'a connection string'; Text = 'Server=x;User ID=u;Password=p@ss;'; Secret = 'p@ss' }
        @{ Name = 'pwd='; Text = 'tool.exe pwd=hunter2 /q'; Secret = 'hunter2' }
        @{ Name = 'a -Password switch'; Text = 'x.exe -Password hunter2'; Secret = 'hunter2' }
        @{ Name = 'net user'; Text = 'net user asp$ P@ssw0rd /add'; Secret = 'P@ssw0rd' }
        @{ Name = 'net user with the switch first'; Text = 'net user /add bob Hunter2'; Secret = 'Hunter2' }
        @{ Name = 'net user with a quoted password'; Text = 'net user bob "Hunter 2" /add'; Secret = 'Hunter 2' }
        @{ Name = 'a quoted -P value'; Text = 'sqlcmd -S db -U sa -P "Secr3t one" -Q x'; Secret = 'Secr3t one' }
        @{ Name = 'a double-quoted password='; Text = 'tool password="hunter2"'; Secret = 'hunter2' }
        @{ Name = 'a single-quoted Password='; Text = 'app.exe "Server=x;Password=''hunter2'';"'; Secret = 'hunter2' }
        @{ Name = 'mysql -p'; Text = 'mysql -u root -pHunter2 db'; Secret = 'Hunter2' }
    ) {
        $o = Hide-Secret $Text
        $o | Should -Not -Match ([regex]::Escape($Secret))
        $o | Should -Match '<redacted>'
    }
    It 'leaves <Text> alone' -ForEach @(
        @{ Text = 'net user bob /domain' }, @{ Text = 'Get-ChildItem -Path C:\x' }, @{ Text = 'holds [connection string with a password]' }
        @{ Text = 'Client 203.0.113.5 GET /WEB~1.CON -> 404 win32 0' }
    ) {
        Hide-Secret $Text | Should -Be $Text
    }
}

Describe 'ViewState event 1316' {
    BeforeAll {
        function New-1316([string]$Reason, [string]$State) {
            "Event code: 4009-++-Viewstate verification failed. Reason: $Reason`r`nApplication information:`r`n    Application Virtual Path: /`r`n    Application Path: C:\inetpub\wwwroot\`r`nRequest information:`r`n    Request path: /Default.aspx`r`n    User host address: 203.0.113.5`r`nViewStateException information:`r`n    Exception message: Invalid viewstate.`r`n    Client IP: 203.0.113.5`r`n    Port: 51234`r`n    User-Agent: x`r`n    PersistedState: $State`r`n    Referer: `r`n    Path: /Default.aspx"
        }
    }
    It 'finds gadget and command markers in a plain payload' {
        $p = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('..Microsoft.VisualStudio.Text.Formatting.TextFormattingRunProperties..cmd /c whoami..'))
        $i = Get-ViewStateInfo (New-1316 'Viewstate was invalid.' $p)
        $i.Markers | Should -Contain 'TextFormattingRunProperties'
        ($i.Markers -join ' ') | Should -Match 'cmd /c'
        $i.Reason | Should -Be 'Viewstate was invalid.'
        $i.ClientIp | Should -Be '203.0.113.5'
        $i.Path | Should -Be '/Default.aspx'
        $i.StateLength | Should -Be $p.Length
        $i.Strong | Should -BeTrue
    }
    It 'does not call page text that mentions a command a payload' {
        $p = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('....How to run PowerShell scripts on a schedule....'))
        $i = Get-ViewStateInfo (New-1316 'The viewstate supplied failed integrity check.' $p)
        $i.Strong | Should -BeFalse
        $i.Markers.Count | Should -Be 1
    }
    It 'finds an embedded assembly (UTF-16 text does not hide it either)' {
        $p = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes('MZ This program cannot be run in DOS mode.') + [Text.Encoding]::Unicode.GetBytes('powershell -enc AAAA'))
        $m = (Get-ViewStateInfo (New-1316 'Viewstate was invalid.' $p)).Markers
        $m | Should -Contain 'This program cannot be run in DOS mode'
        $m | Should -Contain 'powershell'
    }
    It 'reports no markers for an encrypted or undecodable payload and does not throw' {
        $rnd = New-Object byte[] 512; (New-Object Random 7).NextBytes($rnd)
        (Get-ViewStateInfo (New-1316 'Viewstate was invalid.' ([Convert]::ToBase64String($rnd)))).Markers.Count | Should -Be 0
        (Get-ViewStateInfo (New-1316 'The viewstate supplied failed integrity check.' '!!not-base64!!')).Markers.Count | Should -Be 0
        (Get-ViewStateInfo (New-1316 'The viewstate supplied failed integrity check.' 'x')).Reason | Should -Match 'integrity'
    }
}

Describe 'Exposure and indicator counts' {
    It 'does not count an unpatched server as a compromise' {
        $c = Get-FindingCounts @([pscustomobject]@{ Check = 'Patch'; Severity = 'High' }, [pscustomobject]@{ Check = 'HTTP/2 or HTTP/3 enabled'; Severity = 'Medium' }, [pscustomobject]@{ Check = 'Patch'; Severity = 'Info' })
        $c.High | Should -Be 0
        $c.Medium | Should -Be 0
        $c.Exposure | Should -Be 2
    }
    It 'still counts real indicators' {
        $c = Get-FindingCounts @([pscustomobject]@{ Check = 'IIS log: staging request then range reply (IIS2Bleed pattern)'; Severity = 'High' }, [pscustomobject]@{ Check = 'web.config leak route'; Severity = 'Medium' }, [pscustomobject]@{ Check = 'Config or backup leak route'; Severity = 'Medium' })
        $c.High | Should -Be 1
        $c.Exposure | Should -Be 2
    }
    It 'only lists check names that the script really reports' {
        foreach ($c in $ExposureChecks) { $Source | Should -Match ("Add-Finding '" + [regex]::Escape($c) + "'") -Because $c }
    }
    It 'counts exposure from the explicit EvidenceType property, not only the check name' {
        $c = Get-FindingCounts @([pscustomobject]@{ Check = 'A name not in the list'; Severity = 'High'; EvidenceType = 'Exposure' })
        $c.High | Should -Be 0
        $c.Exposure | Should -Be 1
    }
    It 'classifies <Check> / <Sev> as <Type>' -ForEach @(
        @{ Check = 'Patch'; Sev = 'High'; Type = 'Exposure' }
        @{ Check = 'web.config leak route'; Sev = 'Medium'; Type = 'Exposure' }
        @{ Check = 'Config or backup leak route'; Sev = 'Medium'; Type = 'Exposure' }
        @{ Check = 'HTTP.sys protocol setting'; Sev = 'Info'; Type = 'Context' }
        @{ Check = 'Unexpected restart: bugcheck 0x3B / 0x12E'; Sev = 'Medium'; Type = 'ExploitationAttempt' }
        @{ Check = 'Process started by w3wp.exe (4688)'; Sev = 'High'; Type = 'PostExploitationActivity' }
        @{ Check = 'New/changed web file'; Sev = 'Medium'; Type = 'PotentialExecutionArtifact' }
        @{ Check = 'Some brand new check'; Sev = 'Info'; Type = 'Context' }
    ) {
        Get-DefaultEvidenceType $Check $Sev | Should -Be $Type
    }
}

Describe 'Exit code (-ExitCode)' {
    It 'returns <Code> for High=<High> Medium=<Medium> Exposure=<Exposure> gaps=<Gaps>' -ForEach @(
        @{ High = 0; Medium = 0; Exposure = 0; Gaps = $false; Code = 0 }
        @{ High = 0; Medium = 1; Exposure = 0; Gaps = $false; Code = 1 }
        @{ High = 1; Medium = 3; Exposure = 1; Gaps = $true;  Code = 2 }
        @{ High = 0; Medium = 0; Exposure = 1; Gaps = $true;  Code = 4 }
        @{ High = 0; Medium = 0; Exposure = 0; Gaps = $true;  Code = 3 }
    ) {
        Get-HuntExitCode ([pscustomobject]@{ High = $High; Medium = $Medium; Exposure = $Exposure }) $Gaps | Should -Be $Code
    }
}

Describe 'CSV formula guard' {
    It 'prefixes <Text>' -ForEach @(@{ Text = '=1+1' }, @{ Text = '+cmd' }, @{ Text = '-2' }, @{ Text = '@SUM(A1)' }, @{ Text = '  =1' }) {
        (Get-SafeCsvText $Text) | Should -Be ("'" + $Text)
    }
    It 'leaves normal text alone' {
        (Get-SafeCsvText 'Client 203.0.113.5 requested') | Should -Be 'Client 203.0.113.5 requested'
    }
}

Describe 'Log path resolution' {
    BeforeAll {
        $script:Map = Get-IisSiteMap ([xml]'<configuration><system.applicationHost><sites><site name="A" id="1"><application path="/"><virtualDirectory path="/" physicalPath="C:\sites\a" /><virtualDirectory path="/img" physicalPath="D:\img" /></application><application path="/shop"><virtualDirectory path="/" physicalPath="C:\sites\shop" /></application></site></sites></system.applicationHost></configuration>')
    }
    It 'resolves <Uri> on site <Site> to <Path>' -ForEach @(
        @{ Site = 'W3SVC1'; File = ''; Uri = '/img/x.png'; Path = 'D:\img\x.png' }
        @{ Site = 'W3SVC1'; File = ''; Uri = '/a/b.css'; Path = 'C:\sites\a\a\b.css' }
        @{ Site = ''; File = 'C:\inetpub\logs\LogFiles\W3SVC1\u_ex261209.log'; Uri = '/shop/logo.png'; Path = 'C:\sites\shop\logo.png' }
        @{ Site = 'W3SVC1'; File = ''; Uri = '/SHOP/Logo.png'; Path = 'C:\sites\shop\Logo.png' }
    ) {
        Resolve-LogUriPath $Map ([pscustomobject]@{ SiteId = $Site; File = $File; UriStem = $Uri }) | Should -Be $Path
    }
    It 'refuses <Name>' -ForEach @(
        @{ Name = 'a parent path'; Site = 'W3SVC1'; Uri = '/../web.config' }
        @{ Name = 'an encoded parent path'; Site = 'W3SVC1'; Uri = '/%2e%2e/web.config' }
        @{ Name = 'a stream name'; Site = 'W3SVC1'; Uri = '/a.png::$DATA' }
        @{ Name = 'an unknown site'; Site = 'W3SVC9'; Uri = '/x.png' }
    ) {
        Resolve-LogUriPath $Map ([pscustomobject]@{ SiteId = $Site; File = ''; UriStem = $Uri }) | Should -BeNullOrEmpty
    }
}

Describe 'IIS log hunt' {
    BeforeAll {
        function New-Log([string[]]$Lines) {
            $p = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.log')
            [IO.File]::WriteAllLines($p, [string[]]$Lines)
            $p
        }
        function Find-In([string[]]$Lines, [scriptblock]$SizeOf, [string[]]$Trusted) {
            $nets = @($Trusted | Where-Object { $_ } | ForEach-Object { ConvertTo-IpNet $_ })
            @(Find-Iis2BleedLogHit -Files (New-Log $Lines) -SinceUtc ([datetime]::MinValue) -SeenFields @{} -SizeOf $SizeOf -TrustedNets $nets)
        }
        $script:Pattern = 'IIS log: staging request then range reply (IIS2Bleed pattern)'
        $script:Probe = 'IIS log: 8.3 short name of a protected file requested'
        $script:Suspect = 'IIS log: suspicious HTTP.sys range response'
        $script:h = '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken'
        $script:Log = New-Log @(
            '#Software: Microsoft Internet Information Services 10.0', $h
            '2026-12-09 10:00:00 10.0.0.5 GET /iisstart.png - 443 - 203.0.113.5 python-httpx/0.28 - 200 0 0 3'
            '2026-12-09 10:00:01 10.0.0.5 GET /WEB~1.CON - 443 - 203.0.113.5 python-httpx/0.28 - 404 0 0 2'
            '2026-12-09 10:00:02 10.0.0.5 GET /iisstart.png - 443 - 203.0.113.5 python-httpx/0.28 - 206 0 998 4'
            '2026-12-09 10:05:00 10.0.0.5 GET /WEB~1.CON - 443 - 198.51.100.7 scanner - 404 0 2 1'
            '2026-12-09 10:05:01 10.0.0.5 GET /PROGRA~1/ - 443 - 198.51.100.8 scanner - 404 0 2 1'
            '2026-12-09 10:06:00 10.0.0.5 GET /video.mp4 - 443 - 192.0.2.10 Mozilla - 206 0 0 9'
            '2026-12-09 10:07:00 10.0.0.5 GET /logo.png - 443 - 192.0.2.11 Mozilla - 206 0 998 9'
            '2026-11-01 10:00:00 10.0.0.5 GET /WEB~1.CON - 443 - 192.0.2.99 old - 404 0 0 1'
        )
        $script:Seen = @{}
        $script:Rows = @(Find-Iis2BleedLogHit -Files $Log -SinceUtc ([datetime]::new(2026, 11, 21, 0, 0, 0, [DateTimeKind]::Utc)) -SeenFields $Seen)
    }
    It 'reports the short-name 404 followed by a 206 as High with High confidence (Win32 998)' {
        $r = @($Rows | Where-Object Check -eq $Pattern)
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'High'
        $r[0].Confidence | Should -Be 'High'
        $r[0].Detail | Should -Match '203\.0\.113\.5'
    }
    It 'reports a protected short-name probe without a range reply as Medium' {
        $r = @($Rows | Where-Object Check -eq $Probe)
        $r.Count | Should -Be 1
        $r[0].Detail | Should -Match '198\.51\.100\.7'
    }
    It 'counts other short-name requests as Info only' {
        @($Rows | Where-Object { $_.Check -eq 'IIS log: 8.3 short-name or config requests' -and $_.Severity -eq 'Info' }).Count | Should -Be 1
    }
    It 'reports a lone 206 with Win32 998 as Medium, one condition, Low confidence (I2B-LOG-004)' {
        $r = @($Rows | Where-Object Check -eq $Suspect)
        $r.Count | Should -Be 1
        $r[0].Detail | Should -Match '192\.0\.2\.11'
        $r[0].Detail | Should -Match 'Conditions observed \(1\).*Win32 status 998'
        $r[0].Severity | Should -Be 'Medium'
        $r[0].Confidence | Should -Be 'Low'
        $r[0].RuleId | Should -Be 'I2B-LOG-004'
    }
    It 'ignores ordinary partial content and lines before the window' {
        ($Rows.Detail -join ' ') | Should -Not -Match '192\.0\.2\.10|192\.0\.2\.99'
    }
    It 'records the log fields it saw' {
        $Seen.ContainsKey('sc-win32-status') | Should -BeTrue
        $Seen.ContainsKey('cs-version') | Should -BeFalse
    }
    It 'never gives High on an address and a status alone: a 206 minutes later without evidence is Medium / Low (I2B-LOG-002)' {
        $r = @(Find-In @($h
            '2026-12-09 10:00:00 10.0.0.5 GET /WEB~1.CON - 443 - 203.0.113.9 x - 404 0 0 1'
            '2026-12-09 10:04:00 10.0.0.5 GET /a.png - 443 - 203.0.113.9 x - 206 0 0 1') | Where-Object Check -eq $Pattern)
        $r[0].Severity | Should -Be 'Medium'
        $r[0].Confidence | Should -Be 'Low'
        $r[0].RuleId | Should -Be 'I2B-LOG-002'
        $r[0].Detail | Should -Match 'a 206 alone is not confirmation'
    }
    It 'raises confidence to Moderate, never severity, when the protected name was asked for twice before the reply (IIS caches on the second request)' {
        $r = @(Find-In @($h
            '2026-12-09 10:00:00 10.0.0.5 GET /WEB~1.CON - 443 - 203.0.113.9 x - 404 0 0 1'
            '2026-12-09 10:00:01 10.0.0.5 GET /web~1.con - 443 - 203.0.113.9 x - 404 0 0 1'
            '2026-12-09 10:04:00 10.0.0.5 GET /a.png - 443 - 203.0.113.9 x - 206 0 0 1') | Where-Object Check -eq $Pattern)
        $r[0].Severity | Should -Be 'Medium'
        $r[0].Confidence | Should -Be 'Moderate'
        $r[0].Detail | Should -Match '2 times before the reply'
    }
    It 'does not count a request for the same name after the reply as priming' {
        $r = @(Find-In @($h
            '2026-12-09 10:00:00 10.0.0.5 GET /WEB~1.CON - 443 - 203.0.113.9 x - 404 0 0 1'
            '2026-12-09 10:04:00 10.0.0.5 GET /a.png - 443 - 203.0.113.9 x - 206 0 0 1'
            '2026-12-09 10:05:00 10.0.0.5 GET /WEB~1.CON - 443 - 203.0.113.9 x - 404 0 0 1') | Where-Object Check -eq $Pattern)
        $r[0].Confidence | Should -Be 'Low'
        $r[0].Detail | Should -Not -Match 'times before the reply'
    }
    It 'sees HTTP/2 and HTTP/3 in cs-version, not HTTP/1.1 or a path: <Line>' -ForEach @(
        @{ Line = '2026-12-09 10:00:00 GET /a.png 443 HTTP/2 203.0.113.9 200 0 0'; Hit = $true }
        @{ Line = '2026-12-09 10:00:00 GET /a.png 443 HTTP/3 203.0.113.9 200 0 0'; Hit = $true }
        @{ Line = '2026-12-09 10:00:00 GET /a.png 443 HTTP/2.0 203.0.113.9 200 0 0'; Hit = $true }
        @{ Line = '2026-12-09 10:00:00 GET /a.png 443 HTTP/1.1 203.0.113.9 200 0 0'; Hit = $false }
        @{ Line = '2026-12-09 10:00:00 GET /docs/HTTP/2/intro.html 443 HTTP/1.1 203.0.113.9 200 0 0'; Hit = $false }
    ) {
        ($Line -match $Http2LineRx) | Should -Be $Hit
    }
    It 'does not correlate a 206 outside the window' {
        $r = Find-In @($h
            '2026-12-09 10:00:00 10.0.0.5 GET /WEB~1.CON - 443 - 203.0.113.9 x - 404 0 0 1'
            '2026-12-09 11:00:00 10.0.0.5 GET /a.png - 443 - 203.0.113.9 x - 206 0 0 1')
        @($r | Where-Object Severity -eq 'High').Count | Should -Be 0
        @($r | Where-Object Check -eq $Probe).Count | Should -Be 1
    }
    It 'ignores a range reply that came before the staging request' {
        $r = Find-In @($h
            '2026-12-09 10:00:00 10.0.0.5 GET /movie.png - 443 - 203.0.113.9 x - 206 0 0 1'
            '2026-12-09 10:00:20 10.0.0.5 GET /WEB~1.CON - 443 - 203.0.113.9 x - 404 0 0 1')
        @($r | Where-Object Check -eq $Pattern).Count | Should -Be 0
        @($r | Where-Object Check -eq $Probe).Count | Should -Be 1
    }
    It 'does not correlate a short-name guess (Win32 2) or a request a "~" rule refused (404.5)' {
        $r = Find-In @($h
            '2026-12-09 10:00:00 10.0.0.5 GET /ABCDEF~1.CON - 443 - 203.0.113.9 x - 404 0 2 1'
            '2026-12-09 10:00:10 10.0.0.5 GET /a.pdf - 443 - 203.0.113.9 x - 206 0 0 1'
            '2026-12-09 10:00:00 10.0.0.5 GET /WEB~1.CON - 443 - 203.0.113.10 x - 404 5 0 1'
            '2026-12-09 10:00:10 10.0.0.5 GET /a.pdf - 443 - 203.0.113.10 x - 206 0 0 1')
        @($r | Where-Object Check -eq $Pattern).Count | Should -Be 0
        @($r | Where-Object Check -eq $Probe).Count | Should -Be 2
    }
    It 'prefers the reply with Win32 998 over a nearer one without it' {
        $r = Find-In @($h
            '2026-12-09 10:00:00 10.0.0.5 GET /WEB~1.CON - 443 - 203.0.113.9 x - 404 0 0 1'
            '2026-12-09 10:02:00 10.0.0.5 GET /a.png - 443 - 203.0.113.9 x - 206 0 0 1'
            '2026-12-09 10:04:00 10.0.0.5 GET /a.png - 443 - 203.0.113.9 x - 206 0 998 1')
        $p = @($r | Where-Object Check -eq $Pattern)
        $p[0].Severity | Should -Be 'High'
        $p[0].Confidence | Should -Be 'Moderate'
        $p[0].RuleId | Should -Be 'I2B-LOG-002'
        $p[0].Detail | Should -Match '240 s later'
    }
    It 'correlates a split config requested by its real name (404.7)' {
        $r = Find-In @($h
            '2026-12-09 10:00:00 10.0.0.5 GET /machineKey.config - 443 - 203.0.113.9 x - 404 7 0 1'
            '2026-12-09 10:00:05 10.0.0.5 GET /a.png - 443 - 203.0.113.9 x - 206 0 0 1')
        $p = @($r | Where-Object Check -eq $Pattern)
        $p.Count | Should -Be 1
        $p[0].Severity | Should -Be 'High'
        $p[0].Confidence | Should -Be 'Moderate'
        $p[0].RuleId | Should -Be 'I2B-LOG-001'
    }
    It 'treats a real-name config request that was not refused as ordinary' {
        $r = Find-In @($h
            '2026-12-09 10:00:00 10.0.0.5 GET /web.config - 443 - 203.0.113.9 x - 404 8 0 1'
            '2026-12-09 10:00:05 10.0.0.5 GET /a.png - 443 - 203.0.113.9 x - 206 0 0 1')
        @($r | Where-Object Check -eq $Pattern).Count | Should -Be 0
    }
    It 'reports the POST to an .aspx page that follows the reply' {
        $r = Find-In @($h
            '2026-12-09 10:00:00 10.0.0.5 GET /WEB~1.CON - 443 - 203.0.113.9 x - 404 0 0 1'
            '2026-12-09 10:00:01 10.0.0.5 GET /a.png - 443 - 203.0.113.9 x - 206 0 998 1'
            '2026-12-09 10:00:02 10.0.0.5 POST /Default.aspx - 443 - 203.0.113.9 x - 302 0 0 1')
        @($r | Where-Object Check -eq $Pattern)[0].Detail | Should -Match 'POST.*Default\.aspx'
    }
    It 'lowers a private c-ip without a marker to Medium / Low (proxy or load balancer)' {
        $r = Find-In @($h
            '2026-12-09 10:00:00 10.0.0.5 GET /WEB~1.CON - 443 - 10.0.0.9 x - 404 0 0 1'
            '2026-12-09 10:00:05 10.0.0.5 GET /a.png - 443 - 10.0.0.9 x - 206 0 0 1')
        $p = @($r | Where-Object Check -eq $Pattern)
        $p[0].Severity | Should -Be 'Medium'
        $p[0].Confidence | Should -Be 'Low'
        $p[0].Detail | Should -Match 'private address'
    }
    It 'does not merge two clients behind one untrusted proxy into a high-confidence chain' {
        $lines = @('#Fields: date time cs-method cs-uri-stem c-ip X-Forwarded-For sc-status sc-substatus sc-win32-status'
            '2026-12-09 10:00:00 GET /WEB~1.CON 10.0.0.9 203.0.113.50 404 0 0'
            '2026-12-09 10:00:05 GET /a.png 10.0.0.9 198.51.100.60 206 0 0')
        $p = @(Find-In $lines | Where-Object Check -eq $Pattern)
        $p.Count | Should -Be 1
        $p[0].Severity | Should -Be 'Medium'
        $p[0].Confidence | Should -Be 'Low'
        $p[0].Detail | Should -Match 'not in -TrustedProxy'
    }
    It 'keeps two clients behind a trusted proxy apart' {
        $r = Find-In @('#Fields: date time cs-method cs-uri-stem c-ip X-Forwarded-For sc-status sc-substatus sc-win32-status'
            '2026-12-09 10:00:00 GET /WEB~1.CON 10.0.0.9 203.0.113.50 404 0 0'
            '2026-12-09 10:00:05 GET /a.png 10.0.0.9 198.51.100.60 206 0 0') -Trusted '10.0.0.0/24'
        @($r | Where-Object Check -eq $Pattern).Count | Should -Be 0
        @($r | Where-Object Check -eq $Probe)[0].Detail | Should -Match 'Client 203\.0\.113\.50 \(via trusted proxy 10\.0\.0\.9\)'
    }
    It 'uses the address the trusted proxy added, not one the client put first in X-Forwarded-For' {
        $r = Find-In @('#Fields: date time cs-method cs-uri-stem c-ip X-Forwarded-For sc-status sc-substatus sc-win32-status'
            '2026-12-09 10:00:00 GET /WEB~1.CON 10.0.0.9 1.1.1.1,+203.0.113.50 404 0 0'
            '2026-12-09 10:00:01 GET /a.png 10.0.0.9 2.2.2.2,+203.0.113.50 206 0 998') -Trusted '10.0.0.9'
        $p = @($r | Where-Object Check -eq $Pattern)
        $p.Count | Should -Be 1
        $p[0].Detail | Should -Match 'Client 203\.0\.113\.50'
        $p[0].Confidence | Should -Be 'High'
    }
    It 'walks a chain of trusted proxies from the right' {
        $r = Find-In @('#Fields: date time cs-method cs-uri-stem c-ip X-Forwarded-For sc-status sc-substatus sc-win32-status'
            '2026-12-09 10:00:00 GET /WEB~1.CON 10.0.0.9 203.0.113.50,+10.1.0.4 404 0 0'
            '2026-12-09 10:00:01 GET /a.png 10.0.0.9 203.0.113.50,+10.1.0.4 206 0 998') -Trusted '10.0.0.9', '10.1.0.0/16'
        @($r | Where-Object Check -eq $Pattern)[0].Detail | Should -Match 'Client 203\.0\.113\.50'
    }
    It 'does not count a real-name config request as staging when the file does not exist' {
        $lines = @($h
            '2026-12-09 10:00:00 10.0.0.5 GET /appsettings.config - 443 - 203.0.113.9 x - 404 7 0 1'
            '2026-12-09 10:05:00 10.0.0.5 GET /video.mp4 - 443 - 203.0.113.9 x - 206 0 0 1')
        @(Find-In $lines { -1 } | Where-Object Check -eq $Pattern).Count | Should -Be 0
        @(Find-In $lines { 2000 } | Where-Object Check -eq $Pattern).Count | Should -Be 1
    }
    It 'sees a 206 when sc-status is the last column' {
        $r = Find-In @('#Fields: date time cs-method cs-uri-stem c-ip sc-win32-status sc-status'
            '2026-12-09 10:00:00 GET /favicon.ico 203.0.113.9 0 206', '2026-12-09 10:00:01 GET /favicon.ico 203.0.113.9 0 206'
            '2026-12-09 10:00:02 GET /favicon.ico 203.0.113.9 0 206', '2026-12-09 10:00:03 GET /favicon.ico 203.0.113.9 0 206')
        @($r | Where-Object { $_.Check -eq $Suspect -and $_.Detail -match 'partial responses for /favicon\.ico' }).Count | Should -Be 1
    }
    It 'does not let a public client pick its identity with X-Forwarded-For' {
        $r = Find-In @('#Fields: date time cs-method cs-uri-stem c-ip X-Forwarded-For sc-status sc-substatus sc-win32-status'
            '2026-12-09 10:00:00 GET /WEB~1.CON 203.0.113.9 1.1.1.1 404 0 0'
            '2026-12-09 10:00:05 GET /a.png 203.0.113.9 2.2.2.2 206 0 0')
        @($r | Where-Object Check -eq $Pattern).Count | Should -Be 1
    }
    It 'does not match a client whose address only contains the prober address' {
        $r = Find-In @($h
            '2026-12-09 10:00:00 10.0.0.5 GET /WEB~1.CON - 443 - 98.51.100.1 x - 404 0 0 1'
            '2026-12-09 10:00:05 10.0.0.5 GET /a.png - 443 - 198.51.100.1 x - 206 0 998 1')
        @($r | Where-Object Check -eq $Pattern).Count | Should -Be 0
    }
    It 'flags a 206 larger than the file on disk' {
        $r = Find-In @('#Fields: date time cs-method cs-uri-stem c-ip sc-status sc-substatus sc-win32-status sc-bytes'
            '2026-12-09 10:00:00 GET /logo.png 198.51.100.20 206 0 0 30000'
            '2026-12-09 10:00:01 GET /logo.png 198.51.100.21 206 0 0 9000') { 10000 }
        $o = @($r | Where-Object Check -eq $Suspect)
        $o.Count | Should -Be 1
        $o[0].Detail | Should -Match '198\.51\.100\.20'
        $o[0].Detail | Should -Match 'larger than the file.*Range not logged'
        $o[0].EvidenceType | Should -Be 'PotentialDataExfiltration'
    }
    It 'flags four 206 responses for one small static file within a minute, unless the file is too large to be a vehicle' {
        $lines = @('#Fields: date time cs-method cs-uri-stem c-ip sc-status sc-substatus sc-win32-status'
            '2026-12-09 10:00:00 GET /favicon.ico 198.51.100.30 206 0 0', '2026-12-09 10:00:10 GET /favicon.ico 198.51.100.30 206 0 0'
            '2026-12-09 10:00:20 GET /favicon.ico 198.51.100.30 206 0 0', '2026-12-09 10:00:30 GET /favicon.ico 198.51.100.30 206 0 0'
            '2026-12-09 10:00:00 GET /hero.jpg 198.51.100.31 206 0 0', '2026-12-09 10:05:00 GET /hero.jpg 198.51.100.31 206 0 0')
        $b = @(Find-In $lines | Where-Object Check -eq $Suspect)
        $b.Count | Should -Be 1
        $b[0].Detail | Should -Match '198\.51\.100\.30'
        @(Find-In $lines { 1MB } | Where-Object Check -eq $Suspect).Count | Should -Be 0
    }
    It 'does not correlate a 200 with Win32 998 (one community lab), but reports it as Medium' {
        $r = Find-In @($h
            '2026-12-09 10:00:00 10.0.0.5 GET /WEB~1.CON - 443 - 203.0.113.9 x - 404 0 0 1'
            '2026-12-09 10:00:05 10.0.0.5 GET /a.png - 443 - 203.0.113.9 x - 200 0 998 1')
        @($r | Where-Object Check -eq $Pattern).Count | Should -Be 0
        @($r | Where-Object Check -eq $Probe).Count | Should -Be 1
        @($r | Where-Object { $_.Check -eq $Suspect -and $_.Detail -match 'logged as 200' }).Count | Should -Be 1
    }
    It 'flags a logged Range header with the trigger shape (custom field)' {
        $r = Find-In @('#Fields: date time s-ip cs-method cs-uri-stem c-ip sc-status sc-win32-status Range'
            '2026-12-09 10:00:00 10.0.0.5 GET /a.png 203.0.113.7 206 0 bytes=99710-,512-'
            '2026-12-09 10:00:01 10.0.0.5 GET /b.mp4 203.0.113.8 206 0 bytes=0-1023')
        $t = @($r | Where-Object Check -eq 'IIS log: Range header with the IIS2Bleed trigger shape')
        $t.Count | Should -Be 1
        $t[0].Detail | Should -Match '203\.0\.113\.7'
    }
    It 'maps columns by name, whatever the field order' {
        $r = Find-In @('#Fields: sc-win32-status sc-status c-ip cs-uri-stem cs-method time date'
            '0 404 203.0.113.9 /WEB~1.CON GET 10:00:00 2026-12-09'
            '998 206 203.0.113.9 /a.png GET 10:00:02 2026-12-09')
        @($r | Where-Object Severity -eq 'High').Count | Should -Be 1
    }
    It 'returns nothing for an unreadable path without throwing' {
        { Find-Iis2BleedLogHit -Files (Join-Path $TestDrive 'missing.log') -SinceUtc ([datetime]::MinValue) -SeenFields @{} } | Should -Not -Throw
    }
}

Describe 'Correlation windows, sites and evidence (I2B-LOG-001 / 002)' {
    BeforeAll {
        function New-Log([string[]]$Lines) {
            $p = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.log')
            [IO.File]::WriteAllLines($p, [string[]]$Lines)
            $p
        }
        function Find-In([string[]]$Lines, [scriptblock]$SizeOf) { @(Find-Iis2BleedLogHit -Files (New-Log $Lines) -SinceUtc ([datetime]::MinValue) -SeenFields @{} -SizeOf $SizeOf) }
        $script:Pattern = 'IIS log: staging request then range reply (IIS2Bleed pattern)'
        $script:H = '#Fields: date time s-sitename cs-method cs-uri-stem c-ip cs-version sc-status sc-substatus sc-win32-status sc-bytes Range'
        function Pair([string]$ReplyTime, [string]$Win32 = '0', [string]$Version = 'HTTP/2', [string]$Site = 'W3SVC1') {
            @(Find-In @($H
                '2026-12-09 10:00:00 W3SVC1 GET /WEB~1.CON 203.0.113.9 HTTP/2 404 0 0 300 -'
                "2026-12-09 $ReplyTime $Site GET /a.png 203.0.113.9 $Version 206 0 $Win32 900 -") | Where-Object Check -eq $Pattern)
        }
    }
    It 'pairs a 206 <Gap> after staging as <Rule> with <Sev> / <Conf> (Win32 <W>)' -ForEach @(
        @{ Gap = '5 s';   Time = '10:00:05'; W = '0';   Rule = 'I2B-LOG-001'; Sev = 'High';   Conf = 'Moderate' }
        @{ Gap = '5 s';   Time = '10:00:05'; W = '998'; Rule = 'I2B-LOG-001'; Sev = 'High';   Conf = 'High' }
        @{ Gap = '30 s';  Time = '10:00:30'; W = '0';   Rule = 'I2B-LOG-001'; Sev = 'High';   Conf = 'Moderate' }
        @{ Gap = '31 s';  Time = '10:00:31'; W = '0';   Rule = 'I2B-LOG-002'; Sev = 'Medium'; Conf = 'Low' }
        @{ Gap = '31 s';  Time = '10:00:31'; W = '998'; Rule = 'I2B-LOG-002'; Sev = 'High';   Conf = 'Moderate' }
        @{ Gap = '600 s'; Time = '10:10:00'; W = '0';   Rule = 'I2B-LOG-002'; Sev = 'Medium'; Conf = 'Low' }
    ) {
        $p = @(Pair $Time $W)
        $p.Count | Should -Be 1
        $p[0].RuleId | Should -Be $Rule
        $p[0].Severity | Should -Be $Sev
        $p[0].Confidence | Should -Be $Conf
    }
    It 'does not pair a 206 601 s after staging' {
        @(Pair '10:10:01').Count | Should -Be 0
    }
    It 'does not pair a staging request on one site with a reply on another site' {
        @(Pair '10:00:05' '998' 'HTTP/2' 'W3SVC2').Count | Should -Be 0
    }
    It 'keeps sites apart by log folder when s-sitename is not logged' {
        $d1 = Join-Path $TestDrive 'W3SVC1'; $d2 = Join-Path $TestDrive 'W3SVC2'; New-Item -ItemType Directory -Force $d1, $d2 | Out-Null
        $f = '#Fields: date time cs-method cs-uri-stem c-ip sc-status sc-substatus sc-win32-status'
        [IO.File]::WriteAllLines("$d1\u_ex1.log", [string[]]@($f, '2026-12-09 10:00:00 GET /WEB~1.CON 203.0.113.9 404 0 0'))
        [IO.File]::WriteAllLines("$d2\u_ex1.log", [string[]]@($f, '2026-12-09 10:00:05 GET /a.png 203.0.113.9 206 0 998'))
        $r = @(Find-Iis2BleedLogHit -Files "$d1\u_ex1.log", "$d2\u_ex1.log" -SinceUtc ([datetime]::MinValue) -SeenFields @{})
        @($r | Where-Object Check -eq $Pattern).Count | Should -Be 0
        @($r | Where-Object Check -eq 'IIS log: suspicious HTTP.sys range response')[0].Detail | Should -Match 'on site W3SVC2'
    }
    It 'lowers a reply logged as HTTP/1.1 to Medium / Low: the over-read needs HTTP/2 or HTTP/3' {
        $p = @(Pair '10:00:05' '998' 'HTTP/1.1')
        $p[0].Severity | Should -Be 'Medium'
        $p[0].Confidence | Should -Be 'Low'
        $p[0].Detail | Should -Match 'does not reach the bug'
    }
    It 'counts a reply larger than the file as evidence' {
        $p = @(Find-In @($H
            '2026-12-09 10:00:00 W3SVC1 GET /WEB~1.CON 203.0.113.9 HTTP/2 404 0 0 300 -'
            '2026-12-09 10:00:05 W3SVC1 GET /a.png 203.0.113.9 HTTP/2 206 0 0 30000 -') { 10000 } | Where-Object Check -eq $Pattern)
        $p[0].Confidence | Should -Be 'High'
        $p[0].EvidenceType | Should -Be 'PotentialDataExfiltration'
        $p[0].Detail | Should -Match 'sent 30000 bytes'
    }
    It 'reports the request sequence a public PoC publishes as I2B-LOG-001 High / <Conf> (Range logged: <Logged>)' -ForEach @(
        @{ Logged = $true; Conf = 'High' }, @{ Logged = $false; Conf = 'Moderate' }
    ) {
        # Ibonok/CVE-2026-145705-Poc README (community, corroboration only): a bytes=0-99 probe and two GETs of the vehicle, then WEB~1.CON,
        # WEB~2.CON and /web.config twice each, then Range: bytes=<size>-,<n>- on the vehicle.
        $lines = @(
            '2026-12-09 10:00:00 W3SVC1 GET / 203.0.113.9 HTTP/2 200 0 0 700 -'
            '2026-12-09 10:00:00 W3SVC1 GET /images/header.png 203.0.113.9 HTTP/2 206 0 0 400 bytes=0-99'
            '2026-12-09 10:00:01 W3SVC1 GET /images/header.png 203.0.113.9 HTTP/2 200 0 0 27800 -'
            '2026-12-09 10:00:01 W3SVC1 GET /images/header.png 203.0.113.9 HTTP/2 200 0 0 27800 -'
            '2026-12-09 10:00:01 W3SVC1 GET /WEB~1.CON 203.0.113.9 HTTP/2 404 0 0 300 -'
            '2026-12-09 10:00:01 W3SVC1 GET /WEB~1.CON 203.0.113.9 HTTP/2 404 0 0 300 -'
            '2026-12-09 10:00:02 W3SVC1 GET /WEB~2.CON 203.0.113.9 HTTP/2 404 0 2 300 -'
            '2026-12-09 10:00:02 W3SVC1 GET /WEB~2.CON 203.0.113.9 HTTP/2 404 0 2 300 -'
            '2026-12-09 10:00:02 W3SVC1 GET /web.config 203.0.113.9 HTTP/2 404 7 0 300 -'
            '2026-12-09 10:00:02 W3SVC1 GET /web.config 203.0.113.9 HTTP/2 404 7 0 300 -'
            '2026-12-09 10:00:03 W3SVC1 GET /images/header.png 203.0.113.9 HTTP/2 206 0 0 27800 bytes=27487-,256-')
        $hdr = $H
        if (-not $Logged) { $lines = @($lines | ForEach-Object { $_ -replace ' \S+$' }); $hdr = $H -replace ' Range$' }
        $r = @(Find-In (@($hdr) + $lines))
        $p = @($r | Where-Object RuleId -eq 'I2B-LOG-001')
        $p.Count | Should -Be 1
        $p[0].Severity | Should -Be 'High'
        $p[0].Confidence | Should -Be $Conf
        $p[0].Detail | Should -Match '2 times before the reply'
        @($r | Where-Object RuleId -eq 'I2B-LOG-005').Count | Should -Be ([int]$Logged)
        @($r | Where-Object RuleId -in 'I2B-LOG-003', 'I2B-LOG-004', 'I2B-LOG-007').Count | Should -Be 0
    }
    It 'counts a burst on a vehicle over 256 KB only when the server caches files that large' {
        $f = New-Log (@($H) + @(0..3 | ForEach-Object { "2026-12-09 10:00:0$_ W3SVC1 GET /big.png 203.0.113.9 HTTP/2 206 0 0 900 -" }))
        $burst = { param($Rows) @($Rows | Where-Object { $_.RuleId -eq 'I2B-LOG-004' -and $_.Detail -match 'partial responses for /big\.png' }).Count }
        & $burst @(Find-Iis2BleedLogHit -Files $f -SinceUtc ([datetime]::MinValue) -SeenFields @{} -SizeOf { 300KB }) | Should -Be 0
        & $burst @(Find-Iis2BleedLogHit -Files $f -SinceUtc ([datetime]::MinValue) -SeenFields @{} -SizeOf { 300KB } -MaxCachedBytes 1MB) | Should -Be 1
    }
    It 'counts a burst when every request carries its own query string (cache-busting)' {
        # kasem545 and Hann1bl3L3ct3r READMEs (community): a unique query string on each vehicle request, logged in cs-uri-query.
        $q = 'i2b=256', 'i2b=512', 'i2b=1024', 'i2b=2048'
        $f = New-Log (@('#Fields: date time s-sitename cs-method cs-uri-stem cs-uri-query c-ip cs-version sc-status sc-substatus sc-win32-status sc-bytes') +
            @(0..3 | ForEach-Object { "2026-12-09 10:00:0$_ W3SVC1 GET /css/style.css $($q[$_]) 203.0.113.9 HTTP/2 206 0 0 900" }))
        $r = @(Find-Iis2BleedLogHit -Files $f -SinceUtc ([datetime]::MinValue) -SeenFields @{} -SizeOf { 184050 })
        @($r | Where-Object { $_.RuleId -eq 'I2B-LOG-004' -and $_.Detail -match '4 partial responses for /css/style\.css' }).Count | Should -Be 1
    }
    It 'reports a run with no range reply (Splunk attack_data iis2bleed dataset) as staging only, not as a pair' {
        # splunk/attack_data datasets/emerging_threats/iis2bleed/iis.log (2026-12-10), first run, fields cut to those the check reads:
        # four GETs of the vehicle, two WEB~1.CON 404s with Win32 0, two GETs with a cache-busting query, all over HTTP/1.1, no 206.
        $l = @('#Fields: date time s-sitename cs-method cs-uri-stem cs-uri-query c-ip cs-version sc-status sc-substatus sc-win32-status') +
            @(1..4 | ForEach-Object { '2026-12-10 16:21:39 W3SVC1 GET /Content/Site.css - 198.51.100.10 HTTP/1.1 200 0 0' }) +
            @(1..2 | ForEach-Object { '2026-12-10 16:21:39 W3SVC1 GET /WEB~1.CON - 198.51.100.10 HTTP/1.1 404 0 0' }) +
            @('2026-12-10 16:21:39 W3SVC1 GET /Content/Site.css probe=2645299708 198.51.100.10 HTTP/1.1 200 0 0'
              '2026-12-10 16:21:39 W3SVC1 GET /Content/Site.css r=2977461471 198.51.100.10 HTTP/1.1 200 0 0')
        $r = @(Find-In $l)
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'I2B-LOG-003'
        $r[0].Severity | Should -Be 'Medium'
        $r[0].Detail | Should -Match 'No range reply to this client'
    }
    It 'pairs a 206 logged <Skew> s before staging as I2B-LOG-006, Medium / <Conf> (Win32 <W>)' -ForEach @(
        @{ Skew = 1; W = '0';   Conf = 'Low' }
        @{ Skew = 2; W = '998'; Conf = 'Moderate' }
    ) {
        $r = @(Find-In @($H
            "2026-12-09 10:00:0$(5 - $Skew) W3SVC1 GET /a.png 203.0.113.9 HTTP/2 206 0 $W 900 -"
            '2026-12-09 10:00:05 W3SVC1 GET /WEB~1.CON 203.0.113.9 HTTP/2 404 0 0 300 -'))
        $f = @($r | Where-Object RuleId -eq 'I2B-LOG-006')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Medium'
        $f[0].Confidence | Should -Be $Conf
        $f[0].Detail | Should -Match "logged $Skew s before"
        @($r | Where-Object RuleId -eq 'I2B-LOG-003').Count | Should -Be 0
    }
    It 'does not pair a 206 logged 3 s before staging' {
        $r = @(Find-In @($H
            '2026-12-09 10:00:02 W3SVC1 GET /a.png 203.0.113.9 HTTP/2 206 0 998 900 -'
            '2026-12-09 10:00:05 W3SVC1 GET /WEB~1.CON 203.0.113.9 HTTP/2 404 0 0 300 -'))
        @($r | Where-Object RuleId -in 'I2B-LOG-001', 'I2B-LOG-002', 'I2B-LOG-006').Count | Should -Be 0
        @($r | Where-Object RuleId -eq 'I2B-LOG-003').Count | Should -Be 1
    }
    It 'prefers the pair in order over one logged out of order' {
        $r = @(Find-In @($H
            '2026-12-09 10:00:04 W3SVC1 GET /a.png 203.0.113.9 HTTP/2 206 0 0 900 -'
            '2026-12-09 10:00:05 W3SVC1 GET /WEB~1.CON 203.0.113.9 HTTP/2 404 0 0 300 -'
            '2026-12-09 10:00:06 W3SVC1 GET /a.png 203.0.113.9 HTTP/2 206 0 998 900 -'))
        @($r | Where-Object RuleId -eq 'I2B-LOG-001').Count | Should -Be 1
        @($r | Where-Object RuleId -eq 'I2B-LOG-006').Count | Should -Be 0
    }
    It 'lists the second offsets of a trigger-Range sweep' {
        $r = @(Find-In @($H
            '2026-12-09 10:00:00 W3SVC1 GET /vehicle.png 203.0.113.9 HTTP/2 206 0 998 900 bytes=99710-,256-'
            '2026-12-09 10:00:01 W3SVC1 GET /vehicle.png 203.0.113.9 HTTP/2 206 0 998 900 bytes=99710-,512-'
            '2026-12-09 10:00:02 W3SVC1 GET /vehicle.png 203.0.113.9 HTTP/2 206 0 998 900 bytes=99710-,2048-'
            '2026-12-09 10:00:03 W3SVC1 GET /vehicle.png 203.0.113.9 HTTP/2 206 0 998 900 bytes=99710-,1024-') | Where-Object RuleId -eq 'I2B-LOG-005')
        $r[0].Detail | Should -Match 'Second offsets: 256, 512, 1024, 2048 \(4 distinct'
        $one = @(Find-In @($H, '2026-12-09 10:00:00 W3SVC1 GET /vehicle.png 203.0.113.9 HTTP/2 206 0 998 900 bytes=99710-,256-') | Where-Object RuleId -eq 'I2B-LOG-005')
        $one[0].Detail | Should -Not -Match 'Second offsets'
    }
    It 'reports the small-favicon audit shape bytes=<size>-,4096- as a Medium / Low probe (I2B-LOG-007), not as the trigger' {
        $r = @(Find-In @($H, '2026-12-09 10:00:00 W3SVC1 GET /favicon.ico 203.0.113.9 HTTP/2 206 0 998 900 bytes=1150-,4096-'))
        @($r | Where-Object RuleId -eq 'I2B-LOG-005').Count | Should -Be 0
        $p = @($r | Where-Object RuleId -eq 'I2B-LOG-007')
        $p.Count | Should -Be 1
        $p[0].Severity | Should -Be 'Medium'
        $p[0].Confidence | Should -Be 'Low'
        $p[0].Detail | Should -Match '206/998'
    }
    It 'does not report the trigger order or other ranges as the probe shape' {
        $r = @(Find-In @($H
            '2026-12-09 10:00:00 W3SVC1 GET /vehicle.png 203.0.113.9 HTTP/2 206 0 998 900 bytes=99710-,256-'
            '2026-12-09 10:00:00 W3SVC1 GET /video.mp4 203.0.113.7 HTTP/2 206 0 0 900 bytes=0-64,1000000000-1000000064'
            '2026-12-09 10:00:00 W3SVC1 GET /video.mp4 203.0.113.8 HTTP/2 206 0 0 900 bytes=100-,100-'))
        @($r | Where-Object RuleId -eq 'I2B-LOG-007').Count | Should -Be 0
    }
    It 'marks <Range> as an open-ended pair: <Open>' -ForEach @(
        @{ Range = 'bytes=1150-,4096-'; Open = $true }, @{ Range = 'bytes=99710-,256-'; Open = $true }
        @{ Range = 'bytes=100-,0-'; Open = $false }, @{ Range = 'bytes=100-,100-'; Open = $false }
        @{ Range = 'bytes=0-64,1000000000-1000000064'; Open = $false }, @{ Range = 'bytes=1-,2-,3-'; Open = $false }
    ) {
        (Get-RangeShape $Range).OpenPair | Should -Be $Open
    }
    It 'carries client, site and time for the chain correlation' {
        $p = @(Pair '10:00:05' '998')
        $p[0].ClientIp | Should -Be '203.0.113.9'
        $p[0].SiteKey | Should -Be 'W3SVC1'
        $p[0].TimeUtc | Should -Be ([datetime]::new(2026, 12, 9, 10, 0, 5, [DateTimeKind]::Utc))
    }
}

Describe 'Range parser and benign partial downloads' {
    It 'parses <Range> into <Count> part(s), trigger <Trigger>' -ForEach @(
        @{ Range = 'bytes=99710-,512-'; Count = 2; Trigger = $true }
        @{ Range = 'BYTES=99710-,+512-'; Count = 2; Trigger = $true }
        @{ Range = 'bytes=0-499'; Count = 1; Trigger = $false }
        @{ Range = 'bytes=-500'; Count = 1; Trigger = $false }
        @{ Range = 'bytes=0-0,-1'; Count = 2; Trigger = $false }
        @{ Range = 'bytes=512-,99710-'; Count = 2; Trigger = $false }
        @{ Range = 'bytes=99710-,512-,0-'; Count = 3; Trigger = $false }
        @{ Range = 'bytes=99710-,512-600'; Count = 2; Trigger = $false }
        @{ Range = 'bytes=0-1,,2-3'; Count = 2; Trigger = $false }
    ) {
        $s = Get-RangeShape $Range
        $s.Count | Should -Be $Count
        $s.Trigger | Should -Be $Trigger
    }
    It 'rejects the malformed value <Name>' -ForEach @(
        @{ Name = 'empty'; Range = '' }, @{ Name = 'another unit'; Range = 'items=0-1' }, @{ Name = 'letters'; Range = 'bytes=abc-' }
        @{ Name = 'end before start'; Range = 'bytes=500-100' }, @{ Name = 'a bare dash'; Range = 'bytes=-' }, @{ Name = 'three numbers'; Range = 'bytes=1-2-3' }
        @{ Name = 'a 19-digit offset'; Range = 'bytes=1234567890123456789-' }, @{ Name = 'a negative number'; Range = 'bytes=--5' }
        @{ Name = '65 parts'; Range = 'bytes=' + ((1..65 | ForEach-Object { "$_-$_" }) -join ',') }
        @{ Name = 'a 600-character value'; Range = 'bytes=' + ('0-1,' * 150) }
    ) {
        Get-RangeShape $Range | Should -BeNullOrEmpty
        Test-OverreadRange $Range | Should -BeFalse
    }
    It 'computes the body a correct server sends' {
        Get-RangeBodyLength (Get-RangeShape 'bytes=0-499') 10000 | Should -Be 500
        Get-RangeBodyLength (Get-RangeShape 'bytes=-500') 10000 | Should -Be 500
        Get-RangeBodyLength (Get-RangeShape 'bytes=9000-') 10000 | Should -Be 1000
        Get-RangeBodyLength (Get-RangeShape 'bytes=0-,0-') 10000 | Should -Be 20000
        Get-RangeBodyLength (Get-RangeShape 'bytes=10000-,512-') 10000 | Should -Be 9488   # the trigger: the first part is unsatisfiable
    }
    It 'does not call a 206 for overlapping ranges oversized when Range is logged' {
        $r = [pscustomobject]@{ Status = '206'; BytesSent = '20600'; Range = 'bytes=0-,0-'; TimestampUtc = [datetime]'2026-12-09' }
        Get-Oversize $r { 10000 } | Should -BeNullOrEmpty
        $r.Range = 'bytes=0-'
        Get-Oversize $r { 10000 } | Should -Not -BeNullOrEmpty
    }
    It 'does not judge size when the file changed after the request, is missing or unknown' {
        $r = [pscustomobject]@{ Status = '206'; BytesSent = '30000'; Range = ''; TimestampUtc = [datetime]'2026-12-09' }
        Get-Oversize $r { [pscustomobject]@{ Length = 10000; LastWriteUtc = [datetime]'2026-12-10' } } | Should -BeNullOrEmpty
        Get-Oversize $r { [pscustomobject]@{ Length = 10000; LastWriteUtc = [datetime]'2026-12-01' } } | Should -Not -BeNullOrEmpty
        Get-Oversize $r { -1 } | Should -BeNullOrEmpty
        Get-Oversize $r { $null } | Should -BeNullOrEmpty
        Get-Oversize $r $null | Should -BeNullOrEmpty
    }
    It 'ignores ordinary partial downloads: a video, a resumed download, a single 206 for an image' {
        $r = @(Find-Iis2BleedLogHit -Files (New-Item -ItemType File -Force (Join-Path $TestDrive 'benign.log') -Value (@(
            '#Fields: date time cs-method cs-uri-stem c-ip cs-version sc-status sc-substatus sc-win32-status sc-bytes Range'
            '2026-12-09 10:00:00 GET /movie.mp4 203.0.113.9 HTTP/2 206 0 0 1048576 bytes=0-1048575'
            '2026-12-09 10:00:01 GET /setup.zip 203.0.113.9 HTTP/2 206 0 0 5000 bytes=95000-'
            '2026-12-09 10:00:02 GET /logo.png 203.0.113.9 HTTP/2 206 0 0 500 bytes=0-499') -join "`r`n")).FullName -SinceUtc ([datetime]::MinValue) -SeenFields @{} -SizeOf { param($r) if ($r.UriStem -eq '/movie.mp4') { 10MB } else { 100000 } })
        $r.Count | Should -Be 0
    }
}

Describe 'Malformed and hostile log input' {
    BeforeAll {
        function New-Log([string[]]$Lines) {
            $p = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.log')
            [IO.File]::WriteAllLines($p, [string[]]$Lines)
            $p
        }
    }
    It 'survives short lines, bad timestamps, data before #Fields and a missing status column' {
        $f = New-Log @('2026-12-09 10:00:00 GET /WEB~1.CON 203.0.113.9 404 0 0'
            '#Fields: date time cs-method cs-uri-stem c-ip sc-status sc-substatus sc-win32-status'
            'garbage /WEB~1.CON'
            'notadate 99:99:99 GET /WEB~1.CON 203.0.113.9 404 0 0'
            '2026-12-09 10:00:01 GET /WEB~1.CON'
            '#Fields: date time cs-method cs-uri-stem c-ip'
            '2026-12-09 10:00:02 GET /WEB~1.CON 203.0.113.9')
        { Find-Iis2BleedLogHit -Files $f -SinceUtc ([datetime]::MinValue) -SeenFields @{} } | Should -Not -Throw
        @(Find-Iis2BleedLogHit -Files $f -SinceUtc ([datetime]::MinValue) -SeenFields @{} | Where-Object Severity -eq 'High').Count | Should -Be 0
    }
    It 'skips a line over 32 KB' {
        $f = New-Log @('#Fields: date time cs-method cs-uri-stem c-ip sc-status sc-substatus sc-win32-status'
            ('2026-12-09 10:00:00 GET /WEB~1.CON' + ('A' * 40000) + ' 203.0.113.9 404 0 0'))
        @(Select-W3CRecord $f $LogPrefilter ([datetime]::MinValue) $null $null).Count | Should -Be 0
    }
    It 'caps the clients checked and the records read, and says so' {
        $lines = @('#Fields: date time cs-method cs-uri-stem c-ip sc-status sc-substatus sc-win32-status') + @(1..300 | ForEach-Object { "2026-12-09 10:00:00 GET /WEB~1.CON 203.0.$([math]::Floor($_ / 250)).$($_ % 250) 404 0 0" })
        $f = New-Log $lines
        $r = @(Find-Iis2BleedLogHit -Files $f -SinceUtc ([datetime]::MinValue) -SeenFields @{} -MaxClients 50 -MaxRecords 100)
        @($r | Where-Object RuleId -eq 'I2B-COV-016').Count | Should -Be 1
        @($r | Where-Object RuleId -eq 'I2B-COV-017').Count | Should -Be 1
        @($r | Where-Object { $_.Check -eq 'IIS log: 8.3 short name of a protected file requested' }).Count | Should -Be 11   # 10 listed and one "more" row
    }
    It 'does not let a forged client address in the URL match the address regex' {
        $f = New-Log @('#Fields: date time cs-method cs-uri-stem c-ip sc-status sc-substatus sc-win32-status'
            '2026-12-09 10:00:00 GET /WEB~1.CON 203.0.113.9 404 0 0'
            '2026-12-09 10:00:05 GET /x/203.0.113.9/a.png 198.51.100.1 206 0 998')
        @(Find-Iis2BleedLogHit -Files $f -SinceUtc ([datetime]::MinValue) -SeenFields @{} | Where-Object RuleId -in 'I2B-LOG-001', 'I2B-LOG-002').Count | Should -Be 0
    }
}

Describe 'Client identity and trusted proxies' {
    It 'reads <Text> as <Ip>' -ForEach @(
        @{ Text = '203.0.113.5'; Ip = '203.0.113.5' }, @{ Text = '+203.0.113.5'; Ip = '203.0.113.5' }, @{ Text = '203.0.113.5:443'; Ip = '203.0.113.5' }
        @{ Text = '[2001:db8::1]:443'; Ip = '2001:db8::1' }, @{ Text = '2001:DB8::1'; Ip = '2001:db8::1' }
    ) {
        ConvertTo-IpText $Text | Should -Be $Ip
    }
    It 'rejects <Text>' -ForEach @(@{ Text = '1' }, @{ Text = 'unknown' }, @{ Text = '999.1.1.1' }, @{ Text = '' }, @{ Text = '1.2.3' }, @{ Text = ('1' * 80) }) {
        ConvertTo-IpText $Text | Should -BeNullOrEmpty
    }
    It 'parses -TrustedProxy entries and refuses bad ones' {
        (ConvertTo-IpNet '10.0.0.0/8').Prefix | Should -Be 8
        (ConvertTo-IpNet '10.0.0.9').Prefix | Should -Be 32
        (ConvertTo-IpNet '2001:db8::/32').Prefix | Should -Be 32
        foreach ($bad in '10.0.0.0/33', '0.0.0.0/0', 'proxy', '10.0.0.0/x', '') { ConvertTo-IpNet $bad | Should -BeNullOrEmpty -Because $bad }
    }
    It 'matches addresses in CIDR ranges' {
        $n = @(ConvertTo-IpNet '10.1.0.0/16'; ConvertTo-IpNet '2001:db8::/32'; ConvertTo-IpNet '192.0.2.7')
        Test-IpInNet '10.1.255.3' $n | Should -BeTrue
        Test-IpInNet '10.2.0.1' $n | Should -BeFalse
        Test-IpInNet '2001:db8:1::5' $n | Should -BeTrue
        Test-IpInNet '192.0.2.7' $n | Should -BeTrue
        Test-IpInNet '192.0.2.8' $n | Should -BeFalse
        Test-IpInNet '10.1.0.1' @() | Should -BeFalse
    }
    It 'resolves <Name>' -ForEach @(
        @{ Name = 'a public c-ip, ignoring its X-Forwarded-For'; CIp = '203.0.113.9'; Xff = '1.1.1.1'; T = @(); Client = '203.0.113.9'; Trust = 'Direct' }
        @{ Name = 'a private c-ip without -TrustedProxy'; CIp = '10.0.0.9'; Xff = '203.0.113.50'; T = @(); Client = '10.0.0.9'; Trust = 'Uncertain' }
        @{ Name = 'a trusted proxy'; CIp = '10.0.0.9'; Xff = '203.0.113.50'; T = @('10.0.0.9'); Client = '203.0.113.50'; Trust = 'Forwarded' }
        @{ Name = 'a spoofed first entry'; CIp = '10.0.0.9'; Xff = '6.6.6.6,+203.0.113.50'; T = @('10.0.0.9'); Client = '203.0.113.50'; Trust = 'Forwarded' }
        @{ Name = 'a proxy chain'; CIp = '10.0.0.9'; Xff = '203.0.113.50,+10.1.0.4'; T = @('10.0.0.9', '10.1.0.0/16'); Client = '203.0.113.50'; Trust = 'Forwarded' }
        @{ Name = 'an untrusted hop in the chain'; CIp = '10.0.0.9'; Xff = '203.0.113.50,+10.1.0.4'; T = @('10.0.0.9'); Client = '10.1.0.4'; Trust = 'Forwarded' }
        @{ Name = 'a malformed forwarded entry'; CIp = '10.0.0.9'; Xff = '203.0.113.50,+bogus'; T = @('10.0.0.9'); Client = '10.0.0.9'; Trust = 'Uncertain' }
        @{ Name = 'a trusted proxy without X-Forwarded-For'; CIp = '10.0.0.9'; Xff = ''; T = @('10.0.0.9'); Client = '10.0.0.9'; Trust = 'Uncertain' }
        @{ Name = 'a malformed c-ip'; CIp = 'x'; Xff = ''; T = @(); Client = 'x'; Trust = 'Uncertain' }
    ) {
        $id = Resolve-ClientIdentity $CIp $Xff @($T | ForEach-Object { ConvertTo-IpNet $_ })
        $id.Client | Should -Be $Client
        $id.Trust | Should -Be $Trust
        $id.Source | Should -Be $CIp
    }
}

Describe 'Machine-key exposure conclusions (I2B-KEY-001 to 004)' {
    BeforeAll {
        $script:Open = Get-LeakRoute 'web.config' 6KB $true 'WEB~1.CON' $false
        $script:Unknown = Get-LeakRoute 'web.config' 6KB $null '' $false
        $script:NoShort = Get-LeakRoute 'web.config' 6KB $false '' $false
        $script:Protected = Get-LeakRoute 'web.config' 6KB $true 'WEB~1.CON' $true
        $script:Split = Get-LeakRoute 'keys.config' 1KB $null '' $true
    }
    It 'concludes <Want> for <Case>' -ForEach @(
        @{ Case = 'an open route on an unpatched server';         R = 'Open';      P = $false; Off = $false; Inh = $false; Want = 'PotentiallyLeakable' }
        @{ Case = 'a split config on an unpatched server';        R = 'Split';     P = $false; Off = $false; Inh = $false; Want = 'PotentiallyLeakable' }
        @{ Case = 'an unreadable 8.3 name';                       R = 'Unknown';   P = $false; Off = $false; Inh = $false; Want = 'RouteNotEstablished' }
        @{ Case = 'a missing 8.3 alias';                          R = 'NoShort';   P = $false; Off = $false; Inh = $false; Want = 'NoPublishedRouteDetected' }
        @{ Case = 'a protected route ("~" rule)';                 R = 'Protected'; P = $false; Off = $false; Inh = $false; Want = 'NoPublishedRouteDetected' }
        @{ Case = 'HTTP/2 and HTTP/3 disabled';                   R = 'Open';      P = $false; Off = $true;  Inh = $false; Want = 'NoPublishedRouteDetected' }
        @{ Case = 'a patched server';                             R = 'Open';      P = $true;  Off = $false; Inh = $false; Want = 'NoPublishedRouteDetected' }
        @{ Case = 'a build that predates HTTP/2';                 R = 'Open';      P = $null;  Off = $false; Inh = $false; Want = 'NoPublishedRouteDetected' }
        @{ Case = 'an inherited framework key';                   R = 'Open';      P = $false; Off = $false; Inh = $true;  Want = 'NoPublishedRouteDetected' }
    ) {
        $route = Get-Variable -Name $R -ValueOnly
        (Get-KeyExposure $route $P $Off $Inh).Conclusion | Should -Be $Want
    }
    It 'never says a key was stolen' {
        $Source | Should -Not -Match 'key (was|has been) (stolen|taken|compromised)'
    }
    It 'fingerprints an explicit key in memory without exposing it, the same for the same key' {
        $k = '0123456789ABCDEF0123456789ABCDEF'
        $a = Get-WebConfigLeakInfo "<machineKey validationKey=""$k"" decryptionKey=""$k"" />"
        $b = Get-WebConfigLeakInfo "<machineKey decryption=""AES"" validationKey=""$($k.ToLower())"" decryptionKey=""$k"" />"
        $c = Get-WebConfigLeakInfo '<machineKey validationKey="FEDCBA9876543210FEDCBA9876543210" />'
        $a.KeyId | Should -Be $b.KeyId
        $a.KeyId | Should -Not -Be $c.KeyId
        $a.KeyId | Should -Not -Match $k
        (Get-WebConfigLeakInfo '<machineKey validationKey="AutoGenerate,IsolateApps" />').KeyId | Should -BeNullOrEmpty
    }
    It 'sees appSettings secrets by name, not ordinary settings' {
        (Get-WebConfigLeakInfo '<appSettings><add key="StripeSecretKey" value="sk_live_abcdefgh123" /></appSettings>').AppSecret | Should -BeTrue
        (Get-WebConfigLeakInfo '<appSettings><add key="Api_Key" value="0123456789" /></appSettings>').AppSecret | Should -BeTrue
        (Get-WebConfigLeakInfo '<appSettings><add key="PageSize" value="20" /></appSettings>').AppSecret | Should -BeFalse
        (Get-WebConfigLeakInfo '<appSettings><add key="TokenLifetime" value="60" /></appSettings>').AppSecret | Should -BeFalse
    }
    It 'reports mixed HTTPS bindings' {
        $b = @([pscustomobject]@{ Flags = 4 }, [pscustomobject]@{ Flags = 0 })
        (Get-BindingSummary $b 1).Mixed | Should -BeTrue
        (Get-BindingSummary $b 1).Text | Should -Match 'Mixed'
        (Get-BindingSummary @([pscustomobject]@{ Flags = 20 }) 0).Mixed | Should -BeFalse
        (Get-BindingSummary @() 2).Mixed | Should -BeFalse
    }
}

Describe 'Chain from leak to key use (I2B-CHAIN-001 / 002)' {
    BeforeAll {
        $script:T0 = [datetime]::new(2026, 12, 9, 10, 0, 0, [DateTimeKind]::Utc)
        $script:Leak = New-HuntRow 'IIS log: staging request then range reply (IIS2Bleed pattern)' 'High' 'PotentialDataExfiltration' 'High' 'I2B-LOG-001' 'x' @{ ClientIp = '203.0.113.9'; TimeUtc = $T0; Trust = 'Direct' }
    }
    It 'links a ViewState event from the same client after the leak: High / Moderate' {
        $r = @(Get-ChainFinding @($Leak) @([pscustomobject]@{ TimeUtc = $T0.AddMinutes(2); ClientIp = '203.0.113.9'; Strong = $false }) @() @())
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'I2B-CHAIN-001'
        $r[0].Severity | Should -Be 'High'
        $r[0].Confidence | Should -Be 'Moderate'
        $r[0].Detail | Should -Match 'possible stolen-key reuse.*1 from the same client'
        $r[0].Detail | Should -Match 'not proof of cause'
    }
    It 'gives Low confidence when the activity is from another client, and Medium without strong signs' {
        $r = @(Get-ChainFinding @($Leak) @([pscustomobject]@{ TimeUtc = $T0.AddMinutes(2); ClientIp = '198.51.100.1'; Strong = $false }) @() @())
        $r[0].Severity | Should -Be 'Medium'
        $r[0].Confidence | Should -Be 'Low'
    }
    It 'names post-exploitation and a local artifact as stages' {
        $r = @(Get-ChainFinding @($Leak) @() @([pscustomobject]@{ TimeUtc = $T0.AddMinutes(5); Name = 'cmd.exe'; Shell = $true }) @([pscustomobject]@{ TimeUtc = $T0.AddMinutes(6); Path = 'C:\inetpub\wwwroot\x.aspx'; Strong = $true }))
        $r[0].Severity | Should -Be 'High'
        $r[0].EvidenceType | Should -Be 'PostExploitationActivity'
        $r[0].Detail | Should -Match 'post-exploitation: 1 process'
        $r[0].Detail | Should -Match 'confirmed local artifact'
    }
    It 'ignores activity before the leak' {
        @(Get-ChainFinding @($Leak) @([pscustomobject]@{ TimeUtc = $T0.AddMinutes(-5); ClientIp = '203.0.113.9'; Strong = $true }) @() @()).Count | Should -Be 0
    }
    It 'does not attribute post-exploitation to IIS2Bleed without request evidence' {
        $r = @(Get-ChainFinding @() @([pscustomobject]@{ TimeUtc = $T0; ClientIp = '203.0.113.9'; Strong = $true }) @() @())
        $r.Count | Should -Be 1
        $r[0].RuleId | Should -Be 'I2B-CHAIN-002'
        $r[0].Severity | Should -Be 'Info'
        $r[0].Detail | Should -Match 'NemesIIS'
    }
    It 'chains from a trigger-shaped Range too, as an attempt' {
        $try = New-HuntRow 'IIS log: Range header with the IIS2Bleed trigger shape' 'High' 'ExploitationAttempt' 'High' 'I2B-LOG-005' 'x' @{ ClientIp = '203.0.113.9'; TimeUtc = $T0 }
        $r = @(Get-ChainFinding @($try) @([pscustomobject]@{ TimeUtc = $T0.AddMinutes(1); ClientIp = '203.0.113.9'; Strong = $true }) @() @())
        $r[0].RuleId | Should -Be 'I2B-CHAIN-001'
        $r[0].Detail | Should -Match 'exploit-shaped request'
    }
    It 'returns nothing when there is nothing to chain' {
        @(Get-ChainFinding @() @() @() @()).Count | Should -Be 0
        @(Get-ChainFinding @($Leak) @() @() @()).Count | Should -Be 0
    }
}

Describe 'Telemetry coverage (I2B-COV-001 to 014)' {
    BeforeAll {
        $script:All = @{}; foreach ($f in 'c-ip', 'cs-uri-stem', 'sc-status', 'sc-substatus', 'sc-win32-status', 'sc-bytes', 'cs-version', 'Range', 'X-Forwarded-For') { $All[$f] = $true }
    }
    It 'reports every source as available when it is' {
        $c = @(Get-TelemetryCoverage $All $true $true $true $true $true $true)
        $c.Count | Should -Be 14
        @($c | Where-Object { -not $_.Ok }).Count | Should -Be 0
    }
    It 'reports a missing Range field as a gap that is not core (no exit code 3 on its own)' {
        $s = $All.Clone(); $s.Remove('Range')
        $r = @(Get-TelemetryCoverage $s $true $true $true $true $true $true | Where-Object RuleId -eq 'I2B-COV-009')
        $r[0].Ok | Should -BeFalse
        $r[0].Core | Should -BeFalse
        $r[0].Detail | Should -Match 'Add Field.*does not change IIS'
        $r[0].Detail | Should -Match 'not a negative finding'
    }
    It 'treats missing core fields and 4688 as core gaps' {
        $s = @{ 'cs-uri-stem' = $true; 'sc-status' = $true }
        $core = @(Get-TelemetryCoverage $s $true $false $false $false $true $true | Where-Object { $_.Core -and -not $_.Ok } | ForEach-Object RuleId)
        $core | Should -Contain 'I2B-COV-002'
        $core | Should -Contain 'I2B-COV-006'
        $core | Should -Contain 'I2B-COV-011'
    }
    It 'does not guess field coverage without a W3C log, and needs no logs when IIS is absent' {
        $c = @(Get-TelemetryCoverage @{} $true $false $true $false $true $true)
        @($c | Where-Object { $_.RuleId -in 'I2B-COV-002', 'I2B-COV-009' }).Count | Should -Be 0
        @($c | Where-Object RuleId -eq 'I2B-COV-001')[0].Core | Should -BeTrue
        @(Get-TelemetryCoverage @{} $false $false $true $false $true $true | Where-Object RuleId -eq 'I2B-COV-001')[0].Core | Should -BeFalse
    }
    It 'says X-Forwarded-For is logged but unused without -TrustedProxy' {
        @(Get-TelemetryCoverage $All $true $false $true $true $true $true | Where-Object RuleId -eq 'I2B-COV-010')[0].Detail | Should -Match 'TrustedProxy was not given'
    }
    It 'reports coverage only as Info rows in the script' {
        $Source | Should -Match "Add-Finding 'Telemetry coverage' 'Info'"
    }
}

Describe 'IIS logging settings that hide the pattern (I2B-COV-018)' {
    BeforeAll {
        # Microsoft Learn: system.webServer/httpLogging, sites/site/logFile and system.applicationHost/log.
        function Get-Gap([string]$Server = '', [string]$Sites = '', [string]$Log = '', [string]$Location = '') {
            @(Get-IisLogSettingGap ([xml]"<configuration><system.applicationHost>$Log<sites>$Sites</sites></system.applicationHost><system.webServer>$Server</system.webServer>$Location</configuration>"))
        }
        $script:Site = '<site name="Shop" id="1"><application path="/"><virtualDirectory path="/" physicalPath="C:\shop" /></application></site>'
    }
    It 'finds nothing in a default configuration' {
        (Get-Gap -Server '<httpLogging dontLog="false" selectiveLogging="LogAll" />' -Sites ('<siteDefaults><logFile logFormat="W3C" logTargetW3C="File" /></siteDefaults>' + $Site)).Count | Should -Be 0
        @(Get-IisLogSettingGap $null).Count | Should -Be 0
    }
    It 'reports <Setting> as hiding the <Hidden>' -ForEach @(
        @{ Setting = 'dontLog="true"'; Hidden = '206 replies' }
        @{ Setting = 'selectiveLogging="LogSuccessful"'; Hidden = '404 staging requests' }
        @{ Setting = 'selectiveLogging="LogError"'; Hidden = '206 replies' }
    ) {
        $g = @(Get-Gap -Server "<httpLogging $Setting />" -Sites $Site)
        $g.Count | Should -Be 1
        $g[0] | Should -Match ('^server: .*' + [regex]::Escape($Setting) + '.*' + [regex]::Escape($Hidden))
    }
    It 'reads httpLogging in a <location> for one site' {
        $g = @(Get-Gap -Sites $Site -Location '<location path="Shop"><system.webServer><httpLogging selectiveLogging="LogError" /></system.webServer></location>')
        $g.Count | Should -Be 1
        $g[0] | Should -Match "^location 'Shop':"
    }
    It 'takes a site attribute over siteDefaults: <Case>' -ForEach @(
        @{ Case = 'logging off by default'; Defaults = '<logFile enabled="false" />'; Own = ''; Expect = 'logging is off' }
        @{ Case = 'turned on again for the site'; Defaults = '<logFile enabled="false" />'; Own = '<logFile enabled="true" />'; Expect = $null }
        @{ Case = 'ETW only'; Defaults = ''; Own = '<logFile logTargetW3C="ETW" />'; Expect = 'ETW only' }
        @{ Case = 'file and ETW'; Defaults = ''; Own = '<logFile logTargetW3C="File,ETW" />'; Expect = $null }
        @{ Case = 'IIS log format'; Defaults = '<logFile logFormat="IIS" />'; Own = ''; Expect = 'reads W3C logs only' }
    ) {
        $g = @(Get-Gap -Sites ("<siteDefaults>$Defaults</siteDefaults>" + ($Site -replace '<application', "$Own<application")))
        if ($Expect) { $g.Count | Should -Be 1; $g[0] | Should -Match "^site 'Shop': .*$Expect" } else { $g.Count | Should -Be 0 }
    }
    It 'reports central binary logging once and skips the per-site settings it replaces' {
        $g = @(Get-Gap -Log '<log centralLogFileMode="CentralBinary" />' -Sites ('<siteDefaults><logFile enabled="false" /></siteDefaults>' + $Site))
        $g.Count | Should -Be 1
        $g[0] | Should -Match 'CentralBinary'
    }
    It 'reports central W3C logging only when it is turned off' {
        @(Get-Gap -Log '<log centralLogFileMode="CentralW3C"><centralW3CLogFile enabled="false" /></log>' -Sites $Site)[0] | Should -Match 'central W3C logging is turned off'
        (Get-Gap -Log '<log centralLogFileMode="CentralW3C"><centralW3CLogFile directory="D:\logs" /></log>' -Sites $Site).Count | Should -Be 0
    }
    It 'scans the central W3C log folder and counts these gaps in the summary and exit code' {
        $Source | Should -Match ([regex]::Escape("//sites//logFile | //system.applicationHost/log/centralW3CLogFile"))
        $Source | Should -Match ([regex]::Escape('if ($coreGaps -or $unreadableLogs -or $logSettingGaps)'))
        $Source | Should -Match "Add-Finding 'IIS logging settings' 'Info' .*-EvidenceType CoverageGap -RuleId I2B-COV-018"
    }
}

Describe 'Published indicators and ranges past the end of the file (I2B-IOC-001 to 004, I2B-LOG-008)' {
    BeforeAll {
        function New-Log([string[]]$Lines) {
            $p = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.log')
            [IO.File]::WriteAllLines($p, [string[]]$Lines)
            $p
        }
        function Find-In([string[]]$Lines, [scriptblock]$SizeOf) { @(Find-Iis2BleedLogHit -Files (New-Log (@($H) + $Lines)) -SinceUtc ([datetime]::MinValue) -SeenFields @{} -SizeOf $SizeOf) }
        $script:H = '#Fields: date time s-sitename cs-method cs-uri-stem cs-uri-query c-ip cs(User-Agent) cs-version sc-status sc-substatus sc-win32-status sc-bytes Range'
        function Rec([string]$Ip = '203.0.113.9', [string]$Agent = 'Mozilla/5.0', [string]$Query = '', [string]$Xff = '') {
            [pscustomobject]@{ SourceIp = $Ip; ClientIp = $Ip; UserAgent = $Agent; Query = $Query; Xff = $Xff }
        }
    }
    It 'matches the tool user agent Lupovis and CISA publish (I2B-IOC-001, High confidence)' {
        $m = @(Get-IocMatch (Rec -Agent 'iis2bleed-audit/2.0'))
        $m.Count | Should -Be 1
        $m[0].RuleId | Should -Be 'I2B-IOC-001'
        $m[0].Confidence | Should -Be 'High'
    }
    It 'matches a published address as <Name> with <Conf> confidence' -ForEach @(
        @{ Name = 'c-ip (Lupovis operator A)'; R = @{ Ip = '172.86.118.64' }; Conf = 'Moderate' }
        @{ Name = 'an IPv4-mapped c-ip'; R = @{ Ip = '::ffff:172.86.118.64' }; Conf = 'Moderate' }
        @{ Name = 'an X-Forwarded-For entry (CISA and HoneyLabs)'; R = @{ Ip = '10.0.0.5'; Xff = '203.0.113.1,+58.151.88.135' }; Conf = 'Moderate' }
        @{ Name = 'CISA''s second address'; R = @{ Ip = '180.71.194.241' }; Conf = 'Low' }
        @{ Name = 'Lupovis'' lower-confidence server'; R = @{ Ip = '85.155.15.3' }; Conf = 'Low' }
    ) {
        $m = @(Get-IocMatch (Rec @R) | Where-Object RuleId -eq 'I2B-IOC-002')
        $m.Count | Should -Be 1
        $m[0].Confidence | Should -Be $Conf
    }
    It 'matches operator B''s task parameter (I2B-IOC-003) and nothing in ordinary traffic' {
        @(Get-IocMatch (Rec -Query 'i45243=r1_benign_1765760031')).RuleId | Should -Be 'I2B-IOC-003'
        @(Get-IocMatch (Rec -Query 'v=2&i45243=r2_malformed_multirange_1765760047')).RuleId | Should -Be 'I2B-IOC-003'
        @(Get-IocMatch (Rec -Ip '172.86.118.6' -Query 'id=12345_1765760031&i18n=en')).Count | Should -Be 0
        @(Get-IocMatch (Rec -Ip '172.86.118.640')).Count | Should -Be 0
    }
    It 'reports operator A''s requests by user agent and address, Medium' {
        $r = Find-In @(
            '2026-12-15 10:00:00 W3SVC1 GET /_IISSTART.png - 198.51.100.7 iis2bleed-audit/2.0 HTTP/2 200 0 0 99000 -'
            '2026-12-15 10:00:01 W3SVC1 GET / - 172.86.118.64 Mozilla/5.0 HTTP/2 200 0 0 700 -')
        $ua = @($r | Where-Object RuleId -eq 'I2B-IOC-001'); $ip = @($r | Where-Object RuleId -eq 'I2B-IOC-002')
        $ua.Count | Should -Be 1; $ua[0].Severity | Should -Be 'Medium'; $ua[0].Confidence | Should -Be 'High'; $ua[0].Detail | Should -Match 'Client 198\.51\.100\.7'
        $ip.Count | Should -Be 1; $ip[0].Severity | Should -Be 'Medium'; $ip[0].Detail | Should -Match 'operator A'
    }
    It 'reports a range starting past the end of the file over HTTP/2 as I2B-LOG-008 (Medium / Moderate)' {
        $r = @(Find-In @('2026-12-15 00:54:07 W3SVC1 GET /logo.png i45243=r2_malformed_multirange_1765760047 203.0.113.50 Mozilla/5.0 HTTP/2 206 0 0 900 bytes=0-15,+999999999-') { 5000 })
        $p = @($r | Where-Object RuleId -eq 'I2B-LOG-008')
        $p.Count | Should -Be 1
        $p[0].Severity | Should -Be 'Medium'
        $p[0].Confidence | Should -Be 'Moderate'
        @($r | Where-Object RuleId -eq 'I2B-IOC-003').Count | Should -Be 1
    }
    It 'keeps the HTTP/1.1 scanner lookalike as Info, needs the file size, and leaves the trigger shape to I2B-LOG-005' {
        $l = '2026-12-15 10:00:00 W3SVC1 GET /a.png - 203.0.113.60 scanner HTTP/1.1 206 0 0 300 bytes=0-64,1000000000-1000000064'
        @(Find-In @($l) { 5000 } | Where-Object RuleId -eq 'I2B-LOG-008')[0].Severity | Should -Be 'Info'
        @(Find-In @($l) | Where-Object RuleId -eq 'I2B-LOG-008').Count | Should -Be 0
        $t = @(Find-In @('2026-12-15 10:00:00 W3SVC1 GET /a.png - 203.0.113.61 x HTTP/2 206 0 998 9000 bytes=5000-,256-') { 5000 })
        @($t | Where-Object RuleId -eq 'I2B-LOG-005').Count | Should -Be 1
        @($t | Where-Object RuleId -eq 'I2B-LOG-008').Count | Should -Be 0
    }
    It 'checks the past-end shape: <Range> on a <Size>-byte file is <Want>' -ForEach @(
        @{ Range = 'bytes=0-15,999999999-'; Size = 5000; Want = $true }
        @{ Range = 'bytes=0-15,5000-'; Size = 5000; Want = $true }
        @{ Range = 'bytes=0-15,4999-'; Size = 5000; Want = $false }
        @{ Range = 'bytes=999999999-'; Size = 5000; Want = $false }
        @{ Range = 'bytes=0-15,-500'; Size = 5000; Want = $false }
    ) {
        Test-PastEndRange (Get-RangeShape $Range) $Size | Should -Be $Want
    }
    It 'reports HoneyLabs'' sequence of 2026-12-13 as a pair, the swept offsets and the address, with or without Range' {
        # HoneyLabs: within eight seconds over HTTP/2, the root and /iisstart.png twice, WEB~1.CON and WEB~2.CON twice
        # each, /web.config once, then eight Range requests from bytes=99710-,512- to bytes=99710-,65536-.
        $pre = @('/', '/', '/iisstart.png', '/iisstart.png') | ForEach-Object { "2026-12-13 12:27:50 W3SVC1 GET $_ - 58.151.88.135 Mozilla/5.0 HTTP/2 200 0 0 99950" }
        $pre += @('WEB~1.CON 404 0 0', 'WEB~1.CON 404 0 0', 'WEB~2.CON 404 0 2', 'WEB~2.CON 404 0 2', 'web.config 404 8 0') | ForEach-Object { $u, $s = $_ -split ' ', 2; "2026-12-13 12:27:51 W3SVC1 GET /$u - 58.151.88.135 Mozilla/5.0 HTTP/2 $s 1200" }
        $sweep = 0..7 | ForEach-Object { "2026-12-13 12:27:5$(2 + $_) W3SVC1 GET /iisstart.png - 58.151.88.135 Mozilla/5.0 HTTP/2 206 0 0 199500 bytes=99710-,$(512 * [math]::Pow(2, $_))-" }
        $r = @(Find-In (@($pre | ForEach-Object { "$_ -" }) + $sweep) { 99710 })
        foreach ($id in 'I2B-LOG-001', 'I2B-LOG-005', 'I2B-IOC-002') { @($r | Where-Object RuleId -eq $id).Count | Should -BeGreaterThan 0 -Because $id }
        @($r | Where-Object RuleId -eq 'I2B-LOG-005')[0].Detail | Should -Match '65536'
        $n = @(Find-Iis2BleedLogHit -Files (New-Log (@($H -replace ' Range$', '') + $pre + @($sweep -replace ' bytes=\S+$', ''))) -SinceUtc ([datetime]::MinValue) -SeenFields @{} -SizeOf { 99710 })
        foreach ($id in 'I2B-LOG-001', 'I2B-IOC-002') { @($n | Where-Object RuleId -eq $id).Count | Should -BeGreaterThan 0 -Because $id }
        @($n | Where-Object RuleId -eq 'I2B-LOG-005').Count | Should -Be 0
    }
    It 'lists a 206 for the default IIS start image as an I2B-LOG-004 condition' {
        $r = @(Find-In @('2026-12-15 10:00:05 W3SVC1 GET /iisstart.png - 203.0.113.70 Mozilla/5.0 HTTP/2 206 0 0 900 -') | Where-Object RuleId -eq 'I2B-LOG-004')
        $r.Count | Should -Be 1
        $r[0].Detail | Should -Match 'default IIS start image'
        $r[0].Confidence | Should -Be 'Low'
    }
    It 'names a published-tool request as the first stage of a chain' {
        $t0 = [datetime]::new(2026, 12, 15, 10, 0, 0, [DateTimeKind]::Utc)
        $ioc = New-HuntRow 'IIS log: user agent of a published IIS2Bleed tool' 'Medium' 'ExploitationAttempt' 'High' 'I2B-IOC-001' 'x' @{ ClientIp = '198.51.100.7'; TimeUtc = $t0 }
        $c = @(Get-ChainFinding @($ioc) @([pscustomobject]@{ TimeUtc = $t0.AddMinutes(3); ClientIp = '198.51.100.7'; Strong = $false }) @() @())
        $c[0].RuleId | Should -Be 'I2B-CHAIN-001'
        $c[0].Detail | Should -Match 'request from a published IIS2Bleed tool \(I2B-IOC-001'
    }
    It 'matches gsocket process names only as whole names' {
        'C:\tools\gs-netcat.exe -s secret -i' | Should -Match $GsocketRx
        'gsocket -s secret ssh root@host' | Should -Match $GsocketRx
        'C:\apps\mygsocketlib.dll' | Should -Not -Match $GsocketRx
        $Source | Should -Match ([regex]::Escape('"$env:SystemDrive\Users\Public\pwsh.exe", "$env:ProgramData\b.bat"'))
    }
}

Describe 'ASP.NET health monitoring that hides event 1316 (I2B-COV-019)' {
    It 'reports <Name>' -ForEach @(
        @{ Name = 'health monitoring turned off'; Inner = ''; Attr = ' enabled="false"'; Want = 'enabled="false"' }
        @{ Name = 'the default audit rule removed'; Inner = '<rules><remove name="Failure Audits Default" /></rules>'; Attr = ''; Want = 'Failure Audits Default' }
        @{ Name = 'all rules cleared'; Inner = '<rules><clear /><add name="Errors" eventName="All Errors" provider="EventLogProvider" /></rules>'; Attr = ''; Want = 'clear all rules' }
        @{ Name = 'a <location> that turns it off'; Inner = ''; Attr = ' enabled="false"'; Want = 'enabled="false"'; Location = $true }
    ) {
        $hm = "<system.web><healthMonitoring$Attr>$Inner</healthMonitoring></system.web>"
        $text = if ($Location) { "<configuration><location path=""Shop"">$hm</location></configuration>" } else { "<configuration>$hm</configuration>" }
        $g = @(Get-HealthMonitoringGap $text)
        $g.Count | Should -Be 1
        $g[0] | Should -Match ([regex]::Escape($Want))
    }
    It 'stays quiet for <Name>' -ForEach @(
        @{ Name = 'a config without healthMonitoring'; Text = '<configuration><system.web /></configuration>' }
        @{ Name = 'cleared rules that log audits again'; Text = '<configuration><system.web><healthMonitoring><rules><clear /><add name="A" eventName="All Audits" provider="EventLogProvider" /></rules></healthMonitoring></system.web></configuration>' }
        @{ Name = 'an extra rule'; Text = '<configuration><system.web><healthMonitoring><rules><add name="Mail" eventName="All Errors" provider="MailProvider" /></rules></healthMonitoring></system.web></configuration>' }
        @{ Name = 'text that is not XML'; Text = '<healthMonitoring enabled="false"' }
    ) {
        @(Get-HealthMonitoringGap $Text).Count | Should -Be 0
    }
    It 'reports each gap as a coverage gap with I2B-COV-019' {
        $Source | Should -Match "Add-Finding 'ASP.NET health monitoring' 'Info' .*-EvidenceType CoverageGap -RuleId I2B-COV-019"
        $Source | Should -Match 'if \(\$hmGaps\.Count\) \{ \$gaps \+= '
    }
}

Describe 'Rule IDs, redaction and CSV safety' {
    It 'gives every Add-Finding call a rule ID' {
        $calls = @([regex]::Matches($Source, '(?m)^.*\bAdd-Finding\s+[''$].*$') | ForEach-Object { $_.Value })
        $calls.Count | Should -BeGreaterThan 30
        foreach ($c in $calls) { $c | Should -Match '-RuleId' -Because $c }
    }
    It 'documents every rule ID it uses in docs/IOCS.md' {
        $iocs = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\docs\IOCS.md') -Raw
        $ids = @([regex]::Matches($Source, 'I2B-[A-Z]+-\d{3}') | ForEach-Object { $_.Value } | Sort-Object -Unique)
        $ids.Count | Should -BeGreaterThan 30
        foreach ($id in $ids) { $iocs | Should -Match $id -Because $id }
    }
    It 'redacts <Name>' -ForEach @(
        @{ Name = 'a validationKey'; Text = 'validationKey="0123456789ABCDEF0123"'; Secret = '0123456789ABCDEF0123' }
        @{ Name = 'a decryptionKey'; Text = 'decryptionKey=FEDCBA98765432100000'; Secret = 'FEDCBA98765432100000' }
        @{ Name = 'a storage account key'; Text = 'DefaultEndpointsProtocol=https;AccountName=x;AccountKey=abc123/+def==;'; Secret = 'abc123/\+def==' }
        @{ Name = 'a client secret'; Text = 'ClientSecret: s3cr3tValue'; Secret = 's3cr3tValue' }
        @{ Name = 'a bearer token'; Text = 'curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc"'; Secret = 'eyJhbGciOiJIUzI1NiJ9' }
        @{ Name = 'an api key'; Text = 'app.exe apikey=XYZ12345'; Secret = 'XYZ12345' }
    ) {
        $o = Hide-Secret $Text
        $o | Should -Not -Match $Secret
        $o | Should -Match '<redacted>'
    }
    It 'neutralises <Name> in a CSV cell' -ForEach @(
        @{ Name = 'a formula after a tab'; Text = "`t=cmd|' /c calc'!A1"; Want = "' =cmd|' /c calc'!A1" }
        @{ Name = 'a formula after a CR'; Text = "`r+1"; Want = "' +1" }
        @{ Name = 'line breaks inside'; Text = "a`r`nb"; Want = 'a  b' }
        @{ Name = 'an escape sequence'; Text = "x$([char]27)[31my"; Want = 'x [31my' }
    ) {
        Get-SafeCsvText $Text | Should -Be $Want
    }
}
