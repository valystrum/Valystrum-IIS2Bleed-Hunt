# Valystrum IIS2Bleed Hunt

Read-only PowerShell exposure check and hunt script for **CVE-2026-145705 ("IIS2Bleed")**, the HTTP.sys
out-of-bounds read over HTTP/2 and HTTP/3 that can leak an IIS `web.config`, including an explicit ASP.NET
`machineKey`.

The script checks a Windows IIS server for whether it is exposed, which secrets the published routes can
leak, and the traces an attack leaves: a staging request followed by a 206 in the IIS logs, HTTP.sys crash
bugchecks, ViewState payloads and processes started by `w3wp.exe`. It uses Microsoft's fixed builds and the
detection guidance of the researchers, Kudelski, Elastic and others, and the first indicators published by
Lupovis, CISA and HoneyLabs (December 8–18, 2026; the full list is in [docs/SOURCES.md](docs/SOURCES.md)).
It changes nothing on the server. Its only output is a CSV report.

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Open source under the MIT License. Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

---

## About the vulnerability

| | |
|---|---|
| CVE | CVE-2026-145705 ("IIS2Bleed") |
| Severity | Microsoft: CVSS 7.5, Important, CWE-125 (out-of-bounds read), information disclosure. The researchers rate the full chain on IIS 9.8. |
| Affected | HTTP.sys on Windows Server 2019, 2022, 2025, Windows 10 1809 / 21H2 / 22H2, Windows 11 24H2 to 26H2 and 26H1, when HTTP/2 or HTTP/3 is on (HTTP/2 is on by default for HTTPS on IIS 10). Products installed on these Windows versions are exposed through it: Siemens, for example, lists Desigo CC, SiPass, SIPORT, Siveillance Video and SENTRON Powermanager (SSA-774070) and industrial products such as COMOS Web, WinCC WebNavigator and SIMATIC IPCs (SSA-135195); the Windows update fixes them. |
| No fix listed | Windows Server 2016, Windows 11 23H2 and older releases: Microsoft lists no row, and Truesec says they cannot be cleared. |
| Fixed | December 8, 2026 Windows cumulative update (also in the cumulative December 10 out-of-band IIS update, which Microsoft says "provides both sets of fixes") |
| Exploited | **Yes.** Microsoft: "As of 12/16/2026, Microsoft has reliable evidence of exploitation of this vulnerability" (MSRC revision 1.1, 2026-12-16; the "Exploited" flag in its data still says No on 2026-12-18). CISA added it to the KEV catalog on 2026-12-16 (due date 2026-12-19 for US federal agencies); CISA's own SSVC assessment of 2026-12-10, which says Exploitation "none", has not been updated. Earlier, Health-ISAC relayed "a member report of active exploitation" (alert of 2026-12-11), and Etherscan reports "instances of exploitation on some of our servers" in the context of NemesIIS and IIS2Bleed without saying which flaw was used (2026-12-14); neither gives technical detail. Third-party proofs of concept that leak `web.config` and keys are public. Lupovis read one attacker's records: its tool flagged 340 of 556 servers, and in the detailed records 11 leaked `web.config` text and 2 a connection string, none a `machineKey` (2026-12-17; the tool's own counts, which Lupovis did not test). Honeypots report probing (Previdian: 76 attempts from 10 addresses, last seen 2026-12-17; HoneyLabs logged the full sequence on 2026-12-13). Lupovis, CISA and HoneyLabs published the first indicators: a tool user agent, four addresses, a query parameter and host artefacts (checked as I2B-IOC-001 to 004). |

**How it works.** A request over HTTP/2 or HTTP/3 with two byte ranges, the first starting at the end of the
file, makes HTTP.sys build a multipart 206 reply with one part too many. That part reads past a cached static
file into the IIS file cache of `w3wp.exe`. If the attacker first requests `web.config` by its 8.3 short name
(for example `WEB~1.CON`), IIS loads it into that cache before answering 404, and the over-read returns it.
Split config files and backups work the same way by their real name (IIS answers 404.7 or 404.3), and so do
the source of `.aspx` pages and files behind authentication. With an explicit `machineKey` from such a file,
the attacker can forge ViewState and run code as the application pool. The researchers needed 39 requests and
about one second against a lab DNN site. Other programs that use HTTP.sys with range support can leak their
own memory too.

**Patching does not invalidate a key that already leaked.** Patch (or turn off HTTP/2 and HTTP/3), then
rotate explicit machine keys and connection-string passwords on any server that was reachable before.

### Related IIS bugs from the same week

| CVE | What | Tool |
|---|---|---|
| CVE-2026-142748 ("NemesIIS") | Pre-authentication RCE in classic ASP.NET; mass-exploited | [Valystrum NemesIIS Hunt](https://github.com/valystrum/Valystrum-NemesIIS-Hunt) |
| CVE-2026-105519 | IIS path-equivalence bypass; exploited; out-of-band Windows update on December 10 | Its update also contains the IIS2Bleed fix, so step 1 accepts it |

## What it checks

| Step | Area | Examples |
|---|---|---|
| 1 | Patch status | Windows revision (UBR) against Microsoft's fixed revision for the build, builds with no fix listed, pending restart, a feature-management override that names the fix's feature flag (I2B-PATCH-003) |
| 2 | Attack surface | `EnableHttp2Tls`, `EnableHttp2Cleartext`, `EnableHttp3`, `EnableAltSvc` in HTTP.sys; HTTPS bindings and their `DisableHTTP2` / `DisableQUIC` flags; the size limit of the IIS file cache (I2B-EXP-005) |
| 3 | What can leak | Every `web.config`, split `.config` file and backup (`.bak`, `.old`, `.orig`) under the IIS sites: explicit `machineKey` (also through `configSource`), connection strings or `appSettings` values with a password, and whether a route reaches it: the 8.3 short name of `web.config` (closed by `runAllManagedModulesForAllRequests` or a `~` deny rule), the real name of the others, the file-cache limit (256 KB unless the server raised it). Each file gets one conclusion: `PotentiallyLeakable`, `RouteNotEstablished` or `NoPublishedRouteDetected`. Also: `appSettings` values named like a secret, keys inherited from the .NET framework config, the same key in several files, mixed HTTPS bindings |
| 4 | IIS logs | A staging request (protected short name answered 404, or a split config / backup answered 404.7 / 404.3) followed by a 206 to the same client **on the same site**: within 30 s (I2B-LOG-001) or within 10 minutes (I2B-LOG-002), with any POST to an `.aspx` page after it; short-name probes (I2B-LOG-003); suspicious range responses with each condition listed: Win32 status 998, more bytes than the file and its ranges can hold, bursts of 206 for one small static file, a 206 for the default IIS start image, the first file public tools try (I2B-LOG-004); a logged `Range` header with the trigger shape and the offsets swept (I2B-LOG-005); a reply logged at most 2 s before its staging request, as IIS logs requests when they complete (I2B-LOG-006); the audit-check `Range` shape with the first range before the second (I2B-LOG-007); a range that starts past the end of the file, as one operator's probe sends (I2B-LOG-008). Published indicators: the user agent of a public IIS2Bleed tool (I2B-IOC-001), addresses named by Lupovis and CISA (I2B-IOC-002, also in `X-Forwarded-For`), one operator's query parameter (I2B-IOC-003). Whether clients reach the server over HTTP/2 or HTTP/3 at all (I2B-EXP-004) |
| 5 | Crashes | System events 1001 and Kernel-Power 41, and kernel dumps, with bugcheck 0x3B or 0x12E (the HTTP.sys crash path). The code is read from the event data, so localized servers are covered |
| 6 | Use of a leaked key | ViewState events (1316): payloads that decode to a gadget type or an embedded assembly (High), command words and the failure reason (Medium); processes started by `w3wp.exe` (4688, Sysmon, running); new or changed pages, and other changed code or config files per folder. Host artefacts named in CISA's hunting rule: gsocket or `gs-netcat` (Sysmon, running), `C:\Users\Public\pwsh.exe`, `C:\ProgramData\b.bat` (I2B-IOC-004) |
| 7 | Chain and coverage | Ties step 4 to step 6 by time: leak, then a ViewState event, a `w3wp.exe` child or a new page (I2B-CHAIN-001); post-exploitation traces without request evidence are not attributed to IIS2Bleed (I2B-CHAIN-002). Lists which telemetry was available (I2B-COV-001 to 014), IIS logging settings that keep the staging 404 or the 206 reply out of the log files (I2B-COV-018), and ASP.NET health monitoring settings that stop event 1316 (I2B-COV-019) |

The detection patterns are in [docs/IOCS.md](docs/IOCS.md). **Where every check comes from, how it was
checked, and where the sources disagree is in [docs/SOURCES.md](docs/SOURCES.md).**

## Requirements

- Windows Server 2016 or later (or Windows 10/11), with or without IIS. Without IIS, steps 1 and 2 still
  apply: other programs that use HTTP.sys can leak their own memory.
- Windows PowerShell 5.1 or PowerShell 7, **64-bit**
- Run **as Administrator** (Security log, all `web.config` files, HKLM)

Optional, but it improves coverage if it was enabled **before** the attack: the IIS log fields
`sc-substatus` and `sc-win32-status` (on by default), bytes sent `sc-bytes`, the protocol version field
`cs-version`, custom IIS log fields for the `Range` request header and, behind a proxy or load balancer,
`X-Forwarded-For` (used only with `-TrustedProxy`); process creation auditing (4688) or Sysmon. The report
lists which of these it had (Telemetry coverage rows). A missing source is a coverage gap, never a negative
finding.

Both halves of the pattern must reach the log: keep `httpLogging` at `selectiveLogging="LogAll"` with
`dontLog="false"` (the defaults), and log each site in W3C format to a file (`logTargetW3C` includes `File`),
or use central W3C logging. The script reports a setting in `applicationHost.config` that leaves out the 404
or the 206 as a coverage gap (I2B-COV-018). It does not change the setting.

To log the `Range` header (the script does not change IIS): in IIS Manager, select the site, open
**Logging > Select Fields > Add Field**, and add a field named `Range` with source type **Request Header** and
source `Range`. Do the same for `X-Forwarded-For` behind a proxy. IIS then starts a new log file with `_x` in
its name (for example `u_ex261212_x.log`); the script reads those files too.

## Usage

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\src\Valystrum-IIS2Bleed-Hunt.ps1
```

Options:

```powershell
# Hunt from an earlier date and write the report to C:\IR
.\src\Valystrum-IIS2Bleed-Hunt.ps1 -Since '2026-11-01' -OutDir C:\IR

# Behind your own load balancers: take the client from X-Forwarded-For only for requests from them
.\src\Valystrum-IIS2Bleed-Hunt.ps1 -TrustedProxy 10.0.0.9, 10.0.1.0/28
```

| Parameter | Default | Meaning |
|---|---|---|
| `-Since` | `2026-11-21` | Start of the hunt window: the day the bug was first reported to Microsoft. Five researchers found it independently, so a quiet leak before the December 8 fix cannot be ruled out. |
| `-OutDir` | current folder | Where the CSV report is written |
| `-ExitCode` | off | Set the exit code for RMM tools (see below) |
| `-TrustedProxy` | none | IP addresses or CIDR ranges of your own reverse proxies. Only for a request whose `c-ip` is one of them is the client read from `X-Forwarded-For`, walking the chain from the right and skipping further trusted hops. Without it the header is never used, and a private `c-ip` is reported as an uncertain client identity with lower confidence. A malformed entry or a `/0` range stops the run |

To run it on several servers:

```powershell
$servers = 'web01','web02'
Invoke-Command -ComputerName $servers -FilePath .\src\Valystrum-IIS2Bleed-Hunt.ps1 -ArgumentList '2026-11-21','C:\Windows\Temp'
```

## Output

Findings are printed in colour and saved to
`Valystrum-IIS2Bleed-Hunt_<SERVER>_<yyyyMMdd-HHmmss>.csv` with the columns
`Severity, Check, Detail, Host, Tool, EvidenceType, Confidence, RuleId`, the same columns as Valystrum
NemesIIS Hunt, so the two reports can be merged. `EvidenceType` separates exposure from an exploitation
attempt from post-exploitation activity, and `Confidence` (Low/Moderate/High) rates the strength of the
evidence, not the probability of compromise. `RuleId` is a stable ID per rule (for example `I2B-LOG-001`),
listed in [docs/IOCS.md](docs/IOCS.md#rule-ids): filter on it rather than on the `Check` text. A finding
repeated with the same severity, check and detail is written once; control characters in log text become
spaces.

| Severity | Meaning | Action |
|---|---|---|
| **High** | The published exploitation pattern, or a strong post-exploitation artifact | Investigate urgently (high-urgency, not proof) |
| **Medium** | Suspicious, or a single-vendor pattern | Review manually |
| **Info** | Context (settings, files scanned, secrets present) | None |

Patch and configuration findings (no fix, HTTP/2 or HTTP/3 on without the fix, a config or backup file whose
secrets a route can reach) are counted as **Exposure** in the summary: they mean the server can be reached, not
that it was attacked. The summary lists the explicit machine keys to rotate and the coverage gaps (not elevated,
log files that could not be opened, and missing core telemetry: W3C logs, `c-ip`, `cs-uri-stem`, `sc-status`,
`sc-win32-status`, 4688 events). With a core gap the summary says the hunt could not reliably establish whether
exploitation occurred. A missing `Range`, `sc-bytes` or `cs-version` field is reported but does not set exit
code 3.

The report never contains secret values, only which kind of secret was found and where. Passwords in command
lines and log text (`-P`, `password=`, `net user`, `validationKey=`, `AccountKey=`, `ClientSecret`, API keys,
bearer tokens) are replaced by `<redacted>`. To see the same `machineKey` in several files, the script compares
a SHA-256 of the key values in memory; neither the key nor the hash is written.

### Exit codes for RMM tools

Add `-ExitCode` and run the script with `powershell.exe -File` (not `Invoke-Command -FilePath`, which drops the code):

| Code | Meaning |
|---|---|
| 0 | No indicators, not exposed, everything could be read |
| 1 | Medium indicators: review |
| 2 | High indicators: investigate urgently (not proof) |
| 3 | No indicators, but something could not be read (see the coverage gaps) |
| 4 | No indicators, but exposed: no fix with HTTP/2 or HTTP/3 on, or a secret the route can leak |

An indicator outranks exposure, and exposure outranks a coverage gap. Without `-ExitCode` the exit code is unchanged.

## If there are High findings

1. **Preserve** IIS and HTTPERR logs, the Application log (event 1316 holds the ViewState payload), crash
   dumps (`C:\Windows\MEMORY.DMP`, `C:\Windows\Minidump`) and the web roots **before** changing anything.
2. **Close the leak**: install the December Windows cumulative update and restart. If you cannot patch yet,
   set `EnableHttp2Tls`, `EnableHttp2Cleartext` and `EnableHttp3` to `0` under
   `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters` and restart (this breaks gRPC and other
   HTTP/2-only clients). A key rotated while the over-read still works can be read again.
3. **Rotate** every explicit `machineKey` the summary lists (on a web farm, set the same new key on every
   node) and the connection-string passwords. Old ViewState and forms-authentication tickets stop validating.
4. **Investigate**: if `w3wp.exe` started processes or new web files appeared, key rotation is not enough.
   Investigate the server as a likely compromise and run a full post-exploitation sweep, for example
   [Valystrum NemesIIS Hunt](https://github.com/valystrum/Valystrum-NemesIIS-Hunt).

## Limitations

- **A leak leaves little trace.** No High findings is not proof that no key leaked. The 206 status shows a
  partial response was sent, not which bytes. The `Range` header is not in IIS logs by default.
- **A leaked key can be used without a trace here.** A forged forms-authentication cookie shows up as an
  ordinary 200 (Elastic lab). Event 1316 is written only when ASP.NET health monitoring sends it to the event
  log (the script reports a `web.config` that turns it off, I2B-COV-019). The default rule writes at most one
  such event a minute, so counts understate attempts. An encrypted ViewState payload shows no markers until it
  is decrypted with the key.
- One lab reports malformed range replies logged as 200, not 206. The correlation follows the published
  pattern (206); a 200 with Win32 status 998 is still listed as a condition of I2B-LOG-004 (Medium).
- A staging request and a range reply are paired only on the same site (`s-sitename`, else the `W3SVC<id>` log
  folder). HTTP.sys has one cache for all sites, so a cross-site pair is possible in theory; it is not paired,
  but each half is still reported on its own (I2B-LOG-003, 004).
- Only W3C logs are read (per-site or central W3C with `s-sitename`). IIS, NCSA, binary (centralized binary)
  and custom-format logs are reported as a coverage gap.
- 8.3 enumeration scanners send short-name requests all the time. Alone they are Medium (a protected short
  name) or Info; only the 206 that follows makes them High. A short-name guess (Win32 status 2) or a request a
  `~` rule refused (404.5) cannot have cached the file and is never correlated.
- Behind a reverse proxy or load balancer every client shares one `c-ip`. Without `-TrustedProxy` (and an
  `X-Forwarded-For` log field), a pair from a private `c-ip` is reported as Medium with Low confidence, or High
  with Moderate confidence when the reply carries evidence (Win32 998, more bytes than the file, a trigger
  `Range`). A public `c-ip` is never replaced by the header.
- The 256 KB limit is the default of the IIS file cache (`MaxCachedFileSize`, Microsoft KB 954864). When a
  server raises it, steps 3 and 4 use the larger value (I2B-EXP-005); a lower value is ignored. No source has
  tested IIS2Bleed with a raised limit or with `DisableMemoryCache`, so neither setting clears a server.
- The "larger than the file" check uses the file on disk today. A file written after the request is skipped.
  When `Range` is logged, the expected body is computed from the ranges (so overlapping ranges do not count);
  without it, overlapping ranges, compression or a module that rewrites the response can still cause it.
- Fixed builds come from Microsoft's MSRC update guide. On Server 2025 and Windows 11 24H2 and later, the
  lower hotpatch revision is used as the threshold.
- Patch-diff analysis (PenTestIT) says the fix is gated by a Windows feature flag (`Feature_348054843`, the
  descriptor holds 65368475), and that an override could bring back the old code. No source confirms the
  default or the override key. The script reports an override under `FeatureManagement\Overrides` that names
  either ID (I2B-PATCH-003); finding none does not prove the fix is active.
- A global `runAllManagedModulesForAllRequests` or `~` deny rule in `applicationHost.config` is taken to
  cover every site; `<location>` scoping is not parsed.
- Only explicit machineKeys are read: in `web.config` (every site, application and virtual directory, split
  configs, backups, `configSource`), `applicationHost.config`, `machine.config` and the framework root `web.config`.
  `AutoGenerate` keys are not read: ASP.NET keeps them in the registry under the application pool identity, not
  in a file, and no source shows IIS2Bleed leaking them. An app on `AutoGenerate` has no key row.
- The script checks the server it runs on. Behind a load balancer, run it on every backend node: a patched or
  HTTP/2-terminating front-end does not cover a node that is unpatched and reachable over HTTP/2 or HTTP/3
  (I2B-EXP-001, I2B-EXP-004). The front-end itself is not checked.
- 0x3B and 0x12E also have unrelated causes, and a successful leak with large parts does not crash.
- The published indicators are few and short-lived. The four addresses are rented servers that can move to
  someone else; a hit means "look closer", not proof. Lupovis' second operator sent its requests through
  residential VPN exits, so its addresses are not usable; only its query parameter is checked (I2B-IOC-003,
  Low). The tool hashes are files on the attacker's server, and the user agents of other public tools are
  named only in a summary of their code, so neither is checked.

## Repository layout

```
src/Valystrum-IIS2Bleed-Hunt.ps1   the hunt script
tests/Hunt.Tests.ps1               Pester tests (build map, patterns, config parsing, IIS log hunt and correlation
                                   windows, Range parser, proxy identity, key conclusions, chain, telemetry coverage,
                                   IIS logging settings, ViewState, file-cache limit, a public PoC's request sequence,
                                   Splunk's generated dataset, published indicators, ranges past the end of the file,
                                   ASP.NET health monitoring, redaction, CSV safety, rule IDs)
docs/IOCS.md                       detection patterns, rule IDs, fixed builds and workaround, with sources
docs/SOURCES.md                    every source, how it was checked, where sources disagree
.github/workflows/ci.yml           PSScriptAnalyzer + Pester on Windows
CONTRIBUTING.md  CODE_OF_CONDUCT.md  CHANGELOG.md  SECURITY.md  LICENSE
.github/ISSUE_TEMPLATE/            bug report, new indicator, feature request
.github/pull_request_template.md
```

## Development

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser -Force
Install-Module PSScriptAnalyzer -Scope CurrentUser -Force
Invoke-ScriptAnalyzer -Path .\src -Settings .\PSScriptAnalyzerSettings.psd1
Invoke-Pester .\tests -Output Detailed
```

## Contributing

New detections, false-positive reports and fixes are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md)
first: every pattern needs a public source, and pull requests must keep the script read-only.
Report vulnerabilities in this tool privately, as described in [SECURITY.md](SECURITY.md).

## Sources

- Microsoft Security Update Guide: CVE-2026-145705 (read through the update guide API and the December 2026 CVRF)
- Equixly: [IIS2Bleed (CVE-2026-145705): how an HTTP.sys crash became RCE on IIS](https://equixly.com/blog/2026/12/08/iis2bleed-cve-2026-145705-how-an-http-sys-crash-became-rce-on-iis/) and the researchers' site [iis2bleed.com](https://iis2bleed.com/)
- Kudelski Security: [IIS2Bleed](https://kudelskisecurity.com/research/iis2bleed)
- Elastic Security Labs: [Detecting NemesIIS and iis2bleed](https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection) and its [detection rule](https://github.com/elastic/detection-rules/blob/main/rules/windows/initial_access_iis_http_sys_iis2bleed_memory_disclosure.toml)
- Truesec: [IIS2Bleed (CVE-2026-145705)](https://www.truesec.com/hub/blog/iis2bleed-cve-2026-145705)
- Microsoft: [IIS registry keys (KB 954864)](https://learn.microsoft.com/troubleshoot/iis/use-registry-keys) (the IIS file cache size limit)
- Mandiant: [Exploitation of KnowledgeDeliver via ViewState deserialization](https://cloud.google.com/blog/topics/threat-intelligence/knowledgedeliver-viewstate-deserialization-vulnerability) (how to read event 1316)
- CISA: [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and its [IIS2Bleed hunting rule](https://github.com/cisagov/Detection_Rules/tree/main/Sigma_Rules/2026/Windows/CVE-2026-145705) (indicators)
- Lupovis: [IIS2Bleed attacker toolkits](https://www.lupovis.io/blog/iis2bleed-attacker-toolkits-60488-targets-five-request-probe) (indicators of two operators)
- Every other source, and where they disagree: [docs/SOURCES.md](docs/SOURCES.md)

## License

Copyright (c) 2026 Valystrum and contributors. Released under the [MIT License](LICENSE).

The software comes with no warranty: no findings does not guarantee a system is clean or that no key leaked.
