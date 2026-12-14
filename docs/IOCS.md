# Detection patterns: CVE-2026-145705 (IIS2Bleed)

**No vendor has published indicators of compromise (IPs, domains, user agents, hashes) for IIS2Bleed** as of
2026-12-14 (rechecked for version 1.4.0: MSRC still revision 1, "Exploited: No", it is not in CISA KEV, CISA's own
SSVC assessment says Exploitation "none", and the hashes, IPs and AES key in community kits all come from NemesIIS
intrusions). Health-ISAC relays a member's report of exploitation, and Etherscan reports exploitation of some of
its servers in the context of NemesIIS and IIS2Bleed; neither publishes technical detail or indicators. The IPs and hashes that some pages list next to IIS2Bleed belong to NemesIIS (CVE-2026-142748);
use [Valystrum NemesIIS Hunt](https://github.com/valystrum/Valystrum-NemesIIS-Hunt) for those. This page
lists the behaviour patterns the script uses instead.

Sources (links and how each was checked: [SOURCES.md](SOURCES.md)): **MS** = Microsoft MSRC, **EQ** = Equixly /
HWG Sababa (the researchers, including iis2bleed.com), **KS** = Kudelski Security, **EL** = Elastic,
**HL** = HoneyLabs, **BL** = Blumira, **TS** = Truesec, **PT** = PenTestIT (patch diff), **TA** = Cisco Talos,
**LU** = Lupovis, **MA** = Mandiant / Google Threat Intelligence, **HU** = Huntress, **U42** = Palo Alto Unit 42,
**MD** = Microsoft documentation. Community repositories are named in full; they corroborate and are never the
only source of a check.

## What the leak can return

From the researchers (EQ, iis2bleed.com): `web.config` in full (`validationKey`, `decryptionKey`, connection
strings); static files up to 256 KB (the default limit of the IIS file cache, which `MaxCachedFileSize` and
`MaxCachedFileSizeInMB` can raise: MD), including protected files that IIS caches before it rejects an anonymous
request; files behind URL Authorization or authentication; the source code of `.aspx` pages; backup files and
other files IIS refuses to serve, such as `.bak`; other users' page content from buffered dynamic responses sent
with range support; heap metadata, including a pointer that gives away the heap's base address. Not leaked on
IIS: other users' cookies, response headers and request bodies. Other HTTP.sys applications that send memory
buffers with range processing enabled are affected too.

## IIS logs

A **staging request** makes IIS cache a protected file before it refuses it: its 8.3 short name answered 404
(`WEB~1.CON` for `web.config`), or a split config or backup file requested by its real name, answered 404.7 or
404.3 (EQ). It can have cached the file only when the name exists: Win32 status 0 (2 = a guess), and not
404.5 (refused by a `~` deny rule). IIS answers 404.7 for a `.config` name whether or not the file exists, so a
real-name request counts only when the file is on disk (when the script can resolve the path).

Requests are paired per client **and site** (`s-sitename`, else the `W3SVC<id>` log folder). The client is the
logged `c-ip`; `X-Forwarded-For` is used only when `c-ip` is in `-TrustedProxy` (see the notes).

| Rule | Pattern | Severity / confidence in the script | Context | Source |
|---|---|---|---|---|
| I2B-LOG-001 | A staging request that can have cached the file, then a 206 to the same client on the same site, **after** it, within 30 s | High. Confidence High only with evidence on the reply beyond its status: `sc-win32-status` 998, more bytes than the file and its logged ranges can hold, or a trigger-shaped `Range`; Moderate otherwise | The published leak sequence. A later POST to an `.aspx` page from the same client is listed with it: the forged-ViewState step is one unauthenticated POST (answered 302 in the researchers' DNN lab) | EQ, KS, EL, HL, BL, LU |
| I2B-LOG-002 | The same pair 31 s to 10 minutes apart | High / Moderate with evidence on the reply; Medium / Low without: never High on an address and a status alone | The longer windows other hunts use | EQ, KS, EL, HL |
| | For both: the same protected name requested two or more times before the reply | Noted in the row; Low confidence becomes Moderate (severity unchanged) | IIS caches a file on its second request; the researchers' chain sends `GET /WEB~1.CON` twice; Threadlinqs pairs two or more short-name 404s | EQ; Threadlinqs TL-2026-7817 |
| | For both: an uncertain client identity (a private `c-ip` that is not a trusted proxy, or an unusable forwarded chain) | Medium / Low, or High / Moderate with reply evidence | Several clients may share that address | |
| | For both: a reply logged as `HTTP/1.x` in `cs-version` | Medium / Low | The over-read needs HTTP/2 or HTTP/3 | MS, EQ |
| I2B-LOG-003 | The 8.3 short name of a protected file (`~<n>.CON` / `.CONFIG`, `.BAK`, `.OLD`, and page source: `.ASP` for `.aspx`, `.ASA`, `.ASC`, `.MAS`, `.CS`, `.VB`), without a paired 206 | Medium / Moderate | Staging on its own: recon or an attempt; 8.3 scanners also send it. Page source and backups are on the researchers' list of what leaks; that they are staged by short name is an inference | EQ, KS, EL |
| I2B-LOG-003 | Any other staging request (other short names, real-name config or backup requests) without a paired 206 | Info | Scanners | EQ |
| I2B-LOG-004 | A suspicious HTTP.sys range response without a paired staging request, one row per client and site, **listing each condition seen**: (a) replies with `sc-win32-status` 998, status 206 or 200; (b) a 206 whose `sc-bytes` exceeds what the file and its logged ranges can give, plus 4 KB and 256 bytes per part; (c) four or more 206 for one static file of 4 KB up to the file-cache limit (256 KB unless the server raised it, I2B-EXP-005) within 60 s | Medium; confidence Low for one condition, Moderate for two or more | (a) The over-read side of Elastic's rule (one vendor); one community lab logged malformed range replies as 200. (b) The extra part of the reply is as long as the whole file (EQ); needs `sc-bytes`; skipped when the file was written after the request. (c) The tools sweep several ranges over one cached "vehicle" file; browsers rarely ask for parts of small files | EL, EQ; soufianetahiri lab notes; shamo0, kasem545, Khatim-Aly and Hann1bl3L3ct3r READMEs |
| I2B-LOG-005 | A logged `Range` value `bytes=<a>-,<b>-` with `a > b > 0` (exactly two open-ended ranges) | High / High; Medium / Moderate when every such request was `HTTP/1.x` | The trigger shape; needs a custom IIS log field for the `Range` request header. An attempt: exposure scanners send it too. The answers (status, Win32 status) are listed, and the distinct second offsets when there are several: the tools sweep them over one file (Elastic shows 256, 512, 1024 and 2048 on one `vehicle.png`) | EL, EQ, LU |
| I2B-LOG-007 | A logged `Range` with two open-ended ranges, the first starting **before** the second (`bytes=1150-,4096-`) | Medium / Low | Not the trigger order, but the shape Lupovis' audit check sends (`bytes=<favicon size>-,4096-`) when the favicon is under 4 KB; ionsec 1006701 and ET 2072942 match open-ended pairs in either order. A probe; the answers (status, Win32) are listed | LU; ionsec; ET Open |
| I2B-LOG-006 | No pair in order, but a 206 logged at most 2 s **before** a staging request that can have cached the file, same client and site | Medium; confidence Moderate with evidence on the reply, else Low | IIS writes a line when the request completes and HTTP/2 runs requests side by side, so the log order can flip. Elastic pairs within 30 s either way; the script allows only 2 s because a reply long before the staging request is not the attack order | EL |

Notes:

- The Elastic rule correlates within ±30 s, the BLuef0x27 kit within 30 s, ionsec and PenTestIT within 5 minutes,
  HoneyLabs within about 10 minutes. Elastic also counts a 404 logged after the 206. The script splits the pair
  into 30 s (I2B-LOG-001) and 10 minutes
  (I2B-LOG-002). A 206 is never confirmation on its own.
- IIS logs the request when it completes, in UTC. The researchers' lab chain took about one second (36 requests
  in 0.3 s for the DNN key, 39 requests for code execution; 45 requests for a full `web.config`).
- `web.config` by its real name is a hidden segment (404.8) and is not a staging request: that is why the
  published route uses the 8.3 name.
- `Range` values are parsed strictly (RFC 9110 byte ranges, at most 64 parts and 512 characters, numbers of at
  most 18 digits); anything else is ignored, never flagged.
- Behind a reverse proxy every client shares the proxy's `c-ip`. Log `X-Forwarded-For` as a custom field and pass
  your proxies with `-TrustedProxy`: for a request from one of them the script walks the header from the right,
  skips further trusted hops, and takes the first other address as the client. Entries further left are the
  client's own claim. A malformed entry makes the identity uncertain. From a public `c-ip`, or a private one that
  is not listed, the header is not used. A private address is never trusted automatically.
- Lupovis sees a two-range lookalike from scanners, `bytes=0-64,1000000000-1000000064` over HTTP/1.1. It is not
  the trigger shape and the script does not flag it.
- Public tool user agents (`iis2bleed-poc/1.0`, `iis2bleed-audit/2.0`, `python-httpx`) are not checked: the only
  source is a summary of the code (PT), not a first-hand vendor list.
- Some public tools add a new query string to every request for the vehicle file, so that the kernel URI cache
  does not answer it (Hann1bl3L3ct3r and kasem545 READMEs; kasem545 shows `?i2b=<n>`; Splunk's generated
  dataset, below, shows `probe=<n>` and `r=<n>`). The burst condition of I2B-LOG-004 groups by `cs-uri-stem` and
  ignores `cs-uri-query`, so a changing query string does not split a burst. The parameter names are each tool's
  choice and are not checked (trust rule 3 in [SOURCES.md](SOURCES.md)).
- A pair needs both halves in the log. IIS can leave one out by configuration (MD), and the script reports each
  such setting in `applicationHost.config` as a coverage gap (I2B-COV-018): `httpLogging dontLog="true"` (no
  reply below 400 is logged, so no 206), `selectiveLogging="LogSuccessful"` (only 100-399, so no 404 staging
  request) or `"LogError"` (only 400-999, so no 206); a site with `logFile enabled="false"`, a format other than
  W3C, or `logTargetW3C` without `File` (ETW only); central binary logging, which it cannot read, or central
  W3C logging turned off. It also reads the central W3C log folder. `httpLogging` set in a site's own `web.config`
  is not read. Yamato Security's WELA gives the same advice: "Use `selectiveLogging=LogAll` to retain both the
  404 and 206".
- Splunk's generated IIS2Bleed dataset (splunk/attack_data, 2026-12-10) has the staging requests (`GET /WEB~1.CON`
  twice, 404 with Win32 0) but no 206: every request is logged as `HTTP/1.1`, the vehicle requests are answered
  200, and the POST that follows is answered 500. Nothing in it shows an over-read, so the script reports it as
  staging only (I2B-LOG-003, Medium); a test replays it.

## Network (proxy, WAF, IDS): not checked by the script

| Pattern | Context | Source |
|---|---|---|
| `Range: bytes=<size>-,<n>-` over HTTP/2 or HTTP/3 to a static file | The trigger | EQ, EL, LU; ionsec Suricata sid 1006701 / 1006702; PenTestIT Suricata 9145706 (HTTP/2 Range with an open-ended later range); ET Open 2072942 (HTTP/2 Range whose last range is open-ended) and 2072943 (any HTTP/2 multi-range, broad), 2026-12-09; Cloudflare WAF managed and free rules (Block, logic not published); Akamai Rapid Rule 3000994 "HTTP/2 http.sys Range Over-read Attack Detected (CVE-2026-145705)" (Akamai, 2026-12-11; logic not published). A community FortiGate custom signature (Scorp10N, attack_id 9111, not a FortiGuard signature) matches any comma in `Range` |
| A request for an 8.3 short name ending in `.CON` | A staging request | PenTestIT Suricata 9145705 (also as Sigma); ET Open 2072941 (`/WEB~1.` then `CON` or `*`) |
| A multipart 206 whose part reads `Content-Range: bytes N-(N-2)/size` (end below start), or `bytes 0-18446744073709551614/` | The leaking reply; only visible where TLS is terminated | EQ, KS, TA (Snort 3 SID 1:301788, server to client); PenTestIT Suricata 9145707 (Lua: a part whose end is below its start or past the file size); Zeek package initconf/iis2bleed (`HTTP_non_positive_content_range`) |
| Two `GET` of one static file, two `GET /WEB~1.CON` (404), then one ranged `GET` over HTTP/2, then a `POST` to an `.aspx` page | The researchers' primed chain | EQ, LU |
| An exploit attempt against IIS2Bleed or NemesIIS (what it matches is not published) | Fortinet: "The signature IDs 63842 and 64189 are available to detect exploit attempts targeting CVE-2026-142748 and CVE-2026-145705". Trend Micro Deep Security rule 1012870 "Microsoft Windows HTTP.sys Out-of-Bounds Read Vulnerability (CVE-2026-145705)" names this CVE only. An alert from the client of a log pair corroborates the pair; the Fortinet signature pages could not be read, so which CVE fired needs the alert itself | FortiGuard threat signal 6691 (2026-12-09); Trend Micro rule update 26-094 (2026-12-10) |

Vulnerability scanners: Tenable's six plugins for CVE-2026-145705 (395728, 395732, 395734, 395735, 395736, 395739)
are local patch checks that send nothing to the web server. Its direct check "iis2bleed DC" (pipeline 240221) was
still in development on 2026-12-10, and what it will send is not published. A check that talks to the server leaves
requests in the IIS log that the log rules report like any other client: note the addresses of approved scanners.
Qualys has no IIS2Bleed QID of its own: a host that passes its QID 92535 (the December 10 update) also has the
fix, and one that fails it can still have the December 8 update.

## Event logs and dumps

| Event | Rule | Severity in the script | Context | Source |
|---|---|---|---|---|
| System 1001 (WER-SystemErrorReporting) with bugcheck 0x3B or 0x12E | I2B-CRASH-001 | Medium | A response part of 2 KB or less that reaches uncommitted memory crashes the server (0x3B SYSTEM_SERVICE_EXCEPTION); fragment-cache applications crash with 0x12E INVALID_MDL_RANGE. Larger parts leak without a crash. Both codes have unrelated causes | EQ, HL, PT, TA |
| System 41 (Kernel-Power) with `BugcheckCode` 59 (0x3B) or 302 (0x12E) | I2B-CRASH-003 | Medium | Written at the next boot after an unclean restart; it keeps the code when WER wrote no 1001. Codes are read from the event data (`param1` of 1001, `BugcheckCode` of 41), so a localized server is covered | MD |
| A kernel dump (`MEMORY.DMP`, minidumps) written in the window with bugcheck 0x3B or 0x12E in its header | I2B-CRASH-002 | Medium | The same crash, still visible after the System log rolled over | EQ; header layout as read by the benyoungnz YARA rule |
| Application 1316 (WebEventCode 4009) whose logged `PersistedState` decodes to a gadget type (`TextFormattingRunProperties`, `ActivitySurrogateSelector`) or an embedded assembly | I2B-VS-001 | High | A deserialization payload; with "failed integrity check" it was refused, so it is an attempt. Command words alone (`cmd /c`, `powershell`) stay Medium: page text in unencrypted ViewState can hold them. An encrypted ViewState shows none of this until it is decrypted with the key | HU, MA, U42, KS, zeroed.tech |
| Application 1316 with "Reason: Viewstate was invalid" (detail 50204) | I2B-VS-002 | Medium | Mandiant: the key matched and the payload was deserialized. Elastic also saw it with an old key; web farms with mismatched keys log it too | MA, EL, MD |
| Application 1316 with "failed integrity check" (detail 50203) | I2B-VS-003 | Info | ViewState signed with a different key: stale pages, a web-farm key mismatch, or a guessed public key. Not what a payload signed with the leaked key gives | MA, MD |
| Security 4688 / Sysmon 1 with parent `w3wp.exe` | I2B-PROC-001, 002 (003 for running children) | High for shells, discovery, download, LOLBAS proxy and credential tools (`cmd`, `powershell`, `whoami`, `certutil`, `msbuild`, `regsvr32`, `vssadmin`, `ntdsutil` and others; list corroborated by the hpguru123 rules), else Medium. Not `csc.exe` / `cvtres.exe`, which ASP.NET starts to compile pages | Code run through forged ViewState starts as a child of `w3wp.exe` | EQ, KS, EL, BL, MA |

A forged forms-authentication cookie made with a leaked validation key leaves an ordinary 200 in the IIS log and
no event 1316 or process (EL lab). The script cannot see that use of the key.

## Host: preconditions and secrets

| Item | Rule | What the script reports | Source |
|---|---|---|---|
| Windows revision below the fixed revision | I2B-PATCH-001 | Exposure (High) | MS |
| Build with no MSRC row (Server 2016, Windows 11 23H2, older client releases) | I2B-PATCH-001 | Exposure (Medium) | MS, TS |
| A pending restart | I2B-PATCH-002 | Medium below the fix, Info at or above it | KS |
| A value or subkey named `348054843` or `65368475` under `FeatureManagement\Overrides` (`Control` or `Policies\Microsoft`) | I2B-PATCH-003 | Exposure (Medium, Low confidence) when the fix is installed; Info otherwise. Nothing is reported when none exists, and that proves nothing: the default and the override key are unconfirmed | PT |
| `EnableHttp2Tls`, `EnableHttp2Cleartext`, `EnableHttp3` not all `DWORD 0` on a server without the fix | I2B-EXP-001 | Exposure (Medium). A string value `"0"` is not counted as off | EQ, KS |
| `cs-version` `HTTP/2` or `HTTP/3` in the server's own IIS logs (newest 30 files, first hit) | I2B-EXP-004 | Info: clients reach this server over the protocols the bug needs, so a front-end that terminates HTTP/2 does not shield it. None found means HTTP/1.x only for now, which is not a fix. Needs the `cs-version` field | EQ, MS |
| IIS file cache: `MaxCachedFileSize`, `MaxCachedFileSizeInMB`, `DisableMemoryCache` under `HKLM\SYSTEM\CurrentControlSet\Services\InetInfo\Parameters` | I2B-EXP-005 | Info: the largest file the cache holds (256 KB by default; when the server sets the values, the sum Microsoft describes, taking the larger reading where its text is ambiguous). Steps 3 and 4 use it as the upper size limit, never below 256 KB. `DisableMemoryCache` is reported, but no source has tested IIS2Bleed with it, so it changes no conclusion | MD (KB 954864), EQ |
| HTTPS binding `sslFlags` 4 (DisableHTTP2) / 16 (DisableQUIC) | I2B-EXP-003 | Info: covers only those bindings; "mixed" when some bindings opted out and others did not | MD, KS |
| `web.config` with an explicit `machineKey` (hex `validationKey` / `decryptionKey`, also via `configSource`), a password in a connection string or `appSettings` value, or an `appSettings` value named like a secret, key or token | I2B-KEY-001 to 003 | One conclusion per file (below). Exposure (Medium) for `PotentiallyLeakable` and `RouteNotEstablished`; Info with rotation advice for `NoPublishedRouteDetected` | EQ, KS |
| A split `.config` file or a backup (`.bak`, `.old`, `.orig`) under a web root that holds such a secret, up to the file-cache limit (256 KB by default) | I2B-KEY-001 to 003 | Reachable by its real name; neither a `~` rule nor `runAllManagedModulesForAllRequests` closes that | EQ |
| The same explicit `machineKey` in several files | I2B-KEY-004 | Info: one leak exposes all of them; rotate everywhere at once. Compared through an in-memory SHA-256, never written | |
| An explicit `machineKey` in the .NET framework `machine.config` / root `web.config`, or in `applicationHost.config` | I2B-KEY-003 | Info: no published URL reaches it, but every site without its own key (in `applicationHost.config`: every site its `<location>` covers) inherits it | MD |
| Auto-generated keys (no explicit `machineKey`) | | Not leakable this way: stored outside `web.config` | EQ, KS |

Key conclusions. None of them says a key was taken; a key that exists is not a key that leaked.

| Conclusion | Rule | When |
|---|---|---|
| `PotentiallyLeakable` | I2B-KEY-001 | A published route reaches the file (8.3 alias of `web.config` with nothing closing it; a split config or backup by its real name), the file is not larger than the file-cache limit (I2B-EXP-005; 256 KB by default), and the server lacks the fix with HTTP/2 or HTTP/3 not off |
| `RouteNotEstablished` | I2B-KEY-002 | The same, but the 8.3 name could not be read, so the route cannot be decided |
| `NoPublishedRouteDetected` | I2B-KEY-003 | No 8.3 alias, a `~` rule or `runAllManagedModulesForAllRequests`, larger than the file-cache limit, the fix installed, HTTP/2 and HTTP/3 off, a build that predates HTTP/2, or an inherited framework config |

## Fixed versions (December 8, 2026)

From Microsoft's MSRC update guide (CVE-2026-145705, revision 1). The Windows revision is the reliable check:
`Get-HotFix` can be empty even when the fix is installed (KS). A restart is required, except for hotpatch KBs.

| Windows | KB | Fixed build | Hotpatch KB (build) |
|---|---|---|---|
| Server 2025 | KB5134635 | 26100.34029 | KB5134633 (26100.33917) |
| Server 2022 | KB5133464 | 20348.6016 | |
| Server 2019, Windows 10 1809 | KB5134640 | 17763.9623 | |
| Windows 10 21H2 / 22H2 | KB5134642 | 19044.7940 / 19045.7940 | |
| Windows 11 24H2 / 25H2 / 26H2 | KB5135566 | 26100 / 26200 / 26300 .10248 | KB5135659 (.10185) |
| Windows 11 26H1 | KB5135564 | 28000.3779 | |

The December 10 out-of-band update for CVE-2026-105519 supersedes these KBs and has a higher revision on every
build above, so a server that has it also has the IIS2Bleed fix. MSRC's FAQ for CVE-2026-105519 (revision 2.1,
2026-12-12) says so too: the cumulative out-of-band update "provides both sets of fixes". Its hotpatches, KB5143588
for Server 2025 (26100.33922) and KB5143587 for Windows 11 24H2 / 25H2 / 26H2 (.10187), are above the hotpatch
thresholds too (MSRC CVRF `2026-Dec` and update guide API, rechecked 2026-12-13). Windows Server 2016, Server 2012 / 2012 R2
and Windows 11 23H2 have no row for CVE-2026-145705. Server 2012 / 2012 R2 predate HTTP/2 in HTTP.sys (MD).

The researchers ran the exploit against 20348.5866 (Server 2022, November 2026), 26100.7309 (Server 2025,
December 2025), 26100.9974 (Windows 11 24H2, November 2026) and 29712.1000 (Insider Canary), and found the bug by
code analysis in 20348.4294: "every http.sys build examined has the bug" (EQ).

## Workaround when patching must wait

Set these `REG_DWORD` values to `0` under `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters` and restart
(EQ, KS): `EnableHttp2Tls`, `EnableHttp2Cleartext`, `EnableHttp3`. The researchers call it "the only mitigation
that stops both the over-read and the crash". It breaks gRPC and other HTTP/2-only clients. Denying `~` in
request filtering or stripping 8.3 names closes only the `web.config` route, not split configs or backups
requested by their real name.

## Rule IDs

Every row in the CSV carries one of these in `RuleId`. They are stable: filter on them rather than on the
`Check` text. No rule is a campaign indicator: no vendor has published IPs, domains, user agents or hashes for
IIS2Bleed, and this repository does not keep a speculative list.

| Rule | Check | Meaning |
|---|---|---|
| I2B-PATCH-001 | Patch | Build and revision against the MSRC fix |
| I2B-PATCH-002 | Patch | Pending restart |
| I2B-PATCH-003 | Patch | A feature-management override names the fix's feature ID |
| I2B-EXP-001 | HTTP/2 or HTTP/3 enabled | Whether the over-read is reachable |
| I2B-EXP-002 | HTTP.sys protocol setting | The HTTP.sys values as found |
| I2B-EXP-003 | IIS binding, IIS config | HTTPS bindings (mixed or not); `applicationHost.config` missing or unreadable |
| I2B-EXP-004 | HTTP/2 or HTTP/3 in IIS logs | Whether clients reach the server over HTTP/2 or HTTP/3 directly (`cs-version`, newest 30 logs) |
| I2B-EXP-005 | IIS file cache | The file-cache settings as found and the size limit steps 3 and 4 use |
| I2B-KEY-001 | web.config / Config or backup leak route | `PotentiallyLeakable` |
| I2B-KEY-002 | web.config / Config or backup leak route | `RouteNotEstablished` |
| I2B-KEY-003 | web.config / Config or backup leak route, Inherited machineKey | `NoPublishedRouteDetected` |
| I2B-KEY-004 | Shared machineKey | The same explicit key in several files |
| I2B-KEY-005 | Web root scanned, web.config | Context: web roots and files checked, unreadable files |
| I2B-LOG-001 | IIS log: staging request then range reply | Pair within 30 s |
| I2B-LOG-002 | IIS log: staging request then range reply | Pair within 10 minutes |
| I2B-LOG-003 | IIS log: 8.3 short name ..., 8.3 short-name or config requests | Staging without a paired reply |
| I2B-LOG-004 | IIS log: suspicious HTTP.sys range response | Conditions listed, no paired staging |
| I2B-LOG-005 | IIS log: Range header with the IIS2Bleed trigger shape | The trigger, with the swept offsets |
| I2B-LOG-006 | IIS log: range reply logged just before a staging request | A pair logged out of order, at most 2 s |
| I2B-LOG-007 | IIS log: Range header with two open-ended ranges (probe shape) | The audit-check shape, first range starting before the second |
| I2B-CRASH-001 | Unexpected restart: bugcheck 0x3B / 0x12E | Event 1001 |
| I2B-CRASH-002 | Crash dump: bugcheck 0x3B / 0x12E | Dump header |
| I2B-CRASH-003 | Unexpected restart: bugcheck 0x3B / 0x12E | Kernel-Power 41 |
| I2B-VS-001 | ViewState payload with code-execution markers (1316) | Gadget type or embedded assembly |
| I2B-VS-002 | ViewState verification failed (1316) | Other 1316 events |
| I2B-VS-003 | ViewState verification failed (1316) | Integrity failures, counted |
| I2B-PROC-001 | Process started by w3wp.exe (4688) | |
| I2B-PROC-002 | Process started by w3wp.exe (Sysmon) | |
| I2B-PROC-003 | Child of w3wp.exe (running) | |
| I2B-PROC-004 | Process audit | Whether 4688 events exist |
| I2B-FILE-001 | New/changed web file | A page, one row each |
| I2B-FILE-002 | New/changed web file | Other code or config files, one row per folder |
| I2B-CHAIN-001 | Chain: IIS2Bleed leak then use of a key | A paired leak (or a trigger-shaped `Range`, as an attempt) followed in time by a ViewState event, a `w3wp.exe` child or a new page. Confidence Moderate only when the ViewState came from the same client; time order is not proof of cause |
| I2B-CHAIN-002 | Chain: post-exploitation without IIS2Bleed request evidence | Info: not attributed to IIS2Bleed; NemesIIS (CVE-2026-142748) leaves the same traces |
| I2B-COV-001 | Telemetry coverage, IIS log coverage | W3C logs (core) |
| I2B-COV-002 | Telemetry coverage | `c-ip` (core) |
| I2B-COV-003 | Telemetry coverage | `cs-uri-stem` (core) |
| I2B-COV-004 | Telemetry coverage | `sc-status` (core) |
| I2B-COV-005 | Telemetry coverage | `sc-substatus` |
| I2B-COV-006 | Telemetry coverage | `sc-win32-status` (core) |
| I2B-COV-007 | Telemetry coverage | `sc-bytes` |
| I2B-COV-008 | Telemetry coverage | `cs-version` |
| I2B-COV-009 | Telemetry coverage | `Range` request header (custom field) |
| I2B-COV-010 | Telemetry coverage, Trusted proxies | Trusted forwarded identity (`X-Forwarded-For` with `-TrustedProxy`) |
| I2B-COV-011 | Telemetry coverage | Security 4688 (core) |
| I2B-COV-012 | Telemetry coverage | Sysmon |
| I2B-COV-013 | Telemetry coverage | Application log (event 1316) |
| I2B-COV-014 | Telemetry coverage | System log and crash dumps |
| I2B-COV-015 | Logs scanned, IIS log coverage | Log files found; files that could not be opened |
| I2B-COV-016 | IIS log coverage | More candidate lines than the script analyses |
| I2B-COV-017 | IIS log coverage | More staging clients than the script pairs |
| I2B-COV-018 | IIS logging settings | A setting in `applicationHost.config` that keeps the staging 404 or the 206 reply out of the log files (core) |

A missing core source (marked core) or an I2B-COV-018 setting is a coverage gap: with no indicator it sets exit
code 3, and the summary says the hunt could not reliably establish whether exploitation occurred. A missing optional source is listed but is
never a negative finding.
