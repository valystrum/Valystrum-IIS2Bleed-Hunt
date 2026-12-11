# Detection patterns: CVE-2026-145705 (IIS2Bleed)

**No vendor has published indicators of compromise (IPs, domains, user agents, hashes) for IIS2Bleed** as of
2026-12-11. The IPs and hashes that some pages list next to IIS2Bleed belong to NemesIIS (CVE-2026-142748);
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
strings); static files up to 256 KB, including protected files that IIS caches before it rejects an anonymous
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

| Pattern | Severity in the script | Context | Source |
|---|---|---|---|
| A staging request that can have cached the file, then a 206 to the same client, **after** it, within 10 minutes | High. Confidence High if the 206 has `sc-win32-status` 998, is larger than the file on disk, or comes within 30 s; Moderate otherwise. Medium with Low confidence when `c-ip` is a private address (a proxy?) and there is no such marker | The published leak sequence. A later POST to an `.aspx` page from the same client is listed with it: the forged-ViewState step is one unauthenticated POST (answered 302 in the researchers' DNN lab) | EQ, KS, EL, HL, BL, LU |
| The 8.3 short name of a protected file (`~<n>.CON` / `.CONFIG`, `.BAK`, `.OLD`, and page source: `.ASP` for `.aspx`, `.ASA`, `.ASC`, `.MAS`, `.CS`, `.VB`), without a 206 | Medium | Staging on its own; 8.3 scanners also send it. Page source and backups are on the researchers' list of what leaks; that they are staged by short name is an inference | EQ, KS, EL |
| Any other staging request (other short names, real-name config or backup requests) without a 206 | Info | Scanners | EQ |
| A reply with `sc-win32-status` 998 (ERROR_NOACCESS), without a correlated staging request | Medium | The over-read side of Elastic's rule (one vendor). Status 206, or 200: one community lab logged malformed range replies as 200 | EL; soufianetahiri lab notes |
| A 206 whose `sc-bytes` exceeds the size of the file on disk by more than 4 KB | Medium | The extra part of the reply is as long as the whole file (EQ); the HoneyLabs lab notes list "response body larger than the requested file". Needs `sc-bytes` | EQ; soufianetahiri lab notes |
| Four or more 206 responses for one static file of 4 KB to 256 KB (images, icons, CSS, JS, text) from one client within 60 s, without a staging request | Medium (Low confidence) | The tools sweep several ranges over one cached "vehicle" file (seven over-reads in the researchers' DNN case); browsers rarely ask for parts of small files | EQ; shamo0 scanner README |
| A logged `Range` value `bytes=<a>-,<b>-` with `a > b > 0` | High | The trigger shape; needs a custom IIS log field for the `Range` request header. An attempt: exposure scanners send it too | EL, EQ, LU |

Notes:

- The Elastic rule correlates within ±30 s, the BLuef0x27 kit within 30 s, ionsec and PenTestIT within 5 minutes,
  HoneyLabs within about 10 minutes. The script uses 10 minutes and lowers the confidence beyond 30 s.
- IIS logs the request when it completes, in UTC. The researchers' lab chain took about one second (36 requests
  in 0.3 s for the DNN key, 39 requests for code execution; 45 requests for a full `web.config`).
- `web.config` by its real name is a hidden segment (404.8) and is not a staging request: that is why the
  published route uses the 8.3 name.
- Behind a reverse proxy every client shares the proxy's `c-ip`. Log `X-Forwarded-For` as a custom field: the
  script then uses its last address (the one the proxy added), but only when `c-ip` is private (from a public `c-ip` the header is the
  client's own claim).
- Lupovis sees a two-range lookalike from scanners, `bytes=0-64,1000000000-1000000064` over HTTP/1.1. It is not
  the trigger shape and the script does not flag it.
- Public tool user agents (`iis2bleed-poc/1.0`, `iis2bleed-audit/2.0`, `python-httpx`) are not checked: the only
  source is a summary of the code (PT), not a first-hand vendor list.

## Network (proxy, WAF, IDS): not checked by the script

| Pattern | Context | Source |
|---|---|---|
| `Range: bytes=<size>-,<n>-` over HTTP/2 or HTTP/3 to a static file | The trigger | EQ, EL, LU; ionsec Suricata sid 1006701 / 1006702 |
| A multipart 206 whose part reads `Content-Range: bytes N-(N-2)/size` (end below start), or `bytes 0-18446744073709551614/` | The leaking reply; only visible where TLS is terminated | EQ, KS, TA (Snort 3 SID 1:301788, server to client); Zeek package initconf/iis2bleed (`HTTP_non_positive_content_range`) |
| Two `GET` of one static file, two `GET /WEB~1.CON` (404), then one ranged `GET` over HTTP/2, then a `POST` to an `.aspx` page | The researchers' primed chain | EQ, LU |

## Event logs and dumps

| Event | Severity in the script | Context | Source |
|---|---|---|---|
| System 1001 (WER-SystemErrorReporting) with bugcheck 0x3B or 0x12E | Medium | A response part of 2 KB or less that reaches uncommitted memory crashes the server (0x3B SYSTEM_SERVICE_EXCEPTION); fragment-cache applications crash with 0x12E INVALID_MDL_RANGE. Larger parts leak without a crash. Both codes have unrelated causes | EQ, HL, PT, TA |
| A kernel dump (`MEMORY.DMP`, minidumps) written in the window with bugcheck 0x3B or 0x12E in its header | Medium | The same crash, still visible after the System log rolled over | EQ; header layout as read by the benyoungnz YARA rule |
| Application 1316 (WebEventCode 4009) whose logged `PersistedState` decodes to a gadget type (`TextFormattingRunProperties`, `ActivitySurrogateSelector`) or an embedded assembly | High | A deserialization payload; with "failed integrity check" it was refused, so it is an attempt. Command words alone (`cmd /c`, `powershell`) stay Medium: page text in unencrypted ViewState can hold them. An encrypted ViewState shows none of this until it is decrypted with the key | HU, MA, U42, KS, zeroed.tech |
| Application 1316 with "Reason: Viewstate was invalid" (detail 50204) | Medium | Mandiant: the key matched and the payload was deserialized. Elastic also saw it with an old key; web farms with mismatched keys log it too | MA, EL, MD |
| Application 1316 with "failed integrity check" (detail 50203) | Info | ViewState signed with a different key: stale pages, a web-farm key mismatch, or a guessed public key. Not what a payload signed with the leaked key gives | MA, MD |
| Security 4688 / Sysmon 1 with parent `w3wp.exe` | High for shells and discovery tools (`cmd`, `powershell`, `whoami`, `icacls` and others), else Medium | Code run through forged ViewState starts as a child of `w3wp.exe` | EQ, KS, EL, BL, MA |

A forged forms-authentication cookie made with a leaked validation key leaves an ordinary 200 in the IIS log and
no event 1316 or process (EL lab). The script cannot see that use of the key.

## Host: preconditions and secrets

| Item | What the script reports | Source |
|---|---|---|
| Windows revision below the fixed revision | Exposure (High) | MS |
| Build with no MSRC row (Server 2016, Windows 11 23H2, older client releases) | Exposure (Medium) | MS, TS |
| `EnableHttp2Tls`, `EnableHttp2Cleartext`, `EnableHttp3` not all `DWORD 0` on a server without the fix | Exposure (Medium). A string value `"0"` is not counted as off | EQ, KS |
| HTTPS binding `sslFlags` 4 (DisableHTTP2) / 16 (DisableQUIC) | Info: covers only those bindings | MD, KS |
| `web.config` with an explicit `machineKey` (hex `validationKey` / `decryptionKey`, also via `configSource`) or a password in a connection string or `appSettings` value, with an 8.3 short name, without `runAllManagedModulesForAllRequests="true"` or a `~` deny rule | Exposure (Medium) on a server without the fix; Info with rotation advice otherwise | EQ, KS |
| A split `.config` file or a backup (`.bak`, `.old`, `.orig`) under a web root that holds such a secret, up to 256 KB | Exposure (Medium) on a server without the fix: reachable by its real name, and neither a `~` rule nor `runAllManagedModulesForAllRequests` closes that; Info otherwise | EQ |
| Auto-generated keys (no explicit `machineKey`) | Not leakable this way: stored outside `web.config` | EQ, KS |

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
build above, so a server that has it also has the IIS2Bleed fix. Windows Server 2016, Server 2012 / 2012 R2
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
