# Sources and how they are checked

This page lists every source behind the checks in this repository, how each one is used, and the rules for
trusting it. Nothing here was taken from memory or from a single summary: each page, API response or file
was fetched and compared with the script.

**Last verified: 2026-12-18** (version 1.5.0): **CVE-2026-145705 is now exploited.** MSRC revision 1.1
(2026-12-16) says "As of 12/16/2026, Microsoft has reliable evidence of exploitation of this vulnerability", while
the threat flags in the update guide API and the CVRF `2026-Dec` (document revision 4292 of 2026-12-18) still say
"Exploited: No". The CISA KEV feed (catalog 2026.12.17) lists it, added 2026-12-16. The affected-product rows, KBs
and fixed builds are unchanged (22 rows). CISA's SSVC assessment (2026-12-10, Exploitation "none") was not updated.
The MSRC record and the KEV entry list no indicators. New for 1.5.0: the first indicator lists (Lupovis' two attack
write-ups, CISA's IIS2Bleed hunting rule, HoneyLabs' sighting of 2026-12-13), Microsoft's documentation of ASP.NET
health monitoring (I2B-COV-019), NCSC-NL's update and the other sources marked 1.5.0 below. Rechecked on 2026-12-18
and unchanged in substance: the Elastic rule (last commit 2026-12-09), ET Open, iis2bleed.com (its timeline still
ends on 2026-12-08), Talos and Kudelski.

Verified on 2026-12-14 (version 1.4.0): the MSRC update guide API (CVE-2026-145705 still revision 1,
"Exploited: No", "Publicly disclosed: No", the same 22 affected-product rows; CVE-2026-105519 still revision 2.1),
the KEV feed (still 2026.12.11, without it), CISA's SSVC assessment, the Elastic rule, ET Open and the Splunk pull
request (still open) are the same. New for 1.4.0: Health-ISAC's alert, which relays a member's report of
exploitation, Etherscan's incident disclosure, Microsoft's documentation of the IIS logging settings behind
I2B-COV-018, and the community rules marked 1.4.0 below. None of them publishes indicators or technical detail of
an attack.

Verified on 2026-12-13 (version 1.3.3; MSRC revision 1 of CVE-2026-145705, "Exploited: No", in the CVRF
`2026-Dec` document revision 2468 of 2026-12-13, with the same 22 affected-product rows and fixed builds; the CISA
KEV feed still 2026.12.11, released 2026-12-11 20:18 UTC, without it; CISA's SSVC assessment of 2026-12-10
unchanged). The researchers' pages and the detection and guidance sources below were read again on 2026-12-13
(not the cross-check row, the ViewState forensics or the Microsoft documentation, which describe settled
behaviour), as were the Elastic rule, ET Open and the Splunk pull request. None changed in substance after
2026-12-11, except MSRC's FAQ for CVE-2026-105519 (revision 2.1 of 2026-12-12: the out-of-band update "provides
both sets of fixes"), HoneyLabs' live post (still no attempt, four days after release) and Previdian's sensor chart
("Updated 13 Dec 2026", same figures). New since then: Siemens SSA-774070, the SANS ISC diary, and the cross-checks
marked 2026-12-13 below. None of them publishes indicators.

Rechecked later on 2026-12-13 for version 1.3.4: the MSRC update guide API (CVE-2026-145705 still revision 1,
"Exploited: No", 22 affected-product rows; CVE-2026-105519 still revision 2.1), the KEV feed (still 2026.12.11)
and Previdian's chart (unchanged) are the same. New for 1.3.4: Akamai's own post on Rapid Rule 3000994, Trend Micro
rule update 26-094, Splunk's generated dataset, Microsoft's Defender guidance of 2026-12-11 (which does not cover
this CVE), the Velociraptor NemesIIS artifact and the cross-checks marked 1.3.4 below. None of them publishes
indicators.

Earlier checks: version 1.0.1 on 2026-12-11 (MSRC revision 1 of CVE-2026-145705 and revision 2 of
CVE-2026-105519, the same KEV feed). Version 1.1.0 (2026-12-12) added no vendor
sources; its two new references, Microsoft's IIS custom log fields page and RFC 9110, were fetched on
2026-12-12. Rechecked on 2026-12-12 for version 1.1.2: MSRC still revision 1 ("Exploited: No"), the CISA KEV
feed 2026.12.11 still without CVE-2026-145705, and no vendor IPs, domains, hashes or user agents. Rechecked again
on the afternoon of 2026-12-12 for version 1.2.0: the MSRC API still shows revision 1 ("Exploited: No") and the same
22 affected-product rows and fixed builds; the KEV feed is unchanged (2026.12.11, released 20:18 UTC, 1826
entries); none of the vendor pages below shows a revision after 2026-12-11, except Previdian's sensor chart.
Version 1.3.0, on the evening of 2026-12-12: the MSRC CVRF `2026-Dec` still has CVE-2026-145705 at revision 1.0
("Exploited: No"), the KEV feed is unchanged, CISA's own SSVC assessment says Exploitation "none", and the new
sources below (FortiGuard, Tenable, Qualys, Microsoft's file-cache documentation, another public PoC README) add
no indicators. Version 1.3.2 (2026-12-13) adds only community PoC READMEs, found through sploitus.com and read
through the GitHub API; they name no user agents and add no indicators. The vendor sources were not rechecked
for it.

The situation changes quickly. Check the pages below for newer guidance, and see [CONTRIBUTING.md](../CONTRIBUTING.md) to add it.

## Trust rules

1. **Patch data comes from Microsoft only.** Fixed builds and KB numbers are from the MSRC update guide API
   and the December 2026 CVRF document, not from vendor blogs. Where a blog disagrees with MSRC, MSRC wins.
2. **Behaviour checks need a source that observed or reproduced the behaviour** (the researchers, a vendor
   lab, a vendor detection rule). A check backed by one source only is reported as **Medium**, not High.
3. **Indicators (IPs, domains, hashes, user agents) need a first-hand vendor list.** Since 2026-12-16 there
   are three: Lupovis (taken from attackers' servers), CISA's hunting rule and HoneyLabs' honeypot log. The script
   checks the ones a server can see as I2B-IOC rules ([IOCS.md](IOCS.md#published-indicators-i2b-ioc)), never
   above Medium unless two sources agree. Honeypot counts without published addresses are context only.
4. **Community repositories** (detection kits, scanners, proofs of concept) are corroboration, never the
   only source of a check. Exploit code was not run or downloaded; only READMEs and defensive summaries
   were read.
5. **Disagreements stay visible.** They are listed below, not smoothed over.

## Primary source

| Source | Used for |
|---|---|
| Microsoft MSRC: CVE-2026-145705, read through the update guide API (`api.msrc.microsoft.com/sug/v2.0`, vulnerability and affectedProduct) and the CVRF document `2026-Dec` (document revision 4292 of 2026-12-18) | Title "HTTP.sys Information Disclosure Vulnerability", CVSS 7.5 (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`), CWE-125, Important, **revision 1.1 of 2026-12-16: "As of 12/16/2026, Microsoft has reliable evidence of exploitation of this vulnerability."** The threat flags were not updated with it: still "Exploited: No", "Publicly disclosed: No", "Exploitation Less Likely" (API and CVRF, read 2026-12-18; see the disagreements). Revision 1 of 2026-12-08; the FAQ ("could view heap memory from a privileged process running on the server"), no mitigations or workarounds listed, the 22 affected-product rows with KB and fixed build, and the acknowledgements (including Pietro Foroni with HWG Sababa) |
| Microsoft MSRC: CVE-2026-105519, same API (revision 2.1 of 2026-12-12, "Updated FAQ information"; revision 2.2 of 2026-12-14 adds Visual Studio 2017 to 2026 to the affected products, read 2026-12-18) | The out-of-band KBs and fixed builds of December 10 (unchanged on 2026-12-18); their CVRF supersedence of the December 8 KBs; every OOB revision is 2 to 5 above the IIS2Bleed revision on the same build (a test keeps that true); the FAQ: "If you have not yet installed the latest Patch Tuesday security update, installing the applicable cumulative out-of-band update provides both sets of fixes and requires only one restart" |
| [CISA KEV feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) (catalog 2026.12.17, released 2026-12-17 20:04 UTC, 1853 entries; read 2026-12-18) | CVE-2026-145705 **added on 2026-12-16**: "Microsoft Windows contains an out-of-bounds read vulnerability in HTTP.sys that allows an unauthenticated remote attacker to disclose sensitive memory by sending crafted HTTP requests"; due date 2026-12-19 under BOD 26-04; known ransomware use "Unknown"; forensic triage "No". Exploitation status only; the entry lists no indicators. Catalog 2026.12.11 (read up to 2026-12-14) did not have it |
| [CISA vulnrichment record](https://github.com/cisagov/vulnrichment/blob/develop/2026/145xxx/CVE-2026-145705.json) (CISA ADP, SSVC 2.0.3, 2026-12-10 19:14 UTC; the CISA assessment unchanged on 2026-12-18, the Siemens entry updated 2026-12-14) | CISA's own assessment: Exploitation "none", Automatable "yes", Technical Impact "partial", written before the KEV entry and not updated since. Context only. The record also carries a Siemens supplier entry that points to SSA-774070 (below) |

## The researchers

Discovered by Pietro Foroni (HWG Sababa), reported to Microsoft on 2026-11-21, published on 2026-12-08, and
weaponized together with Daniele Farronato (HWG Sababa) and Alessio Dalla Piazza (Equixly).

| Source | Used for |
|---|---|
| [Equixly: How an HTTP.sys crash became RCE on IIS](https://equixly.com/blog/2026/12/08/iis2bleed-cve-2026-145705-how-an-http-sys-crash-became-rce-on-iis/) (2026-12-08) | Mechanism (range count copied before the unsatisfiable range is dropped; HTTP/1.1 not affected); the w3wp.exe file cache; the `web.config` 8.3 short-name route; the extra part "as long as the whole file" (the oversize check); parts of 2 KB or less crash with 0x3B, larger parts leak without a crash; the primed chain (two GETs of a static file, two `GET /WEB~1.CON`, one ranged GET); request counts (45 for a full `web.config`, 36 in 0.3 s for the DNN key, 39 for code execution in about one second); the 9.8 vector; the registry workaround ("the only mitigation that stops both the over-read and the crash"); "every http.sys build we examined had the bug"; "the update does not invalidate a key that already leaked" |
| [iis2bleed.com](https://iis2bleed.com/) (`#tech`, `#fix`, the lab and build tables) | Files up to 256 KB are cached (on their second request); vehicles of 4 KB to 256 KB; seven over-reads from 256 B to 12,288 B in the DNN case, then a POST to `/Default.aspx` answered 302; Win32 status 0 for an existing short name and 2 for a guess; the 404.7 (split config by real name), 404.3 (backup) and 404.5 (`~` rule) sub-statuses; `runAllManagedModulesForAllRequests` and the `~` deny rule close only the `web.config` route; the list of what leaks and what does not (see [IOCS.md](IOCS.md)); "the bug also affects other http.sys applications that send memory buffers with range processing enabled"; bugchecks 0x3B and 0x12E, "either crash can be triggered by one unauthenticated request"; the tested builds (20348.5866, 26100.7309, 26100.9974, 29712.1000; 20348.4294 by code analysis); auto-generated keys are stored outside `web.config`; rotate only after the leak is closed |

## Detection and guidance sources

| Source | Used for |
|---|---|
| [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection) (2026-12-09) and its rule [`initial_access_iis_http_sys_iis2bleed_memory_disclosure`](https://github.com/elastic/detection-rules/blob/main/rules/windows/initial_access_iis_http_sys_iis2bleed_memory_disclosure.toml) (rule id `7cda86e1-87f3-4a0b-9e62-82c26f75b913`, updated 2026-12-09) | The log rule: GET with a 404 and Win32 0 on `*~?.*` / `*~??.*`, a 206 with Win32 998 from the same client within ±30 s; its false positives (scanners, pentests, short-name scanners that stop at the 404, video and download clients); the Range-field hunt (`bytes=<a>-,<b>-`, `a > b > 0`) and how to log the `Range` header; "Standard IIS access logging does not record the Range request header" |
| [Elastic: NemesIIS post-exploitation hunting](https://www.elastic.co/security-labs/threat-command/nemesiis-post-exploitation-hunting-iis) (2026-12-10) | "IIS2Bleed exposed the complete explicit machine key" in its lab; a stolen validation key "can still forge authentication cookies" and sign ViewState; a forged-cookie replay "appeared as an ordinary IIS 200 and generated no endpoint process tree" (a Limitation); ViewState under an old key gave HTTP 500 and event 1316 with detail 50204 "Viewstate was invalid" (why that reason stays Medium); "A negative result does not establish that a server was never compromised" |
| [Kudelski Security](https://kudelskisecurity.com/research/iis2bleed) (2026-12-09) | Preconditions; what leaks and what does not; the registry workaround and per-binding `sslFlags` 4 / 16 ("only changed bindings are covered"); `Get-HotFix` can be empty, check the build; restart required except for hotpatch KBs; the hunting window (from 2026-12-08, optionally 2026-11-21) |
| [Truesec](https://www.truesec.com/hub/blog/iis2bleed-cve-2026-145705) (2026-12-09, updated 2026-12-10) | Server 2016 and Windows 11 23H2 "not confirmed" and "can not be cleared"; a public PoC shows the `web.config` and key leak without RCE |
| [HoneyLabs](https://honeylabs.net/blog/iis2bleed-cve-2026-145705-http-sys-iis) (live; read 2026-12-13 and again 2026-12-18) and its [CVE page](https://honeylabs.net/cves/CVE-2026-145705) (read 2026-12-18) | The 404-then-206 correlation within about 10 minutes; System event 1001 with bugcheck 0x3B; its lab notes repository (below). **New for 1.5.0:** the first IIS2Bleed requests at its honeypots, all from `58.151.88.135` (LG DACOM, South Korea), "that had tried VNC logins on our honeypots since 19 November and sent the NemesIIS exploit since 12 December": on 2026-12-13 at 10:28 UTC a `Range: bytes=99710-,512-` on `/iisstart.png` (99,710 bytes) without staging; at 12:27, "within eight seconds over HTTP/2", the root and `/iisstart.png` twice, `/WEB~1.CON` and `/WEB~2.CON` twice each, `/web.config` once, then eight Range requests from `bytes=99710-,512-` to `bytes=99710-,65536-`; "no iis2bleed request since 13 December, 12:28". The CVE page adds the JA4 `t13i3512h2_bfa337485184_a141b6f9fa1c`. I2B-IOC-002; a test replays the 12:27 sequence (I2B-LOG-001, I2B-LOG-005) |
| [Blumira](https://www.blumira.com/blog/iis2bleed-cve-2026-145705-blumira-sees-active-exploitation-of-iis-servers) (to 2026-12-10) | "We still haven't seen IIS2Bleed (CVE-2026-145705) exploited"; the short-name-then-206 detection; w3wp.exe child processes |
| [PenTestIT patch diff](https://pentestit.com/iis2bleed-cve-2026-145705-http-sys-patch-diff/) (2026-12-10, updated 2026-12-11) | Confirms the fix (the range count is read again after the adjust call); bugchecks 0x3B / 0x12E; the 5-minute Sigma window; the feature-flag note and the tool user agents (both under "Not used") |
| [Cisco Talos](https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/) (2026-12-09, updated 2026-12-10) and [Snort 3 SID 1:301788](https://snort.org/rule_docs/1-301788) | "Talos has not observed in-the-wild exploitation of this vulnerability yet"; short-name 404 then 206; repeated 0x3B bugchecks; the network rule for a multipart reply whose `Content-Range` ends below its start (IOCS.md, network) |
| [Lupovis](https://www.lupovis.io/blog/iis2bleed-cve-2026-145705-audit-check-or-attack) (2026-12-10) | The audit check (`GET /favicon.ico` over HTTP/2 with `Range: bytes=<favicon size>-,4096-`, no priming: I2B-LOG-007 when the favicon is under 4 KB) and the primed exploit sequence, including the POST to an `.aspx` page with a forged `__VIEWSTATE`; the HTTP/1.1 two-range lookalike `bytes=0-64,1000000000-1000000064` is not IIS2Bleed and a rule on any comma in `Range` gives false positives; log the `Range` header and the protocol version |
| [Lupovis: IIS2Bleed inside the network](https://www.lupovis.io/blog/iis2bleed-inside-the-network-internal-iis-servers) (2026-12-14; read for version 1.5.0) | A crew inside a financial services network ran `i2brun.php`, which "runs the IIS2Bleed sequence over HTTP/3" against an internal IIS host: a stylesheet as the vehicle, multi-range requests, then `WEB~1.CON`; "we cannot say whether it leaked a key from that host". Its command history includes gsocket (I2B-IOC-004, with CISA). "Legitimate clients rarely ask for more than two ranges"; look for "QUIC (UDP 443) traffic to an internal IIS server" and "PHP processes making outbound HTTP/3 requests". Sensors: "59,778 NemesIIS requests from 352 sources between 9 and 14 December, against a single request matching IIS2Bleed". The crew's file names and the hunt ideas are in IOCS.md (not checked) |
| [Lupovis: IIS2Bleed from the attackers' side](https://www.lupovis.io/blog/iis2bleed-attacker-toolkits-60488-targets-five-request-probe) (Xavier Bellekens, 2026-12-17; read in full for version 1.5.0) | The first indicators tied to this CVE, taken from two operators' servers; Lupovis did not test the tools' results. Operator A: `172.86.118[.]64`, "source of the IIS2Bleed probe and sweep" (AS14956), between 14 December 17:11 and 16 December 09:54 UTC; "Every request carries the user agent iis2bleed-audit/2.0 and accept-encoding: identity"; HTTP/2 only, GET only, `/_IISSTART.png` and `/iisstart.png` with a Range header, `WEB~1.CON` twice; a target list of 60,488 addresses on ports 443, 80, 8443, 8080 and 5985 ("the Windows Remote Management port, which HTTP.sys also serves"); "556 done, 340 vulnerable, 340 leak, 98.7 seconds", of which 11 leaked `web.config` text, 2 a connection string and none a `machineKey`, and "Neither means a key was stolen". Operator B: task server `223.165.4[.]130`, requests through residential VPN exits, `?i45243=<step>_<unix time>`, `bytes=0-15`, then `bytes=0-15, 999999999-`, then a second range starting at the file size, over HTTP/3, blocked by a CDN on 15 December. `85.155.15[.]3` held IIS2Bleed output files ("Lower confidence"). Four tool hashes (attacker side). Its other servers and host artefacts belong to operator A's NemesIIS chain. Used for I2B-IOC-001 to 003, I2B-LOG-008 (its rule: "A Range header with more than one range in which a range starts at or beyond the end of the file"), the start-image condition of I2B-LOG-004 and the WinRM port in I2B-EXP-001 |
| [CISA IIS2Bleed hunting rule](https://github.com/cisagov/Detection_Rules/tree/main/Sigma_Rules/2026/Windows/CVE-2026-145705) (`CISA_SIGMA_261483_r1v1_CVE-2026-145705_IIS2Bleed_TLP_CLEAR.yaml`, incident 261483, dated 2026-12-16, committed 2026-12-17; read for version 1.5.0) | A keyword rule: `iis2bleed`, `gs-netcat`, `gsocket`, `58.151.88.135`, `180.71.194.241`, `C:\Users\Public\pwsh.exe`; GET, POST or OPTIONS with 404 or 206 on `WEB~1.CON`, `DEFAUL~1.ASP` or `~1.`; `web.config` with `0x3B`; `w3wp.exe`, `php-cgi.exe` or `iisexpress.exe` with recon tools or `C:\ProgramData\b.bat`. It does not say what each address did. Used for I2B-IOC-001, 002 and 004; the short-name and process parts are already covered (I2B-LOG-003, I2B-PROC) |
| [CERT-EU advisory 2026-024](https://cert.europa.eu/publications/security-advisories/2026-024/) (2026-12-09, v1.1 2026-12-10) | The short-name 404 then 206 pairing, "short-name 404s alone are common from scanners"; disabling HTTP/2 and HTTP/3 as the only measure that stops both the over-read and the crash; no in-the-wild exploitation of this CVE |
| [Threadlinqs TL-2026-7757](https://intel.threadlinqs.com/threat/TL-2026-7757) (2026-12-09) | Its free rule pairs a 404 on `~[0-9]` with a later 206 per client and site (SPL, KQL, Sigma), the same as I2B-LOG-001 / 002. Its 15 IOCs and other rules are behind an account and were not used |
| [Previdian](https://blog.previdian.com/iis2bleed-cve-2026-145705-what-we-know-so-far/) (2026-12-09, updated 2026-12-11) and its [CVE page](https://previdian.com/CVE-2026-145705) | Honeypot probing from 2026-12-10: 61 observations from seven addresses, with Range headers on favicons and images; "These observations do not establish successful memory disclosure"; no addresses, user agents or Range values published (the CVE page shows other totals and keeps the values behind a paid tier). Context only |
| [Previdian sensor chart](https://previdian.com/CVE-2026-145705), "Updated 18 Dec" (read for version 1.5.0; earlier "Updated 13 Dec 2026") | 76 attempts from 10 addresses in 8 countries (Singapore added), seen by 7 sensors, first seen 2026-12-10, last seen 2026-12-17, with 7 user agents and 17 targets; on 2026-12-13 it showed 74 attempts from 8 addresses in 7 countries, seen by 6 sensors: 61 on 2026-12-10, 13 on 2026-12-11, 0 on 2026-12-12 and 2026-12-13. The addresses, 6 user agents and 17 targets are behind an enterprise tier. It lists a "Palo Alto Unit42 KEV confirmation" on 2026-12-11, but the only link behind it is Unit 42's article (2026-12-11, updated 2026-12-12), which confirms exploitation of CVE-2026-142748 and CVE-2026-105519 only: a misattribution. Context only |
| [Precursor live updates](https://www.precursorsecurity.com/blog/nemesiis-critical-iis-rce-vulnerability) (to 2026-12-12 22:48 GMT; the entries after 12:50 GMT are about NemesIIS only) | Akamai Rapid Rule 3000994 "HTTP/2 http.sys Range Over-read Attack Detected" (released 2026-12-10; confirmed by Akamai's own post, next row); Talos, Bitdefender, Acronis and HoneyLabs report no IIS2Bleed exploitation |
| [Akamai Security Intelligence Group](https://www.akamai.com/blog/security-research/2026/dec/cve-2026-145705-iis2bleed-http-sys-out-of-bounds-read) (2026-12-11; read for version 1.3.4) | Rapid Rule 3000994 "HTTP/2 http.sys Range Over-read Attack Detected (CVE-2026-145705)" for App & API Protector (network table in IOCS.md). What it matches is not published; the post reports no attacks and publishes no indicators |
| [Trend Micro rule update 26-094](https://www.trendmicro.com/vinfo/us/threat-encyclopedia/vulnerability/9454/26094-december-10-2026) (2026-12-10; read for version 1.3.4) | Deep Security rule 1012870 "Microsoft Windows HTTP.sys Out-of-Bounds Read Vulnerability (CVE-2026-145705)", category Web Server IIS (network table in IOCS.md). What it matches is not published; the update adds no log inspection rule |
| [Threadlinqs TL-2026-7817](https://intel.threadlinqs.com/threat/TL-2026-7817) (updated 2026-12-11 21:56 UTC) | Its free rules pair two or more short-name 404s with a later 206 from the same client (30-minute bucket; Sigma over 10 minutes), within the windows the script already uses. Its 20 IOCs and 8 further rules are behind an account and were not used |
| [ET Open](https://rules.emergingthreats.net/open/suricata-7.0.3/emerging-all.rules) 2072941 / 2072942 / 2072943 (2026-12-09) | Network rules for `/WEB~1.CON`, an HTTP/2 `Range` whose last range is open-ended, and any HTTP/2 multi-range request (IOCS.md, network) |
| Splunk ESCU "IIS2Bleed Web Requests" ([pull request #4509](https://github.com/splunk/security_content/pull/4509) in splunk/security_content, merged 2026-12-14 18:43 UTC as `detections/web/iis2bleed_web_requests.yml`; it matches only `WEB~1.CON`, so `WEB~2.CON` passes) and its generated dataset ([splunk/attack_data #1305](https://github.com/splunk/attack_data/pull/1305), `datasets/emerging_threats/iis2bleed`, 2026-12-10; read for version 1.3.4) | A `WEB~1.CON` 404 followed by a 206, or a 200 then a 500, from the same source and destination within 600 s. The dataset has the staging requests (two `GET /WEB~1.CON`, 404 with Win32 0) but no 206: every request is logged as `HTTP/1.1`, the vehicle requests are answered 200 with a new query string each time (`probe=<n>`, `r=<n>`), and a later `POST /default.aspx` is answered 500, the shape of the 200-then-500 branch. That branch is not used: one rule, and its dataset shows no over-read. A test replays the dataset: the script reports staging only (I2B-LOG-003) |
| [CIRCL TR-106](https://www.circl.lu/pub/tr-106/) (2026-12-09) | Fixed-build thresholds that match MSRC; "no independently verified" in-the-wild exploitation; a later superseding update counts as fixed; HTTPERR logs and bugchecks named as places to look (no `s-reason` value given) |
| [Indusface](https://www.indusface.com/blog/cve-2026-145705-iis2bleed-microsoft-iis-memory-leak/) (2026-12-09 to 2026-12-11) | More than 21,000 requests for `web.config` and other configuration files on 2026-12-09 (config requests in general, not shown to be IIS2Bleed); its WAF rules block multi-range requests, encoded short names and backup config copies. Context: why short-name probes alone stay Medium or Info |
| [FortiGuard threat signal 6691](https://fortiguard.fortinet.com/threat-signal-report/6691/nemesiis-iis2bleed-critical-iis-asp-net-rce-chain-in-microsoft-windows) (2026-12-09) | IPS signatures 63842 and 64189 "detect exploit attempts targeting CVE-2026-142748 and CVE-2026-145705" (network table in IOCS.md); "no independently verified in-the-wild exploitation". The signature pages themselves sit behind a bot check and were not read |
| [Tenable CVE page and plugins](https://www.tenable.com/cve/CVE-2026-145705/plugins) (updated 2026-12-10) | Six Nessus plugins, all local patch checks (395728, 395732, 395734, 395735, 395736, 395739), whose KBs match MSRC; a direct check "iis2bleed DC" still in the pipeline (240221). Context for the scanner note in IOCS.md |
| [Qualys](https://blog.qualys.com/vulnerabilities-threat-research/2026/12/09/nemesiis-cve-2026-142748-find-and-fix-exploited-asp-net-servers-now) (2026-12-09, updated 2026-12-11) | No IIS2Bleed QID of its own; the December 10 update behind QID 92535 "also includes the December 8 fix for iis2bleed"; the short-name 404 then 206 pairing, with 404s alone as scanner noise |
| [Siemens ProductCERT SSA-774070](https://cert-portal.siemens.com/productcert/html/ssa-774070.html) (V1.1, 2026-12-10, read 2026-12-13; V1.2 of 2026-12-14 "Added SENTRON Powermanager V8, V9, and V10") and [SSA-135195](https://cert-portal.siemens.com/productcert/csaf/ssa-135195.json) "Multiple IIS Vulnerabilities in Siemens Industrial Products" (2026-12-17; its CSAF read for version 1.5.0) | Siemens products affected by CVE-2026-145705 through Windows: Desigo CC V8, V9 and V10, SiPass, SIPORT (this CVE only), Siveillance Video, SENTRON Powermanager, and in SSA-135195 industrial products such as COMOS Web, WinCC WebNavigator, SIMATIC BRAUMAT and the SIMATIC IPC family (rotate "ASP.NET machine keys and database credentials" that may have been exposed); the fix is the Windows update, the interim step "temporarily disabling HTTP/2 and HTTP/3 in HTTP.sys"; "Installing the security update does not invalidate previously compromised credentials or cryptographic keys". Context for the README: products installed on an affected Windows are exposed through it |
| [Health-ISAC TLP:WHITE alert "Actively Exploited Microsoft IIS and HTTP.sys Flaws (CVE-2026-105519, CVE-2026-145705)"](https://www.aha.org/system/files/media/file/2026/12/Actively-Exploited-Microsoft-IIS-and-HTTP-sys-Flaws-CVE-2026-105519-CVE-2026-145705.pdf) (2026-12-11, published by the AHA; read for version 1.4.0) | "Health-ISAC has also received a member report of active exploitation of CVE-2026-145705"; "Public reporting has not documented exploitation, and the flaw is not listed in CISA KEV"; "Any application serving HTTP/2 or HTTP/3 through HTTP.sys may be affected, not only IIS"; NCSC-NL advisory NCSC-2026-0550 rates it High/High. No technical detail and no indicators. Context only (README, Exploited row) |
| [Etherscan status: "Security Incident Disclosure – NemesIIS & IIS2Bleed"](https://status.etherscan.io/incidents/q6ybsk24b2rw) (2026-12-14 06:17 UTC, read for version 1.4.0; update of 2026-12-16 12:17 UTC, read for version 1.5.0) | In light of the "NemesIIS vulnerability (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705)", Etherscan "identified instances of exploitation on some of our servers". The update: "an unauthorized party gained access to some of our web servers between 9 and 11 December 2026", no further activity since 14 December, "Rotated credentials and keys". It still does not say which flaw was used and gives no technical detail or indicators. Context only (README, Exploited row) |
| [NCSC-NL NCSC-2026-0550](https://advisories.ncsc.nl/csaf/v2/2026/ncsc-2026-0550.json) (CSAF, version 1.0.1 of 2026-12-17; read for version 1.5.0) | "Microsoft heeft op 16 december 2026 bevestigd dat ook de kwetsbaarheid met kenmerk CVE-2026-145705 actief wordt misbruikt" (Microsoft confirmed on 16 December 2026 that CVE-2026-145705 is also actively exploited); the rating stays High/High. Context only (README, Exploited row) |
| [watchTowr FAQ](https://watchtowr.com/intelligence/microsoft-windows-cve-2026-145705-faq/) (2026-12-17; read for version 1.5.0) | "any Windows service that serves HTTP/2 or HTTP/3 through HTTP.sys can leak memory this way, not only IIS"; check logs "for repeated HTTP.sys crashes" (I2B-CRASH). No indicators |
| [SANS ISC Stormcast 10210](https://isc.sans.edu/podcastdetail/10210) (Johannes Ullrich, 2026-12-09) and the diary it links, "Microsoft Patch Tuesday: December 2026" (2026-12-08; read 2026-12-13) | CVE-2026-145705 listed as exploited "No"; "appears to be trivially exploitable" (an assessment, not a sighting) |
| [Orca](https://orca.security/resources/blog/iis2bleed-windows-http-sys-flaw-chains-memory-leak-into-unauthenticated-rce-on-iis-servers/), [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-nemesiis-iis2bleed-aspnet-rce-20261209-csa/), [Stingrai](https://www.stingrai.io/blog/iis2bleed-cve-2026-145705-http-sys-check-fix), [Security Affairs](https://securityaffairs.com/205069/hacking/iis2bleed-how-an-http-2-crash-in-windows-became-remote-code-execution-on-iis.html), [SOC Prime](https://socprime.com/blog/cve-2026-145705-iis2bleed-vulnerability-enables-information-disclosure-and-remote-code-execution-on-microsoft-iis-servers/), [mnemonic](https://www.mnemonic.io/resources/blog/advisory-nemesiis-and-iis2bleed-vulnerabilities-in-microsoft-iis-cve-2026-142748-and-cve-2026-145705/), [haxset](https://haxset.com/blog/iis2bleed-iis-http2-vulnerability-affected-versions-patch-workaround), [safeguard.sh](https://safeguard.sh/resources/blog/nemesiis-cve-2026-142748-iis2bleed-aspnet-iis-response-guide), [OpenCVE](https://app.opencve.io/insights/iis2bleed); read 2026-12-13: [Symantec](https://www.security.com/threat-intelligence/nemesiis-iis2bleed-iis-vulnerabilities), [University of Toronto](https://security.utoronto.ca/advisories/security-advisory-update-critical-microsoft-iis-and-asp-net-flaws/), [Black Kite](https://blackkite.com/blog/microsoft-iis-under-attack), [Brandefense](https://brandefense.io/security-news/nemesiis-iis2bleed-iis-code-execution/), [ThreatMon](https://threatmon.io/nemesiis-cve-2026-142748-iis2bleed-cve-2026-145705/); read for version 1.3.4: [Field Effect](https://fieldeffect.com/blog/iis-vulnerabilities-differences-mitigations), [Cyber Security Services](https://cybersecurityservices.com/insights/iis2bleed-cve-2026-145705/), [LazyAdmin](https://lazyadmin.nl/it/nemesiis-and-iis2bleed-how-to-check-and-secure-your-iis-servers/) (updated 2026-12-13) | Cross-checks of the preconditions, the workaround and the exploitation status (University of Toronto, Black Kite and ThreatMon: no exploitation of IIS2Bleed reported; Brandefense: "Unknown"; Symantec gives no status for it, and its IOCs all sit under NemesIIS campaign headings; Field Effect: the key chain "has not been confirmed in the wild"; Cyber Security Services: "Not as of December 9"; LazyAdmin: "Not yet"; none of the three publishes indicators); `machineKey` via `configSource` (Stingrai); the `cs-version` field is off by default (Stingrai); search for processes spawned by `w3wp.exe` (CSA) |

## ViewState forensics (step 6)

These sources describe forged ViewState in general (stolen or public keys), not IIS2Bleed in particular. They
set what event 1316 means and which markers a logged payload shows.

| Source | Used for |
|---|---|
| [Mandiant: KnowledgeDeliver ViewState deserialization](https://cloud.google.com/blog/topics/threat-intelligence/knowledgedeliver-viewstate-deserialization-vulnerability) (2026-05-25) | Event 1316 from `ASP.NET 4.0.30319.0`: "Viewstate was invalid" means integrity checks passed and deserialization was attempted; "failed integrity check" may be an attempt with a wrong key; payloads in the event decrypted with the server's keys; `cmd.exe /c`, `whoami`, `powershell.exe` and `icacls` as children of `w3wp.exe` |
| [Mandiant: Sitecore ViewState zero-day](https://cloud.google.com/blog/topics/threat-intelligence/viewstate-deserialization-zero-day-vulnerability) (2025-09-03) | Event 1316 "Event code: 4009" with the full payload in `PersistedState` (27,760 bytes, not truncated); the payload decrypted to an embedded .NET assembly; the first POST answered 302, later ones 200 |
| Huntress: [CentreStack CVE-2025-30406](https://www.huntress.com/blog/cve-2025-30406-critical-gladinet-centrestack-triofox-vulnerability-exploited-in-the-wild) (2025-04-14), [CVE-2025-11371](https://www.huntress.com/blog/gladinet-centrestack-triofox-local-file-inclusion-flaw) (2025-10-09) and [insecure cryptography](https://www.huntress.com/blog/active-exploitation-gladinet-centrestack-triofox-insecure-cryptography-vulnerability) (2025-12-10) | "Decoding the Base64 found in the event log will reveal the command attempted"; event 1316 carries the attacker's address; PowerShell started by `w3wp.exe` |
| [Unit 42: GoldMelody](https://unit42.paloaltonetworks.com/initial-access-broker-exploits-leaked-machine-keys/) (2025-07-08) | A .NET assembly loaded from the `__VIEWSTATE` parameter; ViewState failures logged as 1316; POST bodies are rarely logged; "Without proper telemetry, View State deserialization attacks are virtually invisible" |
| [Kudelski: persistent exploitation of ASP.NET components](https://kudelskisecurity.com/research/persistent-exploitation-of-asp-net-components-fuels-remote-code-execution-attacks) (2025-07-07) | Event 1316 with event code 4009; the `ActivitySurrogateSelector` gadget (seen in a PDB path of the loaded assembly) |
| [zeroed.tech: View State, the unpatchable IIS forever day](https://zeroed.tech/blog/viewstate-the-unpatchable-iis-forever-day-being-actively-exploited/) (single-author blog) | Base64-decode `PersistedState` to see the payload ("a call to CMD visible in the middle"); the `TextFormattingRunProperties` gadget. Corroboration only |
| Microsoft Learn: [WebEventCodes.AuditInvalidViewStateFailure](https://learn.microsoft.com/dotnet/api/system.web.management.webeventcodes.auditinvalidviewstatefailure), [WebViewStateFailureAuditEvent](https://learn.microsoft.com/dotnet/api/system.web.management.webviewstatefailureauditevent), [a sample 1316 event](https://learn.microsoft.com/archive/blogs/tess/a-case-of-invalid-viewstate) | 4009 = AuditInvalidViewStateFailure ("an attempt to tamper with view state or its reuse from another machine with a different key"); the event fields (Request path, User host address, Client IP, Port, User-Agent, PersistedState, Referer, Path) and detail code 50203 for a failed integrity check |

## Microsoft documentation (settings the script reads, and how IIS behaves)

| Source | Used for |
|---|---|
| [HTTP/2 on IIS](https://learn.microsoft.com/iis/get-started/whats-new-in-iis-10/http2-on-iis) | "HTTP/2 support is present in Windows 10 and Windows Server 2016"; "IIS currently supports HTTP/2 only over TLS" |
| [IIS binding reference](https://learn.microsoft.com/iis/configuration/system.applicationhost/sites/site/bindings/binding) | `sslFlags` values: 1 SNI, 2 central certificate store, 4 DisableHTTP2, 8 DisableOCSPStp, 16 DisableQUIC, 32 DisableTLS13, 64 DisableLegacyTLS |
| [Enabling HTTP/3 on Windows Server 2022](https://techcommunity.microsoft.com/blog/networkingblog/enabling-http3-support-on-windows-server-2022/2676880) | `EnableHttp3` (opt-in on Server 2022), `EnableAltSvc`, restart needed |
| [KB 4032720](https://learn.microsoft.com/troubleshoot/windows-server/windows-security/deploy-custom-cipher-suite-ordering) | `EnableHttp2Tls` 0 disables HTTP/2, 1 enables it; restart |
| [IIS custom log fields](https://learn.microsoft.com/iis/configuration/system.applicationhost/sites/site/logfile/customfields/) | Logging a request header (`Range`, `X-Forwarded-For`) as a custom field: the instructions in the README and the coverage rows. The script does not change IIS |
| [IIS `httpLogging`](https://learn.microsoft.com/iis/configuration/system.webserver/httplogging) (read for version 1.4.0) | `dontLog`: "Specifies whether HTTP logging is enabled for successful requests. A request is considered successful if its status code is less than 400" (default `false`); `selectiveLogging`: `LogAll` (default), `LogSuccessful` (status 100-399) or `LogError` (400-999); set in `applicationHost.config` or in a site's `web.config`. I2B-COV-018 reads the first, not `web.config` |
| [IIS site `logFile`](https://learn.microsoft.com/iis/configuration/system.applicationhost/sites/site/logfile/) (read for version 1.4.0) | `enabled` (default `true`), `logFormat` (`W3C` default; `IIS`, `NCSA`, `Custom`), `logTargetW3C` (`File` default, `ETW`, or both), `directory`; a site's `logFile` overrides `siteDefaults` (I2B-COV-018) |
| [IIS `log`](https://learn.microsoft.com/iis/configuration/system.applicationhost/log/) and [`centralW3CLogFile`](https://learn.microsoft.com/iis/configuration/system.applicationhost/log/centralw3clogfile) (read for version 1.4.0) | `centralLogFileMode`: `Site` (default), `CentralBinary` ("binary-based, unformatted") or `CentralW3C`; the central W3C log's `enabled` and `directory`. Binary central logging is a coverage gap (I2B-COV-018), and the central W3C folder is read with the site folders |
| [IIS registry keys (KB 954864)](https://learn.microsoft.com/troubleshoot/iis/use-registry-keys) | The IIS file cache under `InetInfo\Parameters`: `MaxCachedFileSize` (bytes, "The default value of this key is 256 KB"), `MaxCachedFileSizeInMB` ("the effective maximum cached file size is the sum of both values"), `DisableMemoryCache` ("When this registry key is set to a nonzero value, the file cache is disabled"). The 256 KB the researchers name is this default (I2B-EXP-005) |
| [When HTTP.sys does not cache (KB 817445)](https://learn.microsoft.com/troubleshoot/developer/webapps/iis/general/instances-httpsys-not-cache) | HTTP.sys does not cache a response to a request with a `Range` header and "does not try to send ranged responses" from its cache: a range reply is built by IIS and written to the IIS log, so the log rules do not miss it because of the kernel cache |
| [ASP.NET `healthMonitoring` element](https://learn.microsoft.com/previous-versions/dotnet/netframework-3.5/2fwh2ss9(v=vs.90)) (read for version 1.5.0) | The `enabled` attribute; the root `web.config` rule "Failure Audits Default" sends Failure Audits to `EventLogProvider` with `minInterval="00:01:00"`. Behind I2B-COV-019: a `web.config` that turns health monitoring off, or removes that rule (or clears all rules) without another event-log rule for audits, writes no event 1316; with the default rule, at most one a minute |
| [RFC 9110, section 14](https://www.rfc-editor.org/rfc/rfc9110.html#section-14) | The byte-range syntax the `Range` parser accepts (open-ended and suffix ranges, a list of ranges) and how a correct server answers it |

The crash dump locations are read from the server's own `CrashControl` key, not from a list in the script.

## Community repositories (corroboration only)

Read at README or rule level, or through defensive summaries of the code; nothing was cloned or run.

- [caveeroo/IIS2BLEED](https://github.com/caveeroo/IIS2BLEED): leak and key verification, no RCE; `WEB~1.CON` default; HTTP/2 only.
- [shamo0 scanner](https://github.com/shamo0/CVE-2026-145705-iis2bleed-Scanner): HTTP/2 only; sweeps the overshoot across a fixed list; default files `iisstart.png`, `logo.png`, `favicon.ico`, `robots.txt` (the burst check).
- [BLuef0x27 detection kit](https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit): `~1.CON` Sigma, 206/998 rule, a 30-second KQL and a 10-minute Splunk correlation; "Do not use the HTTP status to judge success".
- [ionsec/iis2bleed-detector](https://github.com/ionsec/iis2bleed-detector): Sigma staging rule (GET, `~` in the stem, 404 or 405, excluding 404.5), a 5-minute staging-to-ranges correlation, a bugcheck rule on event 1001, and Suricata rules (two open-ended ranges; multipart 206).
- [benyoungnz/nemesiis-iis2bleed-detection](https://github.com/benyoungnz/nemesiis-iis2bleed-detection): YARA for `~[0-9]{1,2}.con(fig)?` in IIS logs, an explicit `machineKey` in `web.config`, and a `MEMORY.DMP` header with bugcheck 0x3B (the dump-header check reads the same field). Its IP list belongs to NemesIIS.
- [hpguru123/iisbleed-detection](https://github.com/hpguru123/iisbleed-detection) (2026-12-09): Sigma, YARA-L and KQL for `w3wp.exe` starting shells, LOLBAS proxies, download, persistence, credential and recon tools. Corroborates the wider High list of `w3wp.exe` children in 1.2.0.
- [Ibonok/CVE-2026-145705-Poc](https://github.com/Ibonok/CVE-2026-145705-Poc) (2026-12-11; README only, read through the GitHub API with control characters stripped): rebuilt from iis2bleed.com; a `bytes=0-99` probe, two GETs of the vehicle, then `WEB~1.CON`, `WEB~2.CON` and `/web.config` twice each, then `Range: bytes=<size>-,<n>-`; it refuses vehicles under 4 KB because of the 0x3B crash. A test replays this sequence: the script reports it as I2B-LOG-001.
- PoC READMEs found through [sploitus.com](https://sploitus.com/?query=CVE-2026-145705) on 2026-12-13 and read
  through the GitHub API with control characters stripped (no code was opened):
  - [kasem545/IIS2Bleed-CVE-2026-145705](https://github.com/kasem545/IIS2Bleed-CVE-2026-145705) (2026-12-11):
    `GET /WEB~1.CON` twice, then `Range: bytes=184050-,256-` on `/css/style.css` over HTTP/2; vehicles of 4 to
    256 KB; a vehicle under 2 KB crashes the host with 0x3B. Its detection list adds a new query string on every
    vehicle request (`?i2b=<n>`) and an RST_STREAM right after the 206 (both under "Not used"), and a forged
    `__VIEWSTATE` POST followed by `cmd.exe` under `w3wp.exe` (I2B-PROC). Its KB numbers match MSRC.
  - [Khatim-Aly/IIS2Bleed-POC](https://github.com/Khatim-Aly/IIS2Bleed-POC) (2026-12-13): two GETs of the vehicle
    (`/assets/logo.png`, `/iisstart.png`), two `GET /WEB~1.CON`, then `Range: bytes=<size>-,<n>-`; default short
    names `WEB~1.CON,WEB~2.CON`; vehicles of 4 to 256 KB that answer `Accept-Ranges: bytes`; bugchecks 0x3B and
    0x12E; names `MACHIN~1.CON` among the short names to look for (I2B-LOG-003 matches it). Its lab table lists
    third-party addresses it scanned: they are not indicators and are not copied here.
  - [Hann1bl3L3ct3r/IIS2Bleed](https://github.com/Hann1bl3L3ct3r/IIS2Bleed) (2026-12-11): crawls up to 10 pages of
    the site for vehicles of 4 to 256 KB in the target's application pool, requests `WEB~1.CON`, `WEB~2.CON` and
    `/web.config` twice each, sends `Range: bytes={size}-,{N}-`, and by default adds a random query string to
    every vehicle request so the kernel URI cache does not answer it; then a forged `__VIEWSTATE` POST. It
    advises watching for `w3wp.exe` starting `cmd.exe`. A test checks that such a burst is still counted.
  - [seifallahhomrani1/CVE-2026-145705](https://github.com/seifallahhomrani1/CVE-2026-145705) (2026-12-12): after
    the leak, a forged ViewState POST, PrintSpoofer fetched with `certutil`, `icacls` granting `IIS_IUSRS`
    write access to `C:\inetpub\wwwroot`, and a SharPyShell web shell (`sharpyshell.aspx`, or a chosen name such
    as `app_debug.aspx`): children of `w3wp.exe` (I2B-PROC-001 to 003) and a new page (I2B-FILE-001).
  - [YOLOP0wn/iis2bleed-exploit](https://github.com/YOLOP0wn/iis2bleed-exploit) (2026-12-11): the README says only
    that the exploit must run through a local intercepting proxy. Nothing to detect on the server.
- [baric6/Hunt-IISBleed-NemesIIS](https://github.com/baric6/Hunt-IISBleed-NemesIIS) (2026-12-10; README read through the
  GitHub API on 2026-12-13): a read-only PowerShell hunt kit for both bugs; short-name 404s followed by 206 replies to
  the same client, the trigger `Range`, the wrapped `Content-Range` at a proxy and repeated 0x3B bugchecks, with
  Splunk, KQL, EQL and Sigma versions. Nothing beyond the rules here; its EQL matches only `~1` to `~3`.
- [Velociraptor `Windows.Detection.NemesIIS`](https://github.com/Velocidex/velociraptor-docs/pull/1380) (Matt Green,
  merged 2026-12-12; the artifact was read through the GitHub API for version 1.3.4): per log file and client, 8.3
  short-name requests and 206 replies (High when a config short name such as `WEB~1.CON`, `MACHIN~1.CON`,
  `CONNEC~1.CON` or `APPSET~1.CON` meets a 206, Medium for other short names); "The over-read itself is not logged";
  bugchecks 0x3B / 0x12E from System events 41, 1001 and 6008. The same checks as the script; a test now covers
  those short names. Its statement on event 1316 is in the table below.
- Yamato Security, read for version 1.4.0: the [Kumade](https://github.com/Yamato-Security/kumade) sigma-scan rules
  `iis2bleed_short_name_config` (`~\d+\.con(fig)?` in the stem), `iis2bleed_partial_content_noaccess` (206 with
  Win32 998) and `iis2bleed_staging_then_partial_content` (a 404 with Win32 0, not sub-status 5, then a 206 from the
  same client in the same IIS log scope within 5 minutes; 2026-12-12), the same pairing as I2B-LOG-001 / 002; and
  [WELA pull request #513](https://github.com/Yamato-Security/WELA/pull/513) (merged 2026-12-13), whose
  `iis-auditing` command checks that the fields those rules need are logged (`date`, `time`, `cs-uri-stem`,
  `sc-status`, `sc-substatus`, `sc-win32-status`, `c-ip`, `s-sitename`), reports central binary logging and
  advises "Use `selectiveLogging=LogAll` to retain both the 404 and 206". Corroborates I2B-COV-018.
- [Arkime pull request #4580](https://github.com/arkime/arkime/pull/4580) (2026-12-13, read for version 1.4.0; merged 2026-12-14):
  opt-in sample detections on captured traffic: a short name (low), a config short name (medium), open-ended
  ranges (medium), a multipart 206 (high), a probe then a 206 within 10 minutes (high) and a `Content-Range` whose
  end is below its start (high). Network only; the same pairing and the Talos rule.
- [SigmaHQ pull request #6769](https://github.com/SigmaHQ/sigma/pull/6769) "new: iis2bleed rule" (open, 2026-12-14;
  read for version 1.4.0): a 206 with Win32 998 and a custom `Range` field matching `bytes=\d+-\s?\d+-`. As written
  the regex allows no comma between the ranges, so it does not match the published trigger `bytes=184050-,256-`;
  the script's `Range` parser does not depend on it. Still open on 2026-12-18; the field it needs was added to the
  validators by [pySigma-validators-sigmaHQ #101](https://github.com/SigmaHQ/pySigma-validators-sigmaHQ/pull/101)
  (merged 2026-12-15).
- Yamato Security, read for version 1.5.0: the Hayabusa rule `App_1316_Low_ASPNET-ViewStateVerificationFailed`
  ([hayabusa-rules #1139](https://github.com/Yamato-Security/hayabusa-rules/pull/1139), merged 2026-12-13): event
  1316 with event code 4009, and "with the default health monitoring settings ASP.NET logs at most one of these
  events a minute" (corroborates I2B-COV-019); [WELA #524](https://github.com/Yamato-Security/WELA/pull/524) (merged
  2026-12-17), which turns on `Microsoft-IIS-Configuration/Operational` and saw events 29 and 50 when a handler was
  added (that log is off by default; not read by the script); and
  [iis-sigma-rules #1](https://github.com/Yamato-Security/iis-sigma-rules/pull/1) (merged 2026-12-18), which moves the
  Kumade and Juntei IIS rules into one repository without changing the IIS2Bleed logic.
- [Microsoft Sentinel hunting query `ViewStateForgeryWithStolenMachineKeys`](https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/MultipleDataSources/ViewStateForgeryWithStolenMachineKeys.yaml)
  ([Azure-Sentinel #15931](https://github.com/Azure/Azure-Sentinel/pull/15931), merged 2026-12-14; read for version
  1.5.0): per server and hour, event 1316 with a `w3wp.exe` shell or LOLBin child (High) or several 1316 failures
  alone (Medium). The same pairing as I2B-CHAIN-001 and the ViewState rules.
- [Ostorlab Asteroid #788](https://github.com/Ostorlab/agent_asteroid/pull/788) (merged 2026-12-15; its description
  read for version 1.5.0, not the code): a scanner check that downloads `/iisstart.png` or another static file of 8
  to 256 KiB twice, then sends one `Range: bytes=<size>-,<start>-` over HTTP/2, without a staging request, and
  reports only the wrapped `start-(start-2)/size` part. Context for the scanner note in IOCS.md.
- [dnobori/DN-IIS-CVE-Protector](https://github.com/dnobori/DN-IIS-CVE-Protector) (2026-12-18; README read for
  version 1.5.0): a third-party IIS filter that blocks multi-range requests over HTTP/2 and later and URLs with 8.3
  short names. Requests it blocks for this CVE are logged as 400 with sub-status 913 (the CLR filter also appends
  `IIS-CVE-Protector=CVE145705-<rule>` to `cs-uri-query`), and it writes Application events 2003 (blocked) and 2103
  (log only) under the source `IIS-CVE-Protector`. Noted in IOCS.md; not read by the script.
- [initconf/iis2bleed](https://github.com/initconf/iis2bleed): Zeek package; short-name requests and the `HTTP_non_positive_content_range` weird on 206 replies.
- [soufianetahiri lab notes](https://github.com/soufianetahiri/iis2bleed-nemesiis-iocs) (HoneyLabs' lab, a disposable unpatched Server 2022): the trigger Range regex; "malformed range replies were logged as 200, not 206"; "response body larger than the requested file"; `Content-Range: bytes 0-18446744073709551614/`; event 1316 "expected, not tested".

## Where sources disagree

| Topic | What differs | What the script does |
|---|---|---|
| Severity | Microsoft 7.5, information disclosure only. The researchers 9.8 for the full chain on IIS with an explicit key. | Reports the patch level as exposure, and the leakable keys separately |
| Server 2016, Windows 11 23H2 | No MSRC row. Truesec: cannot be cleared. Equixly: every HTTP.sys build examined was vulnerable. Indusface lists 23H2 as affected. | Medium exposure: no fix listed, turn off HTTP/2 and HTTP/3 |
| Public PoC | Kudelski, Orca, CSA (2026-12-09): none; the researchers' exploit is private. Truesec, PenTestIT, HoneyLabs: third-party PoCs from 2026-12-08 leak `web.config` and keys. HoneyLabs says two 2026-12-11 exploits reach code execution; the kasem545 and Hann1bl3L3ct3r READMEs of that day describe it (not run). | Treats the leak as public |
| Exploitation in the wild | **Settled on 2026-12-16:** Microsoft has "reliable evidence of exploitation" (MSRC revision 1.1) and CISA added the CVE to KEV the same day. Inside MSRC the record still disagrees with itself: the threat flags say "Exploited: No" (API and CVRF, 2026-12-18), and CISA's SSVC still says "none". Neither publishes indicators; Lupovis, CISA's hunting rule and HoneyLabs do (above). None of them shows a stolen `machineKey`: in operator A's records, 11 servers leaked `web.config` text and 2 a connection string (Lupovis). Before 2026-12-16: Microsoft, Talos, HoneyLabs, Blumira, Binary Defense, CERT-EU, FortiGuard, CISA (SSVC "none"), Indusface ("no exploitation of CVE-2026-145705 on AppTrana-protected sites"): not seen. MyCERT's advisory MA-1518.122026 appears in search results as "Active Exploitation of Critical Microsoft IIS Vulnerabilities: NemesIIS (CVE-2026-142748) and IIS2Bleed (CVE-2026-145705)"; its page returned 403 on 2026-12-13, and no other source reports exploitation of IIS2Bleed (Blumira's title says otherwise; the activity was NemesIIS, and HoneyLabs and Sonatype (2026-12-10) repeat it as IIS2Bleed). ASD's ACSC alert "Further critical vulnerabilities in Microsoft web applications" (2026-12-11, read only through iTWire's report; the page returned 403 on 2026-12-12) covers "any application that serves HTTP/2 or HTTP/3 through http.sys" and does not report exploitation of IIS2Bleed. Previdian: 74 probes from 8 addresses on 2026-12-10 and 11, none on 2026-12-12 or 13, no successful leak shown; its CVE page labels the CVE exploited and cites a Unit 42 "KEV confirmation" that CISA's catalog does not reflect. SOCRadar (unread, 403): an IR team saw code execution it links to the chain. Health-ISAC (2026-12-11) relays "a member report of active exploitation of CVE-2026-145705" while noting that public reporting has documented none; Etherscan (2026-12-14) found "instances of exploitation on some of our servers" in the context of both bugs, without naming the one used. Neither gives technical detail. Unit 42's NemesIIS page (read 2026-12-14) reports no IIS2Bleed exploitation. | No compromise claims from exposure; log patterns are exploitation attempts. Since 1.5.0 the patch rows for an unfixed server say that the CVE is exploited (MSRC revision 1.1, KEV) |
| CVSS 9.8 | Press quotes the researchers at 9.8 for the chain; iis2bleed.com itself shows Microsoft's 7.5. | Unchanged: patch level as exposure, keys separately |
| Bugcheck 0x12E | iis2bleed.com: a fragment-cache application crashed with 0x12E. Phoenix Security: that path was not demonstrated. | Both codes stay Medium / Low |
| December 10 out-of-band update | CERT-EU and others tie it to CVE-2026-105519 only; iTnews, Precursor, Zest and the University of Toronto call it cumulative, carrying the December fixes. Settled by MSRC on 2026-12-12: the FAQ of CVE-2026-105519 (revision 2.1) says the cumulative out-of-band update "provides both sets of fixes". It also has a KB for Server 2016 (KB5143581), for which MSRC lists no IIS2Bleed row. | Builds at or above the IIS2Bleed fix pass; Server 2016 stays "no fix listed" |
| Same title, other CVE | CVE-2026-122658 shipped the same day with the same title ("HTTP.sys Information Disclosure") and the same fixed builds, but is a local race condition. | Not covered; the fix check is the same build |
| http.sys file version | PenTestIT: the driver's file version does not follow the OS build (26100.9974 ships http.sys 10.0.26100.7705). | The script compares the OS build and revision (UBR), never the file version |
| Memory read | Orca: "adjacent kernel memory". Equixly, iis2bleed.com: the user-mode file cache in w3wp.exe. Microsoft: "heap memory from a privileged process". | Follows the researchers |
| Correlation window | Elastic ±30 s (a 404 before or after each 206), BLuef0x27 30 s (KQL) or 10 minutes (Splunk), ionsec and PenTestIT 5 minutes, HoneyLabs about 10 minutes | Two rules, reply after the staging request, same client and site: I2B-LOG-001 within 30 s (High), I2B-LOG-002 within 10 minutes (High only with evidence on the reply). Confidence High only within 30 s and with evidence on the reply beyond its status. A reply logged at most 2 s before the staging request (log order flipped by completion time) is I2B-LOG-006, Medium |
| Client identity behind a proxy | Elastic and the community kits correlate on the logged client address. None documents how to treat `X-Forwarded-For`. | `c-ip` is kept; the header is read only from a proxy listed in `-TrustedProxy` (right to left). A shared private `c-ip` lowers the confidence instead of being trusted |
| Same site | No source pairs requests across sites; the researchers' chain runs against one site. HTTP.sys keeps one cache for all sites. | Pairs only within one site; each half is still reported alone |
| Range shape of an attempt | Elastic's hunt, ET Open 2072942 and Lupovis' regex of 2026-12-10: two ranges, the last one open-ended (`bytes=N-,M-`). Lupovis 2026-12-17: operator B sent a closed range and a range past the end of the file (`bytes=0-15, 999999999-`), which those rules miss, and its rule is any multi-range request with a range starting at or past the end of the file. | Both: the trigger shape is I2B-LOG-005; a range starting at or past the end of the file on disk is I2B-LOG-008 (Medium, Info when logged as HTTP/1.x) |
| HTTP/1.x replies | Microsoft and the researchers: the over-read is in the HTTP/2 and HTTP/3 code. Lupovis' scanner lookalike is HTTP/1.1. | A reply logged as `HTTP/1.x` lowers a pair to Medium / Low and a trigger `Range` to Medium |
| How the over-read reply is logged | Elastic and the BLuef0x27 kit: 206 with Win32 998. The researchers mention only Win32 0 on the 404. One community lab logged malformed range replies as 200. No source documents `sc-bytes`, `time-taken` or HTTPERR for it. | Correlates on 206 only; 998 raises confidence; a lone 998 reply (206 or 200) is one condition of I2B-LOG-004 (Medium); `sc-bytes` above what the file and its ranges can give is inferred from "as long as the whole file" |
| Meaning of 1316 "Viewstate was invalid" | Mandiant: the key matched and the payload was deserialized. Elastic: also logged for ViewState under an old key. The Velociraptor NemesIIS artifact: "A forged ViewState with the correct leaked key does NOT log this", while Mandiant and Huntress found payloads in 1316 events from real attacks. | Medium; High only when the logged payload shows code-execution markers. No 1316 is never read as "no forged ViewState" (README, Limitations) |
| Per-binding disable | Kudelski: `sslFlags` 4 / 16 cover only changed bindings. Stingrai: `netsh http` `disablehttp2` / `disablequic`. All others: only the registry change stops both the over-read and the crash. | Bindings are context; only the three registry values at DWORD 0 count as the workaround |
| HTTP/3 default | Kudelski: off on Server 2022 unless `EnableHttp3` = 1. Stingrai: "may be on by default on later versions". | A missing value is not treated as off |
| Largest cached file | The researchers: files up to 256 KB are cached and used as vehicles. Microsoft (KB 954864): 256 KB is the default of `MaxCachedFileSize`, which a server can raise. | The limit is read from the server (I2B-EXP-005) and never set below 256 KB |
| Hunting window | Kudelski: from 2026-12-08, optionally 2026-11-21. Stingrai: keep logs from 2026-11-01. | Default `-Since` 2026-11-21 |

## Not used, or not read

- **Feature-flag override (PenTestIT), partly used since 1.2.0:** the fix runs only when `Feature_348054843` is
  on, and no Microsoft page gives the override path. An override that names `348054843` or `65368475` under
  `FeatureManagement\Overrides` is reported (I2B-PATCH-003). The default and the real override key are still
  unconfirmed (PenTestIT, updated 2026-12-11; the Outpost24 post on what the advisories leave out returned 403),
  so no override found is never read as "the fix is active".
- **A 200 with Win32 998 as the reply of a pair:** HoneyLabs and the soufianetahiri lab notes (one lab) logged
  malformed range replies as 200. One source: it stays a condition of I2B-LOG-004 and is not paired.
- **Command lines that name machine keys** (`machinekey|validationkey|decryptionkey|viewstate`; Elastic's NemesIIS
  hunt and the Salehswt/Hunt-NemesIISBleedPass kit): such children of `w3wp.exe` are already reported; not used to
  raise the severity.
- **Indicators in community kits:** the benyoungnz IOC list (two `.aspx` SHA-256 hashes, an AES key, 75 addresses
  seen 2026-12-09 to 11) and the IPs in Symantec's and Blumira's posts come from NemesIIS intrusions.
- **SOCRadar's claim** that an incident response team saw code execution it links to the IIS2Bleed chain: the
  page returned 403 and no other source repeats it. Symantec's "mass scanning and exploit attempts in the wild"
  is not tied to a CVE. Neither changes the exploitation status.
- **User agents of public tools, used since 1.5.0:** PenTestIT named `iis2bleed-poc/1.0`, `iis2bleed-audit/2.0` and
  `python-httpx` from a summary of the code. Lupovis (2026-12-17) now lists `iis2bleed-audit/2.0` first-hand, and
  CISA's rule matches `iis2bleed`, so a user agent that names the bug is checked (I2B-IOC-001). `python-httpx` is
  too common and is still not used.
- **Cache-busting query strings** (`?i2b=<n>` in the kasem545 README, a random query string in Hann1bl3L3ct3r):
  each name is one tool's choice. Trust rule 3: not checked. The burst condition of I2B-LOG-004 groups by
  `cs-uri-stem`, so a changing query string does not hide a burst.
- **An HTTP/2 RST_STREAM right after the 206** (the kasem545 README's detection list): one community source, no
  vendor rule names it, and it shows only on the wire, not in IIS logs or on the server.
- **PoC claims that do not fit the published bug:** TheCyberGeek/iis2bleed-research is described on sploitus as
  "HTTP/2 request smuggling" with ViewState; seifallahhomrani1 says its tool works on Server 2012 R2, whose IIS
  8.5 has no HTTP/2. Neither is used.
- **Packet Storm files 246535, 247567 and 246895** ("Microsoft HTTP.sys Information Disclosure", "Microsoft
  Windows HTTP.sys Information Disclosure", "Microsoft IIS / ASP.NET CVE Auditor"): sploitus links only to the
  code. Not opened (trust rule 4).
- **HTTPERR logs:** no source documents an `s-reason` value for IIS2Bleed. One community triage script raises
  Medium on more than 50 malformed-request reasons, which its own comment presents as an assumption. Not parsed.
- **A 401 as a staging request:** iis2bleed.com says IIS caches protected files before it rejects an anonymous
  request, but an authentication challenge is ordinary traffic, so 401 responses are not correlated.
- **Key names in a `w3wp.exe` child's command line** (Elastic's NemesIIS hunt): one vendor, and such children
  are already reported. Not used to raise the severity.
- **Microsoft's Defender guidance of 2026-12-11** (["Critical ASP.NET and IIS vulnerabilities: Exploitation,
  mitigation, and Microsoft guidance"](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/),
  read for version 1.3.4): it covers CVE-2026-142748 and CVE-2026-105519 and
  does not mention CVE-2026-145705. Its Defender Antivirus detections `Exploit:Win32/IISMemLeak.BT` and
  `Exploit:Script/IISLeak.A` are tied to CVE-2026-105519, not to IIS2Bleed, despite the names.
- **"126 attempts from 16 IPs"**: a search summary attributes this count to Previdian through The Hacker News (403),
  without saying which bug it covers. Previdian's own chart shows 74 attempts from 8 addresses, and the figure was
  not found on any page that could be read.
- **Security 4663 on `web.config`** (Microsoft Threat Intelligence, 2025-02-06): needs an audit rule set up
  before the attack. Not checked.
- **Application 1309, ETW `Microsoft-Windows-HttpService`:** no source ties them to IIS2Bleed.
- **Honeypot source addresses:** Previdian keeps its 10 addresses behind a paid tier; HoneyLabs published one
  (`58.151.88.135`, checked as I2B-IOC-002). Armis was only seen in a search summary, and its report on the
  ServiceNow community returned 403 on 2026-12-13 and 2026-12-18.
- **Aviatrix** (2026-12-09): gives December 9 as the patch date and lists Windows 11 23H2 as affected; both
  conflict with MSRC. Not used. **SecurityWeek** (2026-12-11) only repeats "IIS2Bleed has not been exploited".
- **realarna/checkmk-iis-cve** (2026-12-13): a Checkmk patch check that also reads the http.sys file version, which
  does not follow the OS build (PenTestIT). Patch data comes from MSRC only (trust rule 1).
- **`/trace.axd` probing with ASP.NET event 3005** (Ben Young's blog, 2026-12-11, a NemesIIS compromise): called
  "IIS2Bleed activity", but its 3005 sample carries the author's own NemesIIS fingerprint and its counts mix the
  two bugs. Not used.
- **The CERT-FR Unicode-quote regex** (`%E2%80%9C`, `%EF%BC%82`, `%E2%80%A8`): NemesIIS / CVE-2026-105519 traffic,
  not IIS2Bleed. See Valystrum NemesIIS Hunt.
- **GreyNoise tags for CVE-2026-145705:** search results say they were created on 2026-12-11; GreyNoise refused
  every automated fetch (403), and an online IP list could not be used offline anyway.
- **Qualys QIDs 92522 and 92524** (named by Kudelski): no Qualys page confirms them; Qualys itself names none for
  IIS2Bleed. **Server 2025 hotpatch KB5143439** (named by the axoncs/IIS2heal script): not in MSRC's data for
  CVE-2026-145705 or CVE-2026-105519 (trust rule 1).
- **"Second request within 10 seconds"** (`frequentHitThreshold` 2, `frequentHitTimePeriod` 10 s in IIS
  `serverRuntime`): Microsoft ties these defaults to the `IsFrequentlyHit` API, not to the file cache, so the
  script does not time the two staging requests.
- **fleet-filter "lab run"** (17-of-12/fleet-filter): a Python emulation of IIS in a container, not real IIS;
  not used as log evidence.
- **dexteon/cve-2026-145705-iis2bleed-poc** (2026-12-13): a Python simulation of the bug on Linux, which its README
  says was written by a local LLM; not real HTTP.sys. Not used as log evidence.
- **hashgraph-online/cve-2026-145705-iis2bleed-machinekey-leak** (2026-12-14): defensive notes that repeat
  Etherscan's disclosure and promote a product. Nothing new.
- **httpLogging in a site's own `web.config`:** Microsoft allows it, but the script reads only
  `applicationHost.config` (server level and `<location>` sections) for I2B-COV-018, so such a setting is missed.
- **NemesIIS indicators shown next to IIS2Bleed** (Blumira, benyoung.blog, the benyoungnz IP list and its
  post-patch list and `X-Trace-Id` rule of 2026-12-12): they belong to CVE-2026-142748. So do the other servers and
  host artefacts of Lupovis' operator A (2026-12-17; listed in IOCS.md, not checked).
- **Out-of-band KB5143899 and KB5143901** (Windows 11, 2026-12-11; builds 26100/26200.10253 and 28000.3784): not
  in MSRC's data for CVE-2026-145705 or CVE-2026-105519 on 2026-12-18, so not listed (trust rule 1). Their
  revisions are above the fix (10185 and 3779), so a computer with them passes anyway.
- **Tool hashes** (Lupovis, 2026-12-17): files on the attackers' servers, not on victims. Listed in IOCS.md for
  threat-intelligence matching; the script does not hash files.
- **A per-client count of 416 replies** (thrunterdaily ES|QL, 2026-12-17: 10 or more 416 or 200 or more ranged
  replies): one source, untested. **`.cfg` short names** (IRTEX rules, xqtrai/irtex, 2026-12-13): one community
  source; the short-name pattern of I2B-LOG-003 already matches any extension.
- **Artemis** (2026-12-18): about 52,500 short-name requests, two `WEB~1.CON` 404s and repeated 206 replies on
  2026-12-09, no leak confirmed. One source, and the script already reports that shape (I2B-LOG-001 to 003).
- **Azure App Service** (2026-12-18): says the platform is patched and running apps should be restarted, but
  describes the CVE as a Forms authentication and URL authorization bug, which is CVE-2026-105519. It conflicts with
  MSRC; not used. **University of Toronto** (2026-12-17): lists IIS Express in Visual Studio as affected without
  naming the CVE; MSRC lists Visual Studio only under CVE-2026-105519 (revision 2.2). Not used.
- **Aviatrix** (2026-12-18): its "financial services" victims come from Lupovis, and it cites an Etherscan report
  title that does not match Etherscan's page. Not used.
- **Exchange's `Reset-ExchangeAspNetKeys.ps1`** ([Exchange Team](https://techcommunity.microsoft.com/blog/exchange/resetting-asp-net-keys-on-exchange-servers/4581608),
  2026-12-15): rotates Exchange's ASP.NET keys and names no CVE. Exchange keeps `AutoGenerate` keys outside
  `web.config` by default, which the script does not read (README, Limitations).
- **Lure repositories** (adilalperenciftci/nemesiis-census, 2026-12-17): three malicious repositories posing as
  NemesIIS tools, with a local admin account `sysadm`, `C:\Windows\Temp\setup.log` and firewall rules named `RDP`
  and `SSH`. They target people who download exploit code, not IIS servers. Not used.
- **Could not be read on 2026-12-11:** BleepingComputer and The Hacker News (HTTP 403), Cloudflare Radar (403),
  GreyNoise (403), SOCRadar (403), the Indusface WAF documentation (406), ACSC advisory 2020-006 (403), SANS ISC
  (bot check; read on 2026-12-13), security.com (connection reset; read on 2026-12-13), lovguiden.dk (429), the MSRC
  HTML page (JavaScript only; the API was read), the Hann1bl3L3ct3r repository (refused; its README was read through
  the GitHub API on 2026-12-13), MyCERT (not found or not fetched; found on 2026-12-13, see below; CIRCL TR-106 was
  read on 2026-12-12). The BleepingComputer article's claims (credits, request
  counts, what leaks, other HTTP.sys applications, tested builds) were checked against iis2bleed.com instead.
- **Could not be read on 2026-12-12:** the ACSC alert "Further critical vulnerabilities in Microsoft web
  applications" and Rapid7's entry on vulners.com (HTTP 403), the FortiGuard signature pages (bot check), and
  Broadcom's Symantec protection bulletin for IIS2Bleed (rendered by JavaScript, empty to a fetch).
- **Could not be read on 2026-12-13** (HTTP 403): MyCERT advisory MA-1518.122026, The Hacker News article "Hackers
  Begin Probing Microsoft IIS2Bleed Flaw as NemesIIS Attacks Hit Over 3,200 Servers", the Armis report on the
  ServiceNow community, and SOCRadar again.
- **Could not be read on 2026-12-14:** NCSC-NL advisory NCSC-2026-0550 [1.00] [H/H] (2026-12-09; advisories.ncsc.nl
  returned a redirect stub or 404). Its High/High rating is taken from Health-ISAC's alert and a
  [defconlevel.com mirror](https://www.defconlevel.com/alert/2026-12-09-ncsc-2026-0550-1-00-h-h-vulnerabilities-fixed-in-microsoft-net-framework-and-windows-http-sys).

- **Could not be read on 2026-12-18:** BleepingComputer ("now exploited in attacks"), SecurityWeek, The Hacker News,
  the Armis report on the ServiceNow community, SOCRadar's IIS2Bleed post (cited by CISA) and its IOC reports, Cloudflare
  Radar and CCB Belgium (HTTP 403); spectrum.security (429); Siemens SSA-476645 (access denied); the Siemens HTML
  advisories (connection reset; SSA-135195 was read as CSAF). GreyNoise tags and Brazil's CTIR alert 120/2026 were
  only seen in search summaries.

## Limits you should know about

- No exploit was run. The log patterns come from the sources above and were not reproduced on a lab server.
- How IIS logs the over-read reply (206, Win32 998) comes from Elastic and one lab that disagrees; the
  `sc-bytes` check is an inference from the researchers' description.
- A clean report is not proof that no key leaked. See the Limitations section of the [README](../README.md).
- Some thresholds are design choices, not sourced facts, and are named as such in the code: 4 KB plus 256
  bytes per part of slack over the expected body; at most 64 parts and 512 characters in a `Range` value;
  Low confidence for one I2B-LOG-004 condition and Moderate for two or more; the 50 000-entry identity cache,
  500 000 analysed lines and 250 paired clients; the larger reading of Microsoft's ambiguous sentence on
  `MaxCachedFileSize` (it only widens the file-cache limit). None of them raises a finding on its own.
- The chain rows (I2B-CHAIN-001) are ordered in time only. Event 1316 and process events carry no request ID,
  so a link to a log pair is an overlap, not proof of cause.

## Report a wrong or missing detection

Open an issue with the *New indicator* template and link the source and its date. Corrections to this page
are welcome.
