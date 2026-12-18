# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.5.0] - 2026-12-18

CVE-2026-145705 is now exploited in the wild: Microsoft has "reliable evidence of exploitation" (MSRC revision
1.1, 2026-12-16) and CISA added it to the KEV catalog the same day. This release adds the first published
indicators and the new request shapes behind them.

### Added
- Published indicators, from first-hand lists only (Lupovis 2026-12-14 and 2026-12-17, CISA's IIS2Bleed hunting
  rule of 2026-12-16, HoneyLabs' sighting of 2026-12-13):
  - I2B-IOC-001: a user agent that names the bug, such as `iis2bleed-audit/2.0` (Lupovis: every request of
    operator A's tool; CISA). Medium, High confidence.
  - I2B-IOC-002: requests from `172.86.118.64`, `58.151.88.135`, `180.71.194.241` or `85.155.15.3`, in `c-ip`, in
    the client resolved through `-TrustedProxy` or in any `X-Forwarded-For` entry. Medium, Moderate or Low
    confidence per address. These are rented servers: a hit means "look closer".
  - I2B-IOC-003: operator B's query parameter `i<task>=<step>_<Unix time>` (Lupovis). Medium, Low confidence.
  - I2B-IOC-004: gsocket (`gs-netcat`) in running processes or Sysmon (High, named by CISA and Lupovis), and
    `C:\Users\Public\pwsh.exe` or `C:\ProgramData\b.bat` on disk (Medium, CISA).
- I2B-LOG-008: a `Range` with more than one range in which a range starts at or past the end of the file on disk,
  such as operator B's `bytes=0-15, 999999999-`, which rules on two open-ended ranges miss (Lupovis' rule). Medium
  over HTTP/2 or HTTP/3, Info when logged as HTTP/1.x (the scanner lookalike).
- I2B-LOG-004 lists a 206 for the default IIS start image (`/iisstart.png`, `/_IISSTART.png`) as a condition: the
  first file public tools and operator A try, and browsers do not ask for parts of it.
- I2B-COV-019 (coverage gap, exit code 3): a `web.config` or framework root `web.config` whose `healthMonitoring`
  is turned off, or that removes the default "Failure Audits Default" rule (or clears all rules) without another
  event-log rule for audits, so ASP.NET writes no event 1316. Source: Microsoft's `healthMonitoring` documentation;
  the default rule writes at most one such event a minute, which Yamato Security's Hayabusa rule also states.
- The chain (I2B-CHAIN-001) now starts from I2B-LOG-008, I2B-IOC-001 and I2B-IOC-002 as well.
- Tests for every new rule, the HoneyLabs sequence of 2026-12-13 (with and without the `Range` field) and operator
  A's requests.

### Changed
- The patch rows for a server below the fix, or with no fix listed, now say the CVE is exploited in the wild
  (MSRC revision 1.1, CISA KEV).
- I2B-EXP-001 names the ports in an attacker's target list (443, 80, 8443, 8080 and 5985, the WinRM port that
  HTTP.sys also serves).
- README: the Exploited row says yes (MSRC revision 1.1, KEV), with Lupovis' and HoneyLabs' observations; the
  steps table, the limitations and the source list cover the new rules and indicators. Siemens SSA-135195 added.
- docs/IOCS.md: a new section on the published indicators, with what is published but not checked (operator A's
  NemesIIS servers and host artefacts, operator B's task server, tool hashes, network traits, the internal crew's
  file names); notes on the internal crew's request order, CISA's staging names, Ostorlab's scanner and the
  DN-IIS-CVE-Protector filter; operator B's shape in the network table; Arkime's merged rules; event 1316 and
  health monitoring.
- docs/SOURCES.md: last verified 2026-12-18. MSRC (CVRF document revision 4292; the threat flags still say
  "Exploited: No"), the KEV catalog 2026.12.17, CVE-2026-105519 revision 2.2 and the stale SSVC assessment. New:
  Lupovis (2026-12-14, 2026-12-17), CISA's hunting rule, HoneyLabs' new entries and CVE page, NCSC-NL 1.0.1,
  watchTowr, Etherscan's update, Previdian's new figures, Siemens SSA-774070 V1.2 and SSA-135195, Microsoft's
  `healthMonitoring` documentation, Splunk's merged rule, Hayabusa, WELA and iis-sigma-rules, Microsoft Sentinel's
  ViewState query, Ostorlab and DN-IIS-CVE-Protector. Trust rule 3 now names the indicator lists. Items not used
  and pages that could not be read on 2026-12-18 are listed.

## [1.4.0] - 2026-12-14

### Added
- I2B-COV-018 (coverage gap, exit code 3): IIS logging settings in `applicationHost.config` that keep the staging
  404 or the 206 reply out of the log files the script reads. It reports `httpLogging` `dontLog="true"` (no reply
  below 400 is logged) and `selectiveLogging` `LogSuccessful` or `LogError`, at server level or in a `<location>`
  section; per site (a site's setting overrides `siteDefaults`) logging turned off, a format other than W3C, and a
  W3C log sent to ETW only; and central binary logging or central W3C logging turned off. Sources: Microsoft's
  documentation of `httpLogging`, `logFile` and `log`; Yamato Security's WELA gives the same advice. The script
  does not change IIS.
- The central W3C log folder (`centralW3CLogFile`) is now read along with the site log folders.
- Tests for each setting, for a site that overrides `siteDefaults`, and for the default configuration (no gap).

### Changed
- README and docs/IOCS.md: Health-ISAC relays a member's report of exploitation of CVE-2026-145705 (2026-12-11),
  and Etherscan reports exploitation of some of its servers in the context of NemesIIS and IIS2Bleed
  (2026-12-14). Neither gives technical detail or indicators, and Microsoft and CISA KEV still do not list the CVE
  as exploited. The README's logging advice now covers the settings behind I2B-COV-018.
- docs/SOURCES.md: rechecked on 2026-12-14 (MSRC, CISA KEV, the SSVC assessment, Elastic, ET Open and the Splunk
  pull request unchanged). New: Health-ISAC, Etherscan, Microsoft's logging documentation, Yamato Security's
  Kumade rules and WELA, Arkime's sample detections and the open SigmaHQ pull request (its `Range` regex allows
  no comma, so it misses the published trigger). NCSC-NL's advisory could not be read; two community repositories
  are listed as not used.

## [1.3.4] - 2026-12-13

### Added
- A test that replays Splunk's generated IIS2Bleed dataset (splunk/attack_data, 2026-12-10): staging requests
  followed by 200 replies over HTTP/1.1 and no 206. The script reports it as staging only (I2B-LOG-003, Medium),
  not as a pair.
- `CONNEC~1.CON`, `APPSET~1.CON` and `MACHIN~1.CON` in the protected short-name tests (named by the Velociraptor
  NemesIIS artifact and a public PoC README). The script already matched them.

### Changed
- docs/IOCS.md: Akamai Rapid Rule 3000994 is now confirmed by Akamai's own post (2026-12-11) and listed by its
  full name. New in the network table: Trend Micro Deep Security rule 1012870 for CVE-2026-145705 (rule update
  26-094, 2026-12-10). Notes on Splunk's dataset and its cache-busting query strings.
- docs/SOURCES.md: rechecked later on 2026-12-13 (MSRC, CISA KEV and Previdian unchanged). New: Akamai, Trend
  Micro, Splunk's dataset (it shows no over-read, which is why the 200-then-500 branch of its draft rule stays
  unused), the Velociraptor artifact, three cross-checks and the ACSC alert's scope. Microsoft's Defender guidance
  of 2026-12-11 does not cover CVE-2026-145705; its `IISMemLeak` and `IISLeak` detections belong to
  CVE-2026-105519. The Velociraptor artifact's statement on event 1316 is added to that disagreement.

## [1.3.3] - 2026-12-13

### Changed
- docs/SOURCES.md: every source rechecked on 2026-12-13. "Last verified" is now 2026-12-13: MSRC still lists
  CVE-2026-145705 at revision 1 ("Exploited: No") with the same affected products and fixed builds, CISA KEV is
  still catalog 2026.12.11 without it, and CISA's SSVC assessment is unchanged. MSRC's FAQ for CVE-2026-105519
  (revision 2.1) now says the cumulative out-of-band update "provides both sets of fixes", which settles that
  disagreement. New: Siemens SSA-774070 (Siemens products affected through Windows), the SANS ISC diary, five
  cross-checks and the baric6 hunt kit. MyCERT's advisory, whose title in search results claims active exploitation
  of IIS2Bleed, is listed as unverified (HTTP 403). Updated: the HoneyLabs and Previdian figures, and the lists of
  sources not used or not readable.
- docs/IOCS.md and README: the recheck date, the MSRC FAQ on the out-of-band update, and a note that products
  installed on an affected Windows (Siemens SSA-774070) are exposed through it. No change to the checks.

## [1.3.2] - 2026-12-13

### Added
- A test checks that the burst condition of I2B-LOG-004 still counts four partial responses for one file when
  every request carries its own query string, as public tools do to keep the kernel URI cache from answering.

### Changed
- docs/SOURCES.md: five PoC READMEs found through sploitus.com (kasem545, Khatim-Aly, Hann1bl3L3ct3r,
  seifallahhomrani1, YOLOP0wn) added to the community list, as corroboration only. They confirm the trigger
  `Range`, the `WEB~1.CON` / `WEB~2.CON` staging requests, vehicles of 4 to 256 KB and the `w3wp.exe` children
  after a forged ViewState, and name no user agents. Added to "Not used": cache-busting query names such as
  `?i2b=<n>` (one tool each, trust rule 3), an RST_STREAM after the 206 (one community source, network only), two
  PoC claims that do not fit the bug, and three Packet Storm files that are code only.
- docs/IOCS.md: a note that the burst condition ignores `cs-uri-query`, and the new READMEs as sources of the
  burst condition. No change to the checks.

## [1.3.1] - 2026-12-12

### Changed
- docs/SOURCES.md: "Last verified" moved to 2026-12-12 (version 1.3.0, CISA KEV feed rechecked), FortiGuard and
  CISA added to the sources that have not seen exploitation. README: the source date range, the test summary in the
  repository layout, and Microsoft KB 954864 in the source list. No change to the checks.

## [1.3.0] - 2026-12-12

### Added
- I2B-EXP-005: the IIS file cache settings (`MaxCachedFileSize`, `MaxCachedFileSizeInMB`, `DisableMemoryCache`
  under `InetInfo\Parameters`, Microsoft KB 954864). The 256 KB the researchers name is the default of this
  cache. When a server raises it, step 3 (the leak routes) and step 4 (the vehicle-size limit of the burst
  condition in I2B-LOG-004) use the larger value; a lower value is ignored, so the limit is never below 256 KB.
  `DisableMemoryCache` is reported but changes no conclusion: no source has tested IIS2Bleed with it.
- A test replays the request sequence published in a public PoC README (a `bytes=0-99` probe, two GETs of the
  vehicle, `WEB~1.CON`, `WEB~2.CON` and `/web.config` twice each, then the trigger `Range`) and expects
  I2B-LOG-001, with and without the `Range` field logged.

### Changed
- docs/IOCS.md: FortiGuard IPS signatures 63842 and 64189 (exploit attempts against IIS2Bleed and NemesIIS), and a
  note on vulnerability scanners: Tenable's six plugins are local patch checks, its direct check is still in
  development, and Qualys has no IIS2Bleed QID of its own. The out-of-band hotpatches KB5143588 and KB5143587 are
  above the hotpatch thresholds (MSRC).
- docs/SOURCES.md and README: rechecked on 2026-12-12 (MSRC still revision 1, "Exploited: No"; CISA's SSVC
  assessment says Exploitation "none"); new sources (FortiGuard, Tenable, Qualys, Microsoft KB 954864 and KB 817445,
  mnemonic, haxset, safeguard.sh, OpenCVE, the Ibonok PoC README); what was not used and why (unconfirmed Qualys
  QIDs, a hotpatch KB missing from MSRC, the `frequentHitThreshold` defaults, an emulated lab run).
- The bug report template asks for the version shown in the output instead of a fixed example.

## [1.2.1] - 2026-12-12

### Changed
- README limitations: `AutoGenerate` machineKeys are not read (they live in the registry, not in a file, and no
  source shows IIS2Bleed leaking them), and behind a load balancer the script must run on every backend node.
  No change to the checks.

## [1.2.0] - 2026-12-12

### Added
- I2B-PATCH-003: a value or subkey named after the fix's feature flag (`348054843`, or `65368475` from the
  descriptor; PenTestIT patch diff) under `FeatureManagement\Overrides`. Medium exposure with Low confidence
  when the fix is installed, Info otherwise. Nothing is reported when none exists: the default and the override
  key are unconfirmed.
- I2B-LOG-007: a logged `Range` with two open-ended ranges, the first starting before the second. Lupovis'
  audit check sends `bytes=<favicon size>-,4096-`, which has that order when the favicon is under 4 KB, and the
  trigger rule (I2B-LOG-005, first range after the second) missed it. Medium / Low: a probe.
- I2B-EXP-004: whether the server's own IIS logs show HTTP/2 or HTTP/3 requests (`cs-version`, newest 30 files).
  A front-end that terminates HTTP/2 does not shield a server that clients reach directly over it.
- A staging-then-reply pair notes when the client asked for the protected name two or more times before the
  reply (IIS caches a file on its second request); Low confidence then becomes Moderate. Severity is unchanged.
- I2B-CRASH-003: Kernel-Power 41 with bugcheck 0x3B or 0x12E. It is written at the next boot and keeps the code
  when WER wrote no event 1001.

### Changed
- Every row about an explicit `machineKey` now says what a leaked key gives (forged ViewState and forms-authentication
  tickets for every application and farm node that uses it, until rotated; the fix does not change that) and that
  rotation signs users out, so it needs a planned window after the leak is closed.
- An explicit `machineKey` in `applicationHost.config` is reported like one in the framework config (I2B-KEY-003),
  added to the keys to rotate and compared with the others (I2B-KEY-004).
- I2B-EXP-001 says a load balancer that terminates HTTP/2 in front of the server is not counted as a mitigation.
- Event 1001 bugchecks are read from the event data (`param1`), so localized servers are covered; the message
  text is only the fallback.
- More `w3wp.exe` children are rated High: LOLBAS proxies (`msbuild`, `installutil`, `regsvr32`, `regasm`,
  `regsvcs`, `cmstp`), credential and shadow-copy tools (`vssadmin`, `ntdsutil`, `esentutl`, `diskshadow`,
  `cmdkey`), log and boot tampering (`wevtutil`, `bcdedit`, `takeown`) and more discovery tools. `csc.exe` and
  `cvtres.exe` stay Medium: ASP.NET starts them to compile pages.
- Docs: sources rechecked on 2026-12-12 (afternoon): MSRC still revision 1, KEV 2026.12.11 without the CVE,
  no vendor IIS2Bleed indicators; Previdian's probe counts, Akamai Rapid Rule 3000994, Threadlinqs
  TL-2026-7817 and the community kits checked since 1.1.2.

## [1.1.2] - 2026-12-12

### Added
- I2B-LOG-006: a 206 logged at most 2 s before a staging request of the same client and site. IIS logs a
  request when it completes and HTTP/2 runs requests side by side, so the order can flip (Elastic pairs within
  30 s either way). Medium; confidence Moderate with evidence on the reply, else Low. It also starts a chain row.
- I2B-LOG-005 lists the distinct second offsets of trigger-shaped Ranges, so a sweep over one file shows at once.

### Changed
- Docs: IIS writes custom log fields to a new `_x` log file (the script reads it); PenTestIT's Suricata rules in
  the network table; sources rechecked on 2026-12-12 (CERT-EU 2026-024, Threadlinqs, and what was not used).

## [1.1.1] - 2026-12-12

### Changed
- Docs: contribution rules for rule IDs and coverage gaps, rule ID in the bug report and PR templates,
  source note for 1.1.0 and the RFC 9110 link.

## [1.1.0] - 2026-12-12

### Added
- `-TrustedProxy` (IP addresses or CIDR ranges). The client is taken from `X-Forwarded-For` only for a request
  whose `c-ip` is a listed proxy, walking the chain from the right and skipping further trusted hops. Malformed
  entries are rejected; a `/0` range stops the run.
- Stable rule IDs on every finding (`RuleId` column), listed in `docs/IOCS.md`: I2B-PATCH, EXP, KEY, LOG,
  CRASH, VS, PROC, FILE, CHAIN and COV.
- I2B-LOG-004: one row per client and site for a suspicious HTTP.sys range response, listing each condition
  seen (Win32 998, more bytes than the file and its ranges, a burst of 206 for one small static file).
- A strict `Range` parser (RFC 9110 byte ranges). With `Range` logged, the expected body is computed from the
  ranges, so overlapping ranges are no longer taken for an over-read.
- Key conclusions per config file: `PotentiallyLeakable` (I2B-KEY-001), `RouteNotEstablished` (002),
  `NoPublishedRouteDetected` (003). Also: the same `machineKey` in several files (004, compared in memory and
  never written), explicit keys inherited from the .NET framework config, `appSettings` values named like a
  secret, key or token, and mixed HTTPS bindings.
- Step 7, chain correlation: a paired leak or a trigger-shaped `Range` followed in time by a ViewState event, a `w3wp.exe` child or a new
  page (I2B-CHAIN-001). Post-exploitation traces without request evidence are not attributed to IIS2Bleed
  (I2B-CHAIN-002).
- Telemetry coverage rows (I2B-COV-001 to 014) for W3C logging, each key log field, the `Range` header, trusted
  forwarded identity, 4688, Sysmon, the Application log and crash data. A missing source is a coverage gap,
  never a negative finding. With a missing core source the summary says the hunt could not reliably establish
  whether exploitation occurred.
- Redaction of `validationKey`, `decryptionKey`, `AccountKey`, `SharedAccessKey`, `ClientSecret`, API keys and
  bearer tokens in report text.

### Changed
- Requests are paired per client **and site** (`s-sitename`, else the `W3SVC<id>` log folder).
- The pair is split into I2B-LOG-001 (within 30 s) and I2B-LOG-002 (within 10 minutes). Confidence is High only
  with evidence on the reply beyond its status. Without such evidence a 30 s pair is High / Moderate (was High /
  High), and a pair more than 30 s apart is Medium / Low (was High / Moderate).
- `X-Forwarded-For` is no longer used automatically for a private `c-ip`. Without `-TrustedProxy`, that address
  is an uncertain client identity: Medium / Low, or High / Moderate when the reply carries evidence (was High /
  High). Two clients behind one proxy no longer form a high-confidence chain.
- A reply logged as `HTTP/1.x` lowers a pair to Medium / Low, and a trigger `Range` to Medium / Moderate: the
  over-read needs HTTP/2 or HTTP/3.
- The separate rows "reply with Win32 status 998", "206 larger than the file" and "repeated 206 for one small
  static file" are now conditions of I2B-LOG-004 (check name `IIS log: suspicious HTTP.sys range response`).
- "Larger than the file" skips files written after the request and allows 256 bytes per multipart part.
- The "IIS logging" rows are replaced by Telemetry coverage rows; the coverage gaps for exit code 3 are the same.
- Identical findings are written once; control characters in report text become spaces, and a formula after a
  leading tab or CR is neutralised.
- Lines over 32 KB are skipped and at most 500 000 candidate lines are analysed, with a coverage row when the
  limit is reached.

## [1.0.1] - 2026-12-11

### Fixed
- Quoted passwords in command lines (`-P "x"`, `password="x"`, `Password='x'`), `net user /add name x` and
  `mysql -px` are now redacted in the report.
- Behind a proxy the client is the last `X-Forwarded-For` address (the one the proxy added). The first one is
  the client's own claim and could be used to split the staging request and the 206 over two "clients".
- A real-name `.config` or backup request counts as staging only when the file exists on disk: IIS answers
  404.7 for a `.config` name that does not exist.
- ViewState event 1316 is High only for a gadget type or an embedded assembly. Command words alone are Medium
  (page text can hold them), and a payload that failed the integrity check is reported as an attempt.
- The request path in ViewState findings was always `/` (it matched "Application Virtual Path").
- A 206 is seen when `sc-status` is the last log column.
- A password in an `appSettings` value is now seen, not only in `connectionString`.

### Changed
- Step 3 no longer treats files under hidden segments (`bin`, `App_Data`) as unreachable: no source says so.
- Web roots: only config, backup and code files are listed, and folder links are not followed.
- Security 4688 events are filtered by Windows on the `w3wp.exe` parent, not read one by one.
- Changed `.dll`, `.config` and similar files are reported as one row per folder; pages still get a row each.
- A pending restart is also reported (Info) when the revision is at or above the fix.

## [1.0.0] - 2026-12-11

### Added
- Initial release of Valystrum IIS2Bleed Hunt for CVE-2026-145705.
- Step 1: patch status. The Windows revision is compared with Microsoft's lowest fixed revision for each
  build (MSRC revision 1, 22 rows); builds with no fix listed (Server 2016, Windows 11 23H2) are reported;
  pending restart.
- Step 2: HTTP/2 and HTTP/3 in HTTP.sys (`EnableHttp2Tls`, `EnableHttp2Cleartext`, `EnableHttp3`,
  `EnableAltSvc`; only a DWORD 0 counts as off) and the `DisableHTTP2` / `DisableQUIC` flags of every HTTPS
  binding.
- Step 3: every `web.config`, split `.config` file and backup (`.bak`, `.old`, `.orig`) under the IIS sites:
  explicit `machineKey` (also through `configSource`), connection strings with a password, and whether a
  published route reaches the file (8.3 short name of `web.config` and what closes it, real name of split
  configs and backups, the 256 KB cache limit, the server's hidden segments). Secret values are never reported.
- Step 4: IIS log hunt for a staging request that can have cached a protected file (8.3 short name with Win32
  status 0, or a split config / backup answered 404.7 / 404.3), followed by a 206 to the same client, with
  confidence from Win32 status 998, a reply larger than the file on disk, or a gap of 30 s or less, and any POST
  to an `.aspx` page after it. Also: protected short-name probes, replies with Win32 status 998, 206 responses
  larger than the file, bursts of 206 responses for one small static file, and a logged `Range` header with the
  trigger shape. `X-Forwarded-For` is used behind a proxy; a private `c-ip` without a marker lowers the
  severity. Logs are prefiltered with `Select-String` and mapped by each file's `#Fields:` line.
- Step 5: System event 1001 and kernel dump headers with bugcheck 0x3B or 0x12E.
- Step 6: ViewState events (1316) by reason, with the logged payload decoded for gadget types, commands and
  embedded assemblies; processes started by `w3wp.exe` (4688, Sysmon, running) and new or changed web files.
- CSV report with the same columns as Valystrum NemesIIS Hunt (`EvidenceType`, `Confidence`), exposure counted
  apart from indicators, coverage gaps (including unreadable or non-W3C logs and missing log fields), explicit
  keys to rotate, `-ExitCode` for RMM tools, CSV formula guard, passwords in command lines redacted.
- `docs/SOURCES.md` and `docs/IOCS.md`; Pester tests and CI; contribution guidelines, code of conduct,
  security policy, issue and pull request templates.
