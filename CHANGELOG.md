# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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
