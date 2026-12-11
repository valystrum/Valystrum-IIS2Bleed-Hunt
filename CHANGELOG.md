# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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
