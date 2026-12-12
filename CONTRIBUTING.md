# Contributing to Valystrum IIS2Bleed Hunt

Thanks for helping defenders find IIS2Bleed (CVE-2026-145705) exposure and activity. Contributions of all
kinds are welcome: better detections, fewer false positives, new fixed builds, docs and tests.

By contributing you agree that your contribution is licensed under the [MIT License](LICENSE)
of this project. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ground rules

1. **The script stays read-only.** It may read files, logs, the registry and process state, and
   write only its own CSV report. No registry changes (not even the HTTP/2 workaround), no deletions,
   no network requests, no active probing of the server. PRs that change system state will not be merged.
2. **No secrets in the report.** Report *that* a key or password was found and *where*, never the value.
3. **Every check needs a public source** (see how sources are rated in [docs/SOURCES.md](docs/SOURCES.md)).
   Link the advisory, write-up or detection rule and give its date. Fixed builds come from Microsoft's MSRC
   update guide only.
4. **Windows PowerShell 5.1 compatible.** No PowerShell 7-only syntax (`??`, `?.`, ternary
   `? :`, `-Parallel`). Keep the script **ASCII-only** so 5.1 reads it correctly.
5. **Defang indicators in docs** (`1.2.3[.]4`, `hxxp://`), refang them in the script.

## Adding a detection pattern

1. Add it to the data block at the top of `src/Valystrum-IIS2Bleed-Hunt.ps1` (`$ShortNameRx`,
   `$ProtectedShortRx`, `$RealNameStageRx`, `$VehicleExt`, `$LogPrefilter`, `$BugcheckRx`,
   `$ViewStateMarkerRx`, `Get-RangeShape`) or to `Find-Iis2BleedLogHit`. A new log pattern usually also
   needs a branch in `$LogPrefilter`, or `Select-String` never hands the line to the parser.
   Keep every pure function above the `helpers` header: the tests load only that block.
2. Give it a rule ID (`I2B-<AREA>-<NNN>`, never reuse or renumber an existing one) and add it to the right
   table and to the *Rule IDs* table in `docs/IOCS.md`, with its context, severity and source. A test fails
   when a rule ID in the script is missing from `docs/IOCS.md`.
3. Add a test in `tests/Hunt.Tests.ps1`, including a benign line that must **not** match.
4. Add an entry under `Unreleased` in `CHANGELOG.md`.

A status code alone (a 206, a 404) is never confirmation: confidence High needs evidence beyond it. Requests
are paired per client and site, and the client comes from `X-Forwarded-For` only through `-TrustedProxy`.
No speculative IP, domain, user-agent or hash lists: indicators need a first-hand vendor source.

## Adding or changing fixed builds

Update `Get-FixedHttpSysRevision` and `$FixKBs` from the MSRC affected-product data, the table in
`docs/IOCS.md`, and the build tests. Note the MSRC revision in `docs/SOURCES.md`.

## Adding or changing a check

- Use the existing helpers: `Add-Finding` (severity `High` = the published exploitation pattern or a strong
  artifact, `Medium` = suspicious or one source, `Info` = context; always pass `-RuleId`, a test checks it),
  `New-HuntRow` (a row from a pure function), `Get-Evt` (safe event-log reads) and `Get-EvtData` (event fields
  by name).
- Missing telemetry (a log field, an event log, a process audit) is a coverage gap: report it with
  `-EvidenceType CoverageGap` or a Telemetry coverage row, never as a clean result.
- A check that says the server is exposed (unpatched, HTTP/2 or HTTP/3 on, a leakable secret) rather than
  attacked belongs in `$ExposureChecks`, so the summary does not count it as an indicator. A test confirms
  every listed name exists.
- Keep the cost reasonable on large servers: filter by `$Since`, and let `Select-String` prefilter log lines
  before parsing them.
- Explain in the PR what evidence the check needs (for example "the sc-win32-status log field").

## Development setup

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser -Force
Install-Module PSScriptAnalyzer -Scope CurrentUser -Force

Invoke-ScriptAnalyzer -Path .\src -Settings .\PSScriptAnalyzerSettings.psd1
Invoke-Pester .\tests -Output Detailed
```

Test the script itself on a Windows IIS lab server before opening the PR, and say in the PR
which Windows and PowerShell versions you ran it on.

## Pull requests

- One topic per PR, with a short description of what and why.
- CI (PSScriptAnalyzer + Pester on PowerShell 7 and 5.1) must pass.
- Update `README.md` when behaviour or output changes.
- Maintainers squash-merge; the PR title becomes the commit message.

## Releases

Maintainers bump the version in the script header and banner (a test keeps them equal), move `Unreleased`
in `CHANGELOG.md` to the new version, and tag `vX.Y.Z`.
