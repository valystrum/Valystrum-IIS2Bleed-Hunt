## What and why

<!-- Short description of the change. Link the issue if there is one. -->

## Type

- [ ] New indicator
- [ ] New / changed check
- [ ] Bug fix / false positive
- [ ] Docs / tests / CI

## Checklist

- [ ] The script stays read-only and writes no secret values to the report
- [ ] Every new indicator has a public source, listed in `docs/IOCS.md`
- [ ] Every new finding has a rule ID, listed in the *Rule IDs* table of `docs/IOCS.md`
- [ ] Compatible with Windows PowerShell 5.1; script is ASCII-only
- [ ] Tests added or updated, `Invoke-Pester .\tests` passes
- [ ] `CHANGELOG.md` updated under `Unreleased`

## Tested on

<!-- e.g. Windows Server 2022 + IIS 10, PowerShell 5.1 and 7.4 -->
