# Security Policy

## Reporting a vulnerability in this tool

Do **not** open a public issue for a security problem in the script itself, for example a way
it could be made to execute code, change a system, or leak secrets into its report.

Report it privately through GitHub: **Security → Report a vulnerability** on this repository
(private vulnerability reporting). We aim to acknowledge reports within 5 working days.

Include:
- Windows and PowerShell version
- The step, check name and rule ID (`RuleId` column) from the report
- Steps to reproduce (remove secrets, keys and customer data first)

## Not a vulnerability: use a normal issue

- A missed indicator or a false positive → open a **Bug report** or **New indicator** issue.
- Indicators for CVE-2026-145705 itself are public information and can be submitted openly.

## Handling reports produced by this tool

Hunt reports describe the security state of a server. Treat them as confidential and never
attach them to public issues or pull requests. The script never writes secret values, but
reports can contain host names, user names, file paths and command lines.

## Supported versions

Only the latest release receives fixes.
