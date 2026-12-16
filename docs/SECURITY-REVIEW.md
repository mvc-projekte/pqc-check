**English** | [Deutsch](SICHERHEIT.md)

# Security review of MVC PQC-Check

| | |
|---|---|
| Version reviewed | 0.2.0 (commit 23659b5), corrections in 0.2.1 and 0.2.2 |
| Date | 3 Dec 2026 |
| Method | Code review of all source files and of the build pipeline, guided by the OWASP Top 10 (2021), the OWASP Desktop App Security Top 10, the OWASP CI/CD Security Top 10 and CWE |
| Limits | No penetration test of the running application, no test against a real domain. An independent review by a third party is recommended before the program is distributed widely. |

## Summary

The program has a **small attack surface**: it only reads, accepts no network connections, stores no passwords and sends nothing outside. The review found **two vulnerabilities with medium risk** and several hardening points. They are fixed in 0.2.1.

## Findings and fixes

| No. | Finding | Risk | Reference | Status |
|---|---|---|---|---|
| S-01 | A domain controller entered in the profile was not checked. A planted profile could have sent the Windows authentication (NTLM/Kerberos) to a foreign server. | **Medium** | CWE-522, OWASP A07 | **Fixed:** The server must be a domain controller of the own domain, otherwise the program stops. |
| S-02 | `certutil.exe` was started without a path. A file with the same name in the program or working folder (e.g. Downloads) would have run instead of the Windows program. | **Medium** | CWE-427, OWASP A08 | **Fixed:** Called with the full path from `System32`. |
| S-03 | CSV export without protection against formula injection. Values from foreign certificates (e.g. `=HYPERLINK(...)`) would have been executed as a formula in Excel. | Low | CWE-1236, OWASP A03 | **Fixed:** Values starting with `= + - @` are neutralised. (The Excel file was not affected; it only stores text.) |
| S-04 | LDAP connection without explicit signing and sealing. | Low | CWE-319, OWASP A02 | **Fixed:** LDAP with Negotiate, signing and sealing. |
| S-05 | Profile and parameter input (server names, endpoints) not validated. | Low | CWE-20, OWASP A03 | **Fixed:** Only valid DNS names/IP addresses and ports 1–65535. |
| S-06 | HTML report without a Content Security Policy. Content was already escaped correctly; a second layer of protection was missing. | Low | CWE-79, OWASP A03 | **Fixed:** Strict CSP (no scripts, no external content, no referrer). |
| S-07 | Build pipeline: write permissions for all steps, signing secrets visible to all steps, third-party actions referenced only by mutable tags. | Medium (supply chain) | OWASP CICD-SEC-1/3/5/8 | **Fixed:** Read permissions only, write permission only in the release job; secrets only in the signing steps; actions pinned to fixed commits; no stored Git credentials. |
| S-08 | No automatic check of the dependencies for known vulnerabilities. | Low | OWASP A06 | **Fixed:** `dotnet list package --vulnerable` fails the build; Dependabot for NuGet and GitHub Actions. |
| S-09 | No checksums for the downloads. | Low | OWASP A08 | **Fixed:** `SHA256SUMS.txt` attached to the release. |
| S-10 | No process for reporting vulnerabilities. | Info | — | **Fixed:** `SECURITY.md`. |
| S-11 | Portable EXE: Windows searches the program folder for DLLs. A planted DLL in the same folder (e.g. *Downloads*) could have run with the program's rights – especially critical with "Run as administrator". | **Medium** | CWE-427, OWASP A08 | **Fixed (0.2.2):** DLL search path restricted to System32 at start-up; start is refused if foreign DLLs are next to the EXE or if the program runs as administrator from a folder writable by users. Tested on Windows in the pipeline. |
| S-12 | No check whether the EXE was modified after signing. | Low | CWE-494 | **Fixed (0.2.2):** Self-check of the Authenticode signature at start-up; a modified file does not start, an unsigned one shows a notice. |
| S-13 | NuGet dependencies not locked. | Low | OWASP A08, CICD-SEC-3 | **Fixed (0.2.2):** Lock files with checksums, restore only in locked mode. |

## Reviewed and fine

| Topic | Result |
|---|---|
| Injection (LDAP, commands) | LDAP filters are fixed strings; input does not flow into filters. `certutil` is started with separate arguments (no shell). |
| Cryptography | No custom cryptography. The TLS check accepts any certificate in order to **evaluate** it. No data and no credentials are sent in the process. |
| HTTP check of web enrollment | Without Windows authentication (`UseDefaultCredentials = false`), so NTLM cannot be captured. |
| Output | HTML fully escaped; Excel as text only, no formulas from data; file names sanitised (no path traversal). |
| Deserialisation | Only `System.Text.Json` into fixed classes, no type information from the file. |
| Permissions | Starts without admin rights (`asInvoker`). Admin rights are only needed to read BitLocker. |
| Privacy | No telemetry, no transmission. Passwords are neither read nor stored. |
| Error messages | No secrets in log or report. |

## Recommendations for operation

1. **Verify the origin:** The release files are not signed. Only use files from the release and compare the SHA-256 checksum with `SHA256SUMS.txt` before passing them on.
2. **Prefer the MSI:** The installed version lives in *Program Files* and is protected against modification there. Only start the portable EXE from a protected folder, not from *Downloads* or a network share.
3. **Protect reports:** Reports contain a list of weaknesses. Store them only in folders with restricted permissions and pass them on encrypted. FAT/exFAT media (USB sticks) have no permissions; the program warns in that case.
4. **Announce the run:** The TLS test deliberately offers legacy algorithms and can trigger alerts in event logs or an IDS. The connections the program opens are listed in the README under "Before the run".
5. **Repository:** Set up branch protection for `main` with mandatory review and a successful build; enable Private Vulnerability Reporting and secret scanning.
6. **Independent review:** Have an external code review or penetration test done before a wide release.

## Follow-up review 0.3.0

New parts in 0.3.0 were reviewed by the same rules:

| Part | Result |
|---|---|
| CNG query (`bcrypt.dll`) | Only opens and closes an algorithm, no keys. DLL only from System32. |
| Schannel, Group Policy, providers | Reads the registry only, nothing is changed. |
| IIS | Reads `applicationHost.config` and the HTTP.sys bindings read-only; certificates are opened from the store without the private key. Server names from the configuration are validated before the TLS test. |
| Operating system of the CA server | The server name from AD is escaped for the LDAP query (protection against LDAP injection). |
| CBOM export | Plain JSON via `System.Text.Json`, no third-party library. |

## Follow-up review 0.4.0

| Part | Result |
|---|---|
| Custom ClientHello for TLS 1.0/1.1 (`LegacyTlsProbe`) | Only sends a ClientHello to endpoints that are checked anyway, reads at most 16 bytes of the answer and closes the connection; no handshake, no payload. If a rejection is unclear, a cross-check with TLS 1.2 follows (also only a ClientHello). **Operational note:** The ClientHello deliberately offers legacy algorithms (RC4, DES, 3DES, Camellia) so that a server that supports TLS 1.0 does not reject it merely for lack of a common algorithm. This may show up as an alert in the server's Schannel event log (e.g. events 36874/36888) or in an IDS/IPS. Announce it to the customer before the run. |
| Chain validation without downloads | The TLS test, the IIS test and the web enrollment query do not download intermediate certificates (AIA) or revocation lists; web enrollment is queried directly without a proxy. |
| Report folder | Created with its own permissions (user, SYSTEM, Administrators, no inheritance); permissions and owner are read back, otherwise a warning. The report itself is never discarded. |
| "Without names" option | Replaces only service accounts and certificate holders/requesters. Server, CA, template and customer names as well as the checking user and computer remain in the report. |
| New LDAP queries | Attribute name for the schemaIDGUID (filter with escaped bytes) and SID of the root domain – read-only. |
| "Issued certificates" off by default | The area reads the whole CA database with `certutil -view` and writes the names of all certificate holders into the report. It now only runs when switched on (checkbox, `--mit-zertifikate`, `Zertifikate` or `Alle` in `--pruefungen`). Less load on the CA, less personal data in the report. |

## Follow-up review 0.5.0

| Part | Result |
|---|---|
| Language (German/English) | The only new input is the parameter `--sprache`/`--language`; only fixed values are accepted (de, en and spellings of them), anything else ends with exit code 3. Otherwise the Windows display language decides. No new files, connections or permissions. |
| Reports | The report is written in the language of the check; escaping (HTML, CSV, Excel) is unchanged. File names, JSON fields and values and the CBOM are the same in both languages, so that evaluations do not depend on the language. |
| Logic based on texts | Places that recognise findings by their text (roadmap, "review group", report tables) use shared bilingual texts; tests check that the roadmap has the same number of entries in both languages. |

## Remaining risk

| Item | Assessment |
|---|---|
| DLLs that Windows loads **before** the program code | Windows loads certain system DLLs when the EXE starts, before the program can restrict the search path. This applies to every portable Windows application. Mitigation: start-up block when foreign DLLs are present, as administrator only from protected folders, for production use the MSI (Program Files folder, only administrators can write). Remaining risk: **low**, it requires that an attacker can already write files to the folder. |
