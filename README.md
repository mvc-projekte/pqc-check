**English** | [Deutsch](README.de.md)

# MVC PQC-Check

**Cryptography inventory and post-quantum readiness for Windows, Active Directory and AD CS**

MVC PQC-Check reads which cryptography is in use in a Windows network: certification authority, certificate templates, Kerberos, TLS endpoints and the checking computer itself. The result is a report with today's weaknesses and a roadmap of what to migrate to quantum-safe algorithms by 2030.

> **Status:** Version 0.5.0, early release. An earlier version was tried in a real environment. The corrections in version 0.4.0 have so far only been tested with synthetic data (made-up security descriptors, a TLS peer on the local machine, demo data). Feedback and bug reports are welcome as issues.

> **Read-only.** The program changes nothing in Active Directory, the certification authority, templates, certificates or the registry. It only writes the report to the chosen output folder.

> **Language:** The program, its messages and its reports are available in **English and German**. By default it follows the Windows display language: English on an English system, German otherwise. Switch with `--language en` / `--language de` (German alias `--sprache`) or with the language selector in the window. The English texts are new in 0.5.0; please report unclear wording as an issue. File names, JSON, CBOM, profile fields and the names of the check areas in `--checks` are the same in both languages.

- **One EXE**, no scripts, no installed .NET required
- **Graphical interface** and **command line** (for servers without a desktop)
- Report as **Excel**, **HTML**, **JSON**, **CSV** and **CBOM** (CycloneDX 1.6)
- **Roadmap:** what to change now, in 2027, by 2030 and by 2035

---

## What is checked?

| Area | What the program looks at |
|---|---|
| **Certification authority** | CA certificate (algorithm, key length, signature, expiry), operating system of the CA server, root CAs and NTAuth in AD, hash algorithm, cryptographic providers, dangerous settings (ESC6, ESC11), web enrollment over HTTP (ESC8) |
| **Certificate templates** | Algorithm and minimum key length, readiness for ML-DSA, dangerous permissions (ESC1 to ESC4) |
| **Issued certificates** (off by default, enable with a switch) | All valid certificates from the CA database, grouped by template and key, certificates about to expire |
| **Kerberos** | Encryption types allowed on the domain controllers, service accounts with RC4, accounts with DES only or without pre-authentication, age of the krbtgt password |
| **TLS endpoints** | LDAPS of the domain controllers and further endpoints: certificate, protocol, legacy protocols (TLS 1.0/1.1) |
| **This computer** | Windows version and patch level, ML-KEM/ML-DSA/SLH-DSA in CNG, hybrid ML-KEM key exchange in Schannel, TLS 1.3, cipher suites from Group Policy, CAPI/CNG providers, BitLocker, Kerberos policy |
| **IIS (this server)** | HTTPS bindings of every website, certificate and negotiated TLS parameters |

### Ratings

| Rating | Meaning |
|---|---|
| 🔴 **Critical** | Fix immediately: attackable today |
| 🟠 **Action** | Fix within the next weeks |
| 🟡 **Note** | Safe today, but should be improved (e.g. longer keys) |
| 🟢 **OK** | Fine |
| ⚪ **Info** | For information only |
| ⚫ **Not checked** | The check failed (no connection, no permissions, error, timeout). No finding here does **not** mean "fine" |

Every finding also has the column **Quantum-safe (Yes/No)**. "No" means: safe today, but future quantum computers could break the algorithm.

---

## Before the run: what the program reads and which connections it opens

This section is meant for the people responsible for the network being checked. Please announce the run in advance.

**Connections**, all from the checking computer. On its own, the program only contacts domain controllers and certification authorities of its own domain; further targets are only added if they are listed as TLS endpoints in the profile:

| Target | Connection | Purpose |
|---|---|---|
| Domain controller | LDAP (TCP 389) with Windows authentication, signed and sealed | PKI configuration (certification authorities, templates, NTAuth), domain controllers, accounts with service principal names, krbtgt |
| Certification authority | RPC (TCP 135 and dynamic ports) via `certutil.exe` from System32, read-only commands only (`-getreg`, with "Issued certificates" also `-view`) | CA settings; with "Issued certificates" the CA database |
| Certification authority | HTTP and HTTPS to `/certsrv/`, directly without a proxy | Checks whether web enrollment is reachable (ESC8) |
| Domain controllers (LDAPS, TCP 636), certification authority (HTTPS, TCP 443) and endpoints listed in the profile | TLS handshake; for TLS 1.0/1.1 a custom ClientHello that deliberately offers legacy algorithms (RC4, DES, 3DES), with a cross-check over TLS 1.2 if the answer is unclear | Certificate and protocols of the endpoints |
| This computer (IIS check only) | TLS to its own HTTPS bindings | Negotiated parameters per website |

In addition there is the usual traffic of every domain member for sign-in and name resolution (Kerberos, DNS).

**What the program does not do**

- No connection to the internet on its own: no telemetry, no update check, no download of intermediate certificates (AIA) or revocation lists during the TLS test. An external endpoint listed in the profile is contacted, however
- No credentials: it does not ask for passwords and stores none; it runs with the rights of the signed-in user
- No changes and no services, no scheduled task, nothing stays in the background

**What to keep in mind**

- **Alerts are possible:** The ClientHello with legacy algorithms may show up as an alert in the server's event log or in an IDS.
- **Load on the CA:** "Issued certificates" reads the whole CA database. That is why this area is off by default and must be switched on (interface: checkbox "Issued certificates (reads the CA database)"; command line: `--with-issued` or `Zertifikate` in `--checks`); on large CAs, run it outside business hours.
- **Read locally:** registry keys for cryptography, Schannel and Kerberos, BitLocker via WMI, the IIS configuration (`applicationHost.config`) and the cryptographic functions of Windows (CNG).
- **The report is confidential:** It contains weaknesses, service accounts and, with "Issued certificates", the names of all certificate holders. The report folder gets its own permissions (running user, SYSTEM, Administrators); on FAT/exFAT the program warns because there are no permissions there. Use `--no-names` (`--ohne-namen`) when passing the report on: it replaces **only** service accounts and certificate holders; server, CA, template and customer names as well as the checking user remain.
- **No continuous operation:** Running it as a scheduled task is not intended; every run stores another confidential report.

---

## Installation

Under **[Releases](../../releases)** there are two variants:

| File | Use |
|---|---|
| `MVC-PQC-Check-<Version>.msi` | Installs to *Program Files* with a Start menu entry. Recommended: there the program is protected against modification |
| `MVC-PQC-Check-<Version>-portable.zip` | Extract into a **separate, empty and protected folder** and start `MVC-PQC-Check.exe`; not from *Downloads* or a network share |

Every release includes `SHA256SUMS.txt` for verifying the downloads.

**Start-up check:** At start-up the program checks its signature and its folder. It does not start if the signature is invalid (file modified), if foreign DLL files are next to it, or if it runs as administrator from a folder that normal users can write to. It reports an unsigned file.

**Signature:** The release files are not signed; the program reports this at start-up. To verify a download, compare its SHA-256 checksum with `SHA256SUMS.txt` from the release, for example with `Get-FileHash MVC-PQC-Check-<Version>-portable.zip`.

### Requirements

- Windows 10/11 or Windows Server 2016 and later (64-bit)
- The computer is a **domain member**, signed in with a domain account

| Check | Required rights |
|---|---|
| CA, templates, Kerberos, TLS | Normal domain account (read access) |
| Issued certificates | "Issue and Manage Certificates" on the CA, or CA administrator |
| This computer (BitLocker), IIS | "Run as administrator" |

### Building it yourself

See [docs/ENTWICKLUNG.md](docs/ENTWICKLUNG.md) (German; .NET 10, `dotnet build`, `dotnet test`).

---

## Usage

1. Start `MVC-PQC-Check.exe`.
2. Create a **customer profile**: customer, certification authorities (empty = all) and additional TLS endpoints, then **Save profile**.
3. Select the checks and click **Start check**. "Issued certificates (reads the CA database)" is off by default and must be ticked if needed.
4. Look at the result in the overview, **Open Excel** or **Open report (HTML)**.

Try it without a domain: **Show demo data** (made-up sample values only).

The language selector at the top of the window switches the interface at once; a result that is already shown keeps its language, the new language applies from the next check. The choice is not saved. The report is always written in the language in which the check ran.

Profiles are stored under `%APPDATA%\MVC Computertechnik\PQC-Check\Profile`; the portable version also uses a folder `Profile` next to the EXE.

### Without the interface

```
MVC-PQC-Check.exe --language en --profile "Example Ltd" --output D:\Reports
MVC-PQC-Check.exe --language en --kunde "Example Ltd" --ca CA01 --tls web01.example.local:443 --checks CA,Vorlagen,Tls
MVC-PQC-Check.exe --language en --kunde "Example Ltd" --with-issued --no-names
MVC-PQC-Check.exe --language en --help
```

`MVC-PQC-Check.exe --language en` without further parameters starts the interface in English. Without `--checks` all areas except "Issued certificates" run; `--checks Alle` includes them. The names of the check areas are German: `CA`, `Vorlagen` (templates), `Zertifikate` (issued certificates), `Kerberos`, `Tls`, `Lokal` (this computer), `Iis`.

| Exit code | Meaning |
|---|---|
| 0 | Completely checked, no critical findings |
| 1 | Critical findings |
| 2 | Error |
| 3 | Invalid parameters |
| 4 | Not completely checked, no critical findings in the checked areas |

### Result

Each run creates a folder `<Customer>_PQC-Check_<Date>` with Excel (overview and one sheet per area), HTML report, JSON, CSV and CBOM (`*_CBOM.cdx.json`, e.g. for CBOMkit). The file names are the same in both languages.

---

## Limitations

- **Early release.** An earlier version ran in a real environment; the corrections in version 0.4.0 are only covered by made-up data and unit tests. Verify results by hand before making decisions.
- **Not a complete AD CS security assessment.** The ESC checks cover common misconfigurations. For a complete assessment use [Locksmith](https://www.powershellgallery.com/packages/Locksmith) or Certipy. The focus of this program is the post-quantum readiness of the Windows PKI.
- **Not part of the check** (also stated in every report): ESC5, ESC7, ESC9/10, ESC13, ESC15, ESC16, EPA of web enrollment, all cipher suites of an endpoint, SSL 3.0, ML-KEM per endpoint, STARTTLS, further domains, group sizes.
- **ML-KEM per TLS connection** cannot currently be queried from Windows.
- **Recommendations** for changes to the CA or to Schannel must be planned as a change (restart of the CA service or of the server); the report only shows the command in the details.
- **Version information** (patch levels, KB numbers) is documented with source and retrieval date in the code and below. The years 2030/2035 follow the EU roadmap of the NIS Cooperation Group; that source has not been re-checked here.
- An independent security review by a third party is still pending (see [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md)).

### Sources of the version information (retrieved 7 Dec 2026)

| Statement in the program | Source |
|---|---|
| ML-DSA in AD CS: Windows Server 2025 from KB5087539 (12 May 2026, build 26100.32860), clients Windows 11 24H2/25H2 from KB5067036 | [KB5087539](https://support.microsoft.com/kb/5087539), [What is ML-DSA support in AD CS?](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/ml-dsa-overview) (as of 20 May 2026) |
| ML-KEM/ML-DSA in CNG: Windows 11 24H2/25H2 and Windows Server 2025 from the November 2025 update (KB5068861, 11 Nov 2025; preview KB5067036, 28 Oct 2025) | [Post-Quantum Cryptography APIs Now Generally Available on Microsoft Platforms](https://techcommunity.microsoft.com/blog/microsoft-security-blog/post-quantum-cryptography-apis-now-generally-available-on-microsoft-platforms/4469093), [KB5068861](https://support.microsoft.com/en-us/topic/november-11-2025-kb5068861-os-build-26100-7171-24e553d1-2338-433e-9cc3-61733148530c) |
| Hybrid ML-KEM key exchange in Schannel: Windows 11 24H2/25H2 from 26100.8524/26200.8524 (KB5089573, 26 May 2026), 26H1 from 28000.2340 (KB5095091, 23 Jun 2026), Windows Server 2025 from 26100.33158 (KB5099536, 14 Jul 2026) | [Windows, TLS 1.3 and Post Quantum Crypto FAQ](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389) (version 2.0 of 28 Sep 2026), [KB5099536](https://support.microsoft.com/kb/5099536) |
| Names of the TLS groups (x25519_mlkem768, secp256r1_mlkem768, secp384r1_mlkem1024, mlkem512/768/1024), off by default | [TLS Supported Groups in Windows 11 versions 24H2, Windows Server 2025, and later](https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later) (as of 20 Oct 2026) |

## Planned

- [ ] BitLocker strength of all clients (via Intune or Graph)
- [ ] Reachability of revocation lists (CRL/AIA)
- [ ] Negotiated TLS group (ML-KEM yes/no) per connection, as soon as Windows makes it queryable
- [ ] Collect from several servers via WinRM (read-only)
- [ ] Comparison of two runs (migration progress)
- [ ] Guide: ML-DSA test CA with Windows Server 2025

---

## Security

Please do **not** report vulnerabilities as a public issue, but confidentially via **Security → "Report a vulnerability"**. Details in [SECURITY.md](SECURITY.md), security review of the code in [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md).

## Authors

Marko Vinogradac and Danijel Grgić, MVC Computertechnik

## License

MIT, see [LICENSE](LICENSE). © 2026 Marko Vinogradac, Danijel Grgić (MVC Computertechnik).

The MVC logo under `assets/` and the program icon derived from it are not part of the MIT license.
