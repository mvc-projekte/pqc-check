# Security

[Deutsch](#sicherheit-deutsch) below.

## Reporting a vulnerability

Please do **not** report vulnerabilities as a public issue, but confidentially via
**GitHub → Security → "Report a vulnerability"** (Private Vulnerability Reporting).

We confirm receipt within 5 working days and get back to you with an assessment.

## Supported versions

Security fixes are provided for the latest version only.

## Principles of the program

- **Read-only:** The program changes nothing in Active Directory, the certification authority, templates, certificates or the registry.
- **No credentials:** No passwords are requested or stored. It runs with the rights of the signed-in user.
- **No data sent outside:** No telemetry, no cloud. The report stays in the chosen output folder.
- **Reports are confidential:** They describe weaknesses of the network. Store them only in protected folders and pass them on only encrypted.

The results of the security review of the code are in [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md).

---

<a id="sicherheit-deutsch"></a>

# Sicherheit (Deutsch)

## Sicherheitslücken melden

Bitte Sicherheitslücken **nicht** als öffentliches Issue melden, sondern vertraulich über
**GitHub → Security → „Report a vulnerability“** (Private Vulnerability Reporting).

Wir bestätigen den Eingang innerhalb von 5 Werktagen und melden uns mit einer Einschätzung.

## Unterstützte Versionen

Sicherheitskorrekturen gibt es für die jeweils neueste Version.

## Grundsätze des Programms

- **Nur lesend:** Das Programm ändert nichts an Active Directory, Zertifizierungsstelle, Vorlagen, Zertifikaten oder Registry.
- **Keine Anmeldedaten:** Es werden keine Kennwörter abgefragt oder gespeichert. Es läuft mit den Rechten des angemeldeten Benutzers.
- **Keine Datenübertragung nach außen:** Keine Telemetrie, keine Cloud. Der Bericht bleibt im gewählten Ausgabeordner.
- **Berichte sind vertraulich:** Sie beschreiben Schwachstellen des Netzwerks. Nur in geschützten Ordnern ablegen und nur verschlüsselt weitergeben.

Die Ergebnisse der Sicherheitsprüfung des Codes stehen in [docs/SICHERHEIT.md](docs/SICHERHEIT.md).
