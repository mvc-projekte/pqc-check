# Sicherheit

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
