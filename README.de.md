[English](README.md) | **Deutsch**

# MVC PQC-Check

**Kryptografie-Inventur und Post-Quanten-Bereitschaft für Windows, Active Directory und AD CS**

MVC PQC-Check liest aus, welche Verschlüsselung in einem Windows-Netzwerk eingesetzt wird: Zertifizierungsstelle, Zertifikatvorlagen, Kerberos, TLS-Endpunkte und der prüfende Rechner selbst. Das Ergebnis ist ein Bericht mit heutigen Schwachstellen und einem Fahrplan, was bis 2030 auf quantensichere Verfahren umzustellen ist.

> **Status:** Version 0.5.0, frühe Fassung. Eine frühere Fassung wurde in einer echten Umgebung erprobt. Die Korrekturen der Fassung 0.4.0 sind bisher nur mit synthetischen Daten getestet (erfundene Sicherheitsbeschreibungen, TLS-Gegenstelle auf dem eigenen Rechner, Demodaten). Rückmeldungen und Fehlerberichte gern als Issue.

> **Nur lesend.** Das Programm ändert nichts an Active Directory, Zertifizierungsstelle, Vorlagen, Zertifikaten oder Registry. Es schreibt nur den Bericht in den gewählten Ausgabeordner.

- **Eine EXE**, keine Skripte, kein installiertes .NET nötig
- **Oberfläche** und **Kommandozeile** (für Server ohne Desktop)
- Bericht als **Excel**, **HTML**, **JSON**, **CSV** und **CBOM** (CycloneDX 1.6)
- **Fahrplan:** was sofort, was 2027, was bis 2030 und was bis 2035 umzustellen ist

---

## Was wird geprüft?

| Bereich | Was das Programm ansieht |
|---|---|
| **Zertifizierungsstelle** | CA-Zertifikat (Verfahren, Schlüssellänge, Signatur, Ablauf), Betriebssystem des CA-Servers, Root-CAs und NTAuth im AD, Hash-Verfahren, Kryptografie-Anbieter, gefährliche Einstellungen (ESC6, ESC11), Web-Registrierung über HTTP (ESC8) |
| **Zertifikatvorlagen** | Verfahren und Mindestschlüssellänge, Vorbereitung auf ML-DSA, gefährliche Berechtigungen (ESC1 bis ESC4) |
| **Ausgestellte Zertifikate** (standardmäßig aus, per Schalter einschalten) | alle gültigen Zertifikate aus der CA-Datenbank, gruppiert nach Vorlage und Schlüssel, bald ablaufende Zertifikate |
| **Kerberos** | erlaubte Verschlüsselung der Domain Controller, Dienstkonten mit RC4, Konten nur mit DES oder ohne Vorauthentifizierung, Alter des krbtgt-Kennworts |
| **TLS-Endpunkte** | LDAPS der Domain Controller und weitere Endpunkte: Zertifikat, Protokoll, alte Protokolle (TLS 1.0/1.1) |
| **Dieser Rechner** | Windows-Version und Patchstand, ML-KEM/ML-DSA/SLH-DSA in CNG, hybrider ML-KEM-Schlüsselaustausch in Schannel, TLS 1.3, Cipher-Suites aus der Gruppenrichtlinie, CAPI-/CNG-Anbieter, BitLocker, Kerberos-Richtlinie |
| **IIS (dieser Server)** | HTTPS-Bindungen jeder Website, Zertifikat und ausgehandeltes TLS-Verfahren |

### Bewertungen

| Bewertung | Bedeutung |
|---|---|
| 🔴 **Kritisch** | sofort beheben: heute angreifbar |
| 🟠 **Handeln** | in den nächsten Wochen beheben |
| 🟡 **Hinweis** | heute sicher, aber verbessern (z. B. längere Schlüssel) |
| 🟢 **OK** | in Ordnung |
| ⚪ **Info** | nur zur Information |
| ⚫ **Nicht geprüft** | Prüfung ausgefallen (keine Verbindung, keine Rechte, Fehler, Zeitüberschreitung). Kein Befund heißt hier **nicht** „in Ordnung“ |

Jeder Befund hat zusätzlich die Spalte **Quantensicher (Ja/Nein)**. „Nein“ heißt: heute sicher, aber künftige Quantencomputer könnten das Verfahren brechen.

---

## Vor dem Lauf: was das Programm liest und welche Verbindungen es aufbaut

Dieser Abschnitt ist für die Verantwortlichen des geprüften Netzwerks gedacht. Bitte den Lauf vorher ankündigen.

**Verbindungen**, alle vom prüfenden Rechner aus. Von sich aus spricht das Programm nur Domain Controller und Zertifizierungsstellen der eigenen Domäne an; weitere Ziele kommen nur hinzu, wenn sie im Profil als TLS-Endpunkt eingetragen sind:

| Ziel | Verbindung | Wozu |
|---|---|---|
| Domain Controller | LDAP (TCP 389) mit Windows-Anmeldung, signiert und verschlüsselt | Konfiguration der PKI (Zertifizierungsstellen, Vorlagen, NTAuth), Domain Controller, Konten mit Dienstprinzipalnamen, krbtgt |
| Zertifizierungsstelle | RPC (TCP 135 und dynamische Ports) über `certutil.exe` aus System32, nur lesende Befehle (`-getreg`, mit „Ausgestellte Zertifikate“ zusätzlich `-view`) | CA-Einstellungen; mit „Ausgestellte Zertifikate“ die CA-Datenbank |
| Zertifizierungsstelle | HTTP und HTTPS an `/certsrv/`, direkt ohne Proxy | Prüfen, ob die Web-Registrierung erreichbar ist (ESC8) |
| Domain Controller (LDAPS, TCP 636), Zertifizierungsstelle (HTTPS, TCP 443) und im Profil genannte Endpunkte | TLS-Handshake; für TLS 1.0/1.1 ein eigener ClientHello, der bewusst alte Verfahren (RC4, DES, 3DES) anbietet, bei unklarer Antwort eine Gegenprobe mit TLS 1.2 | Zertifikat und Protokolle der Endpunkte |
| dieser Rechner (nur IIS-Prüfung) | TLS zu den eigenen HTTPS-Bindungen | ausgehandeltes Verfahren je Website |

Dazu kommen die üblichen Verbindungen jedes Domänenrechners für Anmeldung und Namensauflösung (Kerberos, DNS).

**Was das Programm nicht tut**

- von sich aus keine Verbindung ins Internet: keine Telemetrie, keine Aktualisierungsprüfung, kein Nachladen von Zwischenzertifikaten (AIA) oder Sperrlisten beim TLS-Test. Ein im Profil eingetragener externer Endpunkt wird dagegen angesprochen
- keine Anmeldedaten: Es fragt keine Kennwörter ab und speichert keine; es läuft mit den Rechten des angemeldeten Benutzers
- keine Änderungen und keine Dienste, keine geplante Aufgabe, nichts bleibt im Hintergrund

**Was zu beachten ist**

- **Alarme möglich:** Der ClientHello mit alten Verfahren kann im Ereignisprotokoll des Servers oder in einem IDS als Alarm erscheinen.
- **Last auf der CA:** „Ausgestellte Zertifikate“ liest die ganze CA-Datenbank. Deshalb ist der Bereich standardmäßig aus und wird per Schalter eingeschaltet (Oberfläche: Kontrollkästchen „Ausgestellte Zertifikate“; Kommandozeile: `--mit-zertifikate` oder `Zertifikate` in `--pruefungen`); bei großen CAs außerhalb der Hauptzeit.
- **Lokal gelesen werden** Registry-Schlüssel zu Kryptografie, Schannel und Kerberos, BitLocker über WMI, die IIS-Konfiguration (`applicationHost.config`) und die Kryptografie-Funktionen von Windows (CNG).
- **Der Bericht ist vertraulich:** Er enthält Schwachstellen, Dienstkonten und, mit „Ausgestellte Zertifikate“, die Namen aller Zertifikatinhaber. Der Berichtsordner bekommt eigene Rechte (ausführender Benutzer, SYSTEM, Administratoren); auf FAT/exFAT warnt das Programm, weil es dort keine Rechte gibt. Für die Weitergabe `--ohne-namen` verwenden: Das ersetzt **nur** Dienstkonten und Zertifikatinhaber, Server-, CA-, Vorlagen- und Kundennamen sowie der prüfende Benutzer bleiben stehen.
- **Kein Dauerbetrieb:** Ein Lauf als geplante Aufgabe ist nicht vorgesehen; jeder Lauf legt einen weiteren vertraulichen Bericht ab.

---

## Installation

Unter **[Releases](../../releases)** gibt es zwei Varianten:

| Datei | Wofür |
|---|---|
| `MVC-PQC-Check-<Version>.msi` | Installation nach *Programme* mit Startmenü-Eintrag. Empfohlen: Dort ist das Programm vor Veränderung geschützt |
| `MVC-PQC-Check-<Version>-portable.zip` | in einen **eigenen, leeren und geschützten Ordner** entpacken und `MVC-PQC-Check.exe` starten; nicht aus *Downloads* oder einer Freigabe |

Zu jedem Release gehört `SHA256SUMS.txt` zum Prüfen der Downloads.

**Startprüfung:** Das Programm prüft beim Start seine Signatur und seinen Ordner. Es startet nicht, wenn die Signatur ungültig ist (Datei verändert), fremde DLL-Dateien daneben liegen oder es als Administrator aus einem Ordner läuft, in den normale Benutzer schreiben dürfen. Eine unsignierte Datei meldet es.

**Signatur:** Die Release-Dateien sind nicht signiert; das Programm meldet das beim Start. Zum Prüfen der Downloads die SHA-256-Prüfsumme mit `SHA256SUMS.txt` aus dem Release vergleichen, zum Beispiel mit `Get-FileHash MVC-PQC-Check-<Version>-portable.zip`.

### Voraussetzungen

- Windows 10/11 oder Windows Server 2016 und neuer (64 Bit)
- Rechner ist **Mitglied der Domäne**, Anmeldung mit einem Domänenkonto

| Prüfung | Benötigte Rechte |
|---|---|
| CA, Vorlagen, Kerberos, TLS | normales Domänenkonto (Leserechte) |
| Ausgestellte Zertifikate | auf der CA „Zertifikate ausstellen und verwalten“ oder CA-Administrator |
| Dieser Rechner (BitLocker), IIS | „Als Administrator ausführen“ |

### Selbst bauen

Siehe [docs/ENTWICKLUNG.md](docs/ENTWICKLUNG.md) (.NET 10, `dotnet build`, `dotnet test`).

---

## Bedienung

**Sprache:** Programm, Meldungen und Berichte gibt es auf Deutsch und Englisch. Standard ist die Anzeigesprache von Windows: Englisch bei englischem System, sonst Deutsch. Umschalten mit `--sprache de` bzw. `--sprache en` (auch `--language`) oder über die Sprachauswahl im Fenster. Sie schaltet die Oberfläche sofort um; ein schon angezeigtes Ergebnis behält seine Sprache, die neue gilt ab der nächsten Prüfung. Die Auswahl wird nicht gespeichert; `MVC-PQC-Check.exe --sprache en` ohne weitere Parameter startet die Oberfläche auf Englisch. Der Bericht erscheint in der Sprache, in der die Prüfung lief. Dateinamen, JSON, CBOM und Parameter sind in beiden Sprachen gleich.

1. `MVC-PQC-Check.exe` starten.
2. **Profil** anlegen: Name, Zertifizierungsstelle (leer = alle) und weitere TLS-Endpunkte, **Profil speichern**.
3. Prüfungen auswählen und **Prüfung starten**. „Ausgestellte Zertifikate“ ist standardmäßig aus und muss bei Bedarf angehakt werden.
4. Ergebnis in der Übersicht ansehen, **Excel öffnen** oder **Bericht (HTML) öffnen**.

Ohne Domäne ausprobieren: **Demodaten anzeigen** (nur erfundene Beispielwerte).

Profile liegen unter `%APPDATA%\MVC Computertechnik\PQC-Check\Profile`; bei der portablen Fassung zusätzlich in einem Ordner `Profile` neben der EXE.

### Ohne Oberfläche

```
MVC-PQC-Check.exe --profil "Beispiel GmbH" --ausgabe D:\Berichte
MVC-PQC-Check.exe --kunde "Beispiel GmbH" --ca CA01 --tls web01.example.local:443 --pruefungen CA,Vorlagen,Tls
MVC-PQC-Check.exe --kunde "Beispiel GmbH" --mit-zertifikate --ohne-namen
MVC-PQC-Check.exe --sprache en --profil "Beispiel GmbH"
MVC-PQC-Check.exe --hilfe
```

Ohne `--pruefungen` laufen alle Bereiche außer „Ausgestellte Zertifikate“; `--pruefungen Alle` schließt sie ein.

| Rückgabewert | Bedeutung |
|---|---|
| 0 | vollständig geprüft, keine kritischen Befunde |
| 1 | kritische Befunde gefunden |
| 2 | Fehler |
| 3 | falsche Parameter |
| 4 | nicht vollständig geprüft, keine kritischen Befunde in den geprüften Bereichen |

### Ergebnis

Pro Lauf entsteht ein Ordner `<Kunde>_PQC-Check_<Datum>` mit Excel (Übersicht und Blätter je Bereich), HTML-Bericht, JSON, CSV und CBOM (`*_CBOM.cdx.json`, z. B. für CBOMkit).

---

## Grenzen

- **Frühe Fassung.** Eine frühere Fassung lief in einer echten Umgebung; die Korrekturen der Fassung 0.4.0 sind nur mit erfundenen Daten und Unit-Tests abgesichert. Ergebnisse vor Entscheidungen von Hand nachprüfen.
- **Kein vollständiger AD-CS-Sicherheitstest.** Die ESC-Prüfungen decken häufige Fehlkonfigurationen ab. Für eine vollständige Prüfung eignen sich [Locksmith](https://www.powershellgallery.com/packages/Locksmith) oder Certipy. Schwerpunkt dieses Programms ist die Post-Quanten-Bereitschaft der Windows-PKI.
- **Nicht Teil der Prüfung** (steht auch in jedem Bericht): ESC5, ESC7, ESC9/10, ESC13, ESC15, ESC16, EPA der Web-Registrierung, alle Cipher-Suites eines Endpunkts, SSL 3.0, ML-KEM je Endpunkt, STARTTLS, weitere Domänen, Gruppengrößen.
- **ML-KEM je TLS-Verbindung** kann Windows derzeit nicht abfragen.
- **Empfehlungen** zu Änderungen an der CA oder an Schannel sind als Change zu planen (Neustart des CA-Dienstes bzw. des Servers); den Befehl nennt der Bericht nur in den Details.
- **Versionsangaben** (Patchstände, KB-Nummern) sind mit Quelle und Abrufdatum im Code und unten belegt. Die Jahre 2030/2035 folgen dem EU-Fahrplan der NIS-Kooperationsgruppe; diese Quelle ist hier nicht nachgeprüft.
- Eine unabhängige Sicherheitsprüfung durch Dritte steht aus (siehe [docs/SICHERHEIT.md](docs/SICHERHEIT.md)).

### Quellen der Versionsangaben (abgerufen 07.12.2026)

| Angabe im Programm | Quelle |
|---|---|
| ML-DSA in AD CS: Windows Server 2025 ab KB5087539 (12.05.2026, Build 26100.32860), Clients Windows 11 24H2/25H2 ab KB5067036 | [KB5087539](https://support.microsoft.com/kb/5087539), [What is ML-DSA support in AD CS?](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/ml-dsa-overview) (Stand 20.05.2026) |
| ML-KEM/ML-DSA in CNG: Windows 11 24H2/25H2 und Windows Server 2025 ab November-Update 2025 (KB5068861, 11.11.2025; Vorschau KB5067036, 28.10.2025) | [Post-Quantum Cryptography APIs Now Generally Available on Microsoft Platforms](https://techcommunity.microsoft.com/blog/microsoft-security-blog/post-quantum-cryptography-apis-now-generally-available-on-microsoft-platforms/4469093), [KB5068861](https://support.microsoft.com/en-us/topic/november-11-2025-kb5068861-os-build-26100-7171-24e553d1-2338-433e-9cc3-61733148530c) |
| Hybrider ML-KEM-Schlüsselaustausch in Schannel: Windows 11 24H2/25H2 ab 26100.8524/26200.8524 (KB5089573, 26.05.2026), 26H1 ab 28000.2340 (KB5095091, 23.06.2026), Windows Server 2025 ab 26100.33158 (KB5099536, 14.07.2026) | [Windows, TLS 1.3 and Post Quantum Crypto FAQ](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389) (Fassung 2.0 vom 28.09.2026), [KB5099536](https://support.microsoft.com/kb/5099536) |
| Namen der TLS-Gruppen (x25519_mlkem768, secp256r1_mlkem768, secp384r1_mlkem1024, mlkem512/768/1024), standardmäßig aus | [TLS Supported Groups in Windows 11 versions 24H2, Windows Server 2025, and later](https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later) (Stand 20.10.2026) |

## Geplant

- [ ] BitLocker-Stärke aller Clients (über Intune bzw. Graph)
- [ ] Erreichbarkeit der Sperrlisten (CRL/AIA)
- [ ] Ausgehandelte TLS-Gruppe (ML-KEM ja/nein) je Verbindung, sobald Windows sie abfragbar macht
- [ ] Mehrere Server über WinRM einsammeln (nur lesend)
- [ ] Vergleich zweier Läufe (Fortschritt der Umstellung)
- [ ] Anleitung: ML-DSA-Test-CA mit Windows Server 2025

---

## Sicherheit

Sicherheitslücken bitte **nicht** als öffentliches Issue melden, sondern vertraulich über **Security → „Report a vulnerability“**. Details in [SECURITY.md](SECURITY.md), Prüfbericht des Codes in [docs/SICHERHEIT.md](docs/SICHERHEIT.md).

## Autoren

Marko Vinogradac und Danijel Grgić, MVC Computertechnik

## Lizenz

MIT, siehe [LICENSE](LICENSE). © 2026 Marko Vinogradac, Danijel Grgić (MVC Computertechnik).

Das MVC-Logo unter `assets/` und das daraus abgeleitete Programmsymbol sind nicht Teil der MIT-Lizenz.
