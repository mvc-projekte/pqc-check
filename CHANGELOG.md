# Änderungen

## 0.5.1 – noch nicht veröffentlicht (Pakete)
- **NuGet-Pakete:** `System.DirectoryServices` und `System.Management` (mit `System.CodeDom`) von 10.0.0 auf 10.0.16, den aktuellen Stand der .NET-10-Reihe (LTS); Lockdateien von Core, App und Tests nachgezogen. Die Prüfungen und Berichte sind unverändert
- **Dependabot:** Sprünge auf eine neue Hauptversion der `System.*`-Pakete werden nicht mehr vorgeschlagen, solange das Projekt auf .NET 10 zielt
- Datum von 0.5.0 berichtigt (veröffentlicht am 17.12.2026)

## 0.5.0 – 17.12.2026 (Englisch)
- **Englisch:** Oberfläche, Konsole und Hilfe, Startprüfung, Befunde und Empfehlungen, Fahrplan, Excel-, HTML- und CSV-Bericht gibt es jetzt auch auf Englisch. Standard ist die Anzeigesprache von Windows (Englisch nur bei englischem System, sonst Deutsch); umschalten mit `--sprache de|en` (auch `--language`) oder in der Oberfläche. Der Bericht wird in der Sprache geschrieben, in der die Prüfung lief
- **Unverändert maschinenlesbar:** Dateinamen, JSON-Feldnamen und -Werte, CBOM, Profilfelder und Parameter sind in beiden Sprachen gleich
- **README auf Englisch** als Startseite, deutsche Fassung in `README.de.md`; Sicherheitsbericht auch auf Englisch (`docs/SECURITY-REVIEW.md`), `SECURITY.md` zweisprachig
- Installer: deutsche README wird mitinstalliert, Link auf das neue Repository, Texte zweisprachig

## 0.4.0 – 09.12.2026 (Korrekturen, Information vor dem Lauf)
- **„Ausgestellte Zertifikate“ standardmäßig aus:** Der Bereich liest die ganze CA-Datenbank und schreibt die Namen aller Zertifikatinhaber in den Bericht. Einschalten über das Kontrollkästchen, `--mit-zertifikate` oder `Zertifikate` bzw. `Alle` in `--pruefungen`. Ohne `--pruefungen` laufen alle übrigen Bereiche
- **Bericht nennt die Prüfbereiche einzeln** (z. B. „CA, Vorlagen, Kerberos, Tls, Lokal, Iis“); `--pruefungen` lehnt Zahlen statt Namen ab
- **README neu** mit Abschnitt „Vor dem Lauf“: welche Verbindungen das Programm aufbaut (LDAP, RPC 135, HTTP/HTTPS zur CA, TLS mit eigenem ClientHello) und welche Alarme möglich sind
- **Lizenz:** reiner MIT-Text; Autoren Marko Vinogradac und Danijel Grgić (MVC Computertechnik). Der Hinweis zum Logo steht in der README
- **Unsigniert mit Prüfsummen:** Die Release-Dateien werden nicht signiert; README und Sicherheitsempfehlungen verweisen auf `SHA256SUMS.txt`
- **„Nicht geprüft“ statt Schweigen:** neue Bewertung für ausgefallene Prüfungen (keine AD-Verbindung, CA nicht erreichbar, keine Rechte, Zeitüberschreitung, Fehler). Steht in Bericht, Excel und Oberfläche ganz oben; Gesamturteil „Nicht vollständig geprüft“; Fahrplan beginnt mit „Zuerst: nachholen“; neuer Rückgabewert 4
- **TLS 1.0/1.1:** eigener ClientHello statt Windows-Client – das Ergebnis hängt nicht mehr davon ab, ob der Prüfrechner die alten Protokolle noch kann; keine eindeutige Antwort = „Nicht geprüft“, Ablehnung wird als OK mit Grund angezeigt
- **Vorlagenrechte (ESC1–ESC4):** außer den festen Gruppen werden alle nicht privilegierten Gruppen gemeldet („Gruppe prüfen“); große eigene Gruppen über `GrosseGruppen` im Profil bzw. `--grosse-gruppen` benennbar; Besitzer der Vorlage, Schreibrechte auf einzelne Attribute und ESC3 Bedingung 2 werden ausgewertet; fehlende Zugriffsliste = „Nicht geprüft“
- **CA-Server 2025:** nicht mehr „quantensicher: Ja“ allein wegen des Namens, sondern Hinweis auf den nötigen Patchstand
- **TLS ohne Nachladen:** Kettenprüfung beim TLS-Test und bei der Abfrage der Web-Registrierung lädt keine Zwischenzertifikate (AIA) und keine Sperrlisten aus dem Netz
- **Empfehlungen als Change:** Änderungen an der CA (ESC6, ESC11, Signatur-Hash) und an SCHANNEL sind als Change mit Neustart gekennzeichnet; `certutil -setreg` steht nur noch in den Details
- **Versionsangaben belegt und berichtigt:** Mindest-Builds für ML-KEM in Schannel auf die allgemein verteilten Updates korrigiert (Windows 11 26100/26200.8524 statt 8514, 26H1 28000.2340 statt 2173; 8514 und 2173 waren Insider-Builds); Quellen mit Datum im Code und in der README
- **Zweitprüfung eingearbeitet:** TLS-Probe meldet „SSL 3.0“ nur bei Antwort SSL 3.0 oder älter; beendete Verbindung und unklare Alerts nur mit TLS-1.2-Gegenprobe als „abgelehnt“; Tabellenwertung zeigt Kritisch vor „Nicht geprüft“; nicht auflösbare große Gruppen und nicht gefundene CA-Namen (`--ca`) als „Nicht geprüft“; Kerberos-Wert 0 oder nur Zusatzbits nicht mehr OK; nicht auswertbare CA-/Root-/NTAuth-Zertifikate als „Nicht geprüft“; Web-Registrierung ohne Proxy, Zeitüberschreitung = „Nicht geprüft“; Berichtsordner prüft auch den Besitzer, Bericht geht bei Rechtefehlern nie verloren; fester Abschnitt „Nicht Teil der Prüfung“ in HTML und Excel
- **Bericht schützen:** Berichtsordner mit eigenen Rechten (nur Benutzer, SYSTEM, Administratoren); Option „ohne Namen“ (`--ohne-namen`) ersetzt Dienstkonten und Zertifikatinhaber durch Nummern; Hinweis, wenn der Bericht Namen aller Zertifikatinhaber enthält

## 0.3.0 – 04.12.2026 (PKI & Post-Quantum Readiness)
- **Windows-Kryptografie:** fragt Windows (CNG) direkt, ob ML-KEM, ML-DSA und SLH-DSA verfügbar sind (ersetzt die ungenaue Prüfung nach Build-Nummer)
- **Schannel:** Patchstand für hybriden ML-KEM-Schlüsselaustausch, konfigurierte TLS-Gruppen (Gruppenrichtlinie/lokal), TLS 1.3, Cipher-Suites aus der Gruppenrichtlinie
- **Kryptografie-Anbieter:** alte CAPI-Anbieter und registrierte CNG-Anbieter
- **CA-Server:** Betriebssystem (ML-DSA nur mit Windows Server 2025)
- **IIS:** HTTPS-Bindungen, Zertifikat je Website und tatsächlich ausgehandeltes Verfahren
- **Fahrplan:** Sofort / Nächste Wochen / 2027 / bis 2030 / bis 2035 – im Bericht ganz oben und als Excel-Blatt
- **CBOM-Export** im Standard CycloneDX 1.6 (`*_CBOM.cdx.json`) zur Weiterverarbeitung mit anderen Werkzeugen
- Pipeline prüft zusätzlich einen echten Windows Server 2025

## 0.2.2 – 03.12.2026 (Sicherheit portable Version)
- DLL-Suchpfad beim Start auf System32 beschränkt, Arbeitsordner aus der Suche entfernt
- Startsperre, wenn fremde DLL-Dateien neben der EXE liegen
- Startsperre, wenn das Programm als Administrator aus einem für Benutzer beschreibbaren Ordner läuft
- Selbstprüfung der Authenticode-Signatur beim Start: veränderte Datei startet nicht, unsignierte Datei zeigt einen Hinweis
- NuGet-Pakete über Lockdateien festgeschrieben (Restore im Locked-Mode)
- Pipeline testet Oberfläche und Startsperren auf Windows

## 0.2.1 – 03.12.2026 (Sicherheit)
- Domain Controller aus dem Profil muss zur eigenen Domäne gehören (Schutz vor Umleitung der Anmeldung)
- `certutil.exe` nur noch mit vollem Pfad aus System32
- CSV-Export gegen Formel-Injection geschützt
- LDAP signiert und verschlüsselt, Eingaben (Server, Endpunkte) werden geprüft
- HTML-Bericht mit strenger Content-Security-Policy
- Pipeline gehärtet: minimale Rechte, Secrets nur beim Signieren, Aktionen gepinnt, Schwachstellenprüfung der Pakete, Dependabot, SHA-256-Prüfsummen
- `SECURITY.md` und Prüfbericht `docs/SICHERHEIT.md`

## 0.2.0 – 03.12.2026
- Neu als .NET-10-Programm: eine EXE (self-contained), keine PowerShell-Skripte mehr
- Oberfläche (WPF) im MVC-Design mit Kundenprofilen, Abbrechen-Knopf, Filter und Detailansicht
- Dieselbe EXE läuft mit Parametern ohne Oberfläche (Server, geplante Aufgaben) und liefert einen Rückgabewert
- Auslieferung als portable ZIP und als MSI, Signatur über die Build-Pipeline vorbereitet
- Automatische Tests und Build über GitHub Actions

## 0.1.0 – 03.12.2026
- Erste Version als PowerShell-Skripte (ersetzt durch 0.2.0)
