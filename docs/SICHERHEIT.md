[English](SECURITY-REVIEW.md) | **Deutsch**

# Sicherheitsprüfung MVC PQC-Check

| | |
|---|---|
| Geprüfte Version | 0.2.0 (Commit 23659b5), Korrekturen in 0.2.1 und 0.2.2 |
| Datum | 03.12.2026 |
| Methode | Code-Review aller Quelldateien und der Build-Pipeline; Orientierung an OWASP Top 10 (2021), OWASP Desktop App Security Top 10, OWASP CI/CD Security Top 10 und CWE |
| Grenzen | Kein Penetrationstest der laufenden Anwendung, kein Test gegen eine echte Domäne. Eine unabhängige Prüfung durch Dritte wird empfohlen, bevor das Programm breit verteilt wird. |

## Ergebnis in Kürze

Das Programm hat eine **kleine Angriffsfläche**: Es liest nur, nimmt keine Netzwerkverbindungen an, speichert keine Kennwörter und überträgt nichts nach außen. Gefunden wurden **zwei Schwachstellen mit mittlerem Risiko** und mehrere Härtungspunkte. Sie sind in 0.2.1 behoben.

## Befunde und Korrekturen

| Nr. | Befund | Risiko | Referenz | Status |
|---|---|---|---|---|
| S-01 | Im Profil eingetragener Domain Controller wurde nicht geprüft. Ein untergeschobenes Profil hätte die Windows-Anmeldung (NTLM/Kerberos) an einen fremden Server schicken können. | **Mittel** | CWE-522, OWASP A07 | **Behoben:** Der Server muss ein Domain Controller der eigenen Domäne sein, sonst bricht das Programm ab. |
| S-02 | `certutil.exe` wurde ohne Pfad gestartet. Eine gleichnamige Datei im Programm- oder Arbeitsordner (z. B. Downloads) wäre statt des Windows-Programms gelaufen. | **Mittel** | CWE-427, OWASP A08 | **Behoben:** Aufruf mit vollem Pfad aus `System32`. |
| S-03 | CSV-Export ohne Schutz vor Formel-Injection. Werte aus fremden Zertifikaten (z. B. `=HYPERLINK(...)`) wären in Excel als Formel ausgeführt worden. | Niedrig | CWE-1236, OWASP A03 | **Behoben:** Werte, die mit `= + - @` beginnen, werden entschärft. (Die Excel-Datei war nicht betroffen, sie speichert nur Text.) |
| S-04 | LDAP-Verbindung ohne ausdrückliches Signieren und Verschlüsseln. | Niedrig | CWE-319, OWASP A02 | **Behoben:** LDAP mit Negotiate, Signing und Sealing. |
| S-05 | Profil- und Parametereingaben (Servernamen, Endpunkte) ohne Prüfung. | Niedrig | CWE-20, OWASP A03 | **Behoben:** Nur gültige DNS-Namen/IP-Adressen und Ports 1–65535. |
| S-06 | HTML-Bericht ohne Content-Security-Policy. Inhalte waren bereits korrekt maskiert, eine zweite Schutzschicht fehlte. | Niedrig | CWE-79, OWASP A03 | **Behoben:** Strenge CSP (keine Skripte, keine externen Inhalte, kein Referrer). |
| S-07 | Build-Pipeline: Schreibrechte für alle Schritte, Signatur-Secrets für alle Schritte sichtbar, Fremd-Aktionen nur über veränderliche Tags eingebunden. | Mittel (Lieferkette) | OWASP CICD-SEC-1/3/5/8 | **Behoben:** Nur Leserechte, Schreibrecht nur im Release-Job; Secrets nur in den Signaturschritten; Aktionen auf feste Commits gepinnt; keine gespeicherten Git-Zugangsdaten. |
| S-08 | Keine automatische Prüfung der Abhängigkeiten auf bekannte Schwachstellen. | Niedrig | OWASP A06 | **Behoben:** `dotnet list package --vulnerable` bricht den Build ab; Dependabot für NuGet und GitHub Actions. |
| S-09 | Keine Prüfsummen für die Downloads. | Niedrig | OWASP A08 | **Behoben:** `SHA256SUMS.txt` am Release. |
| S-10 | Kein Verfahren zum Melden von Sicherheitslücken. | Info | — | **Behoben:** `SECURITY.md`. |
| S-11 | Portable EXE: Windows durchsucht den Programmordner nach DLLs. Eine untergeschobene DLL im selben Ordner (z. B. *Downloads*) hätte mit den Rechten des Programms laufen können – besonders kritisch bei „Als Administrator ausführen“. | **Mittel** | CWE-427, OWASP A08 | **Behoben (0.2.2):** DLL-Suchpfad beim Start auf System32 beschränkt; Start wird verweigert, wenn fremde DLLs neben der EXE liegen oder das Programm als Administrator aus einem für Benutzer beschreibbaren Ordner läuft. In der Pipeline auf Windows getestet. |
| S-12 | Keine Prüfung, ob die EXE nach dem Signieren verändert wurde. | Niedrig | CWE-494 | **Behoben (0.2.2):** Selbstprüfung der Authenticode-Signatur beim Start; veränderte Datei startet nicht, unsignierte zeigt einen Hinweis. |
| S-13 | NuGet-Abhängigkeiten nicht festgeschrieben. | Niedrig | OWASP A08, CICD-SEC-3 | **Behoben (0.2.2):** Lockdateien mit Prüfsummen, Wiederherstellen nur im Locked-Mode. |

## Geprüft und in Ordnung

| Thema | Ergebnis |
|---|---|
| Injection (LDAP, Befehle) | LDAP-Filter sind feste Texte; Eingaben fließen nicht in Filter. `certutil` wird mit einzelnen Argumenten gestartet (keine Shell). |
| Kryptografie | Keine eigene Kryptografie. TLS-Prüfung nimmt jedes Zertifikat an, um es **auswerten** zu können. Dabei werden keine Daten und keine Anmeldedaten gesendet. |
| HTTP-Prüfung der Web-Registrierung | Ohne Windows-Anmeldung (`UseDefaultCredentials = false`), daher kein Abgreifen von NTLM möglich. |
| Ausgabe | HTML vollständig maskiert; Excel nur als Text, keine Formeln aus Daten; Dateinamen bereinigt (kein Path Traversal). |
| Deserialisierung | Nur `System.Text.Json` in feste Klassen, keine Typangaben aus der Datei. |
| Rechte | Startet ohne Adminrechte (`asInvoker`). Adminrechte nur nötig, wenn BitLocker gelesen werden soll. |
| Datenschutz | Keine Telemetrie, keine Übertragung. Kennwörter werden weder gelesen noch gespeichert. |
| Fehlermeldungen | Keine Geheimnisse in Protokoll und Bericht. |

## Empfehlungen für den Betrieb

1. **Herkunft prüfen:** Die Release-Dateien sind nicht signiert. Nur Dateien aus dem Release verwenden und vor der Weitergabe die SHA-256-Prüfsumme mit `SHA256SUMS.txt` vergleichen.
2. **MSI bevorzugen:** Die installierte Version liegt in *Programme* und ist dort vor Veränderung geschützt. Die portable EXE nur aus einem geschützten Ordner starten, nicht aus *Downloads* oder einer Freigabe.
3. **Berichte schützen:** Berichte enthalten eine Schwachstellenliste. Nur in Ordnern mit eingeschränkten Rechten speichern und verschlüsselt weitergeben. Auf FAT/exFAT-Datenträgern (USB-Stick) gibt es keine Rechte; das Programm warnt dann.
4. **Lauf ankündigen:** Der TLS-Test bietet absichtlich alte Verfahren an und kann Alarme in Ereignisprotokollen oder einem IDS auslösen. Welche Verbindungen das Programm aufbaut, steht in der README unter „Vor dem Lauf“.
5. **Repository:** Für `main` einen Branch-Schutz mit Pflicht-Review und erfolgreichem Build einrichten; Private Vulnerability Reporting und Secret Scanning aktivieren.
6. **Unabhängige Prüfung:** Vor einer breiten Veröffentlichung einen externen Code-Review oder Pentest durchführen lassen.

## Nachprüfung 0.3.0

Neue Teile in 0.3.0 wurden nach denselben Regeln geprüft:

| Teil | Ergebnis |
|---|---|
| CNG-Abfrage (`bcrypt.dll`) | Nur Öffnen und Schließen eines Algorithmus, keine Schlüssel. DLL nur aus System32. |
| Schannel, Gruppenrichtlinien, Anbieter | Nur Lesen der Registry, nichts wird geändert. |
| IIS | Liest `applicationHost.config` und die HTTP.sys-Bindungen nur lesend; Zertifikate werden aus dem Speicher geöffnet, ohne privaten Schlüssel. Servernamen aus der Konfiguration werden vor dem TLS-Test geprüft. |
| CA-Server-Betriebssystem | Servername aus dem AD wird für die LDAP-Abfrage maskiert (Schutz vor LDAP-Injection). |
| CBOM-Export | Reines JSON über `System.Text.Json`, keine Fremdbibliothek. |

## Nachprüfung 0.4.0

| Teil | Ergebnis |
|---|---|
| Eigener ClientHello für TLS 1.0/1.1 (`LegacyTlsProbe`) | Sendet nur einen ClientHello an Endpunkte, die ohnehin geprüft werden, liest höchstens 16 Byte der Antwort und schließt die Verbindung; kein Handshake, keine Nutzdaten. Bei unklarer Ablehnung folgt eine Gegenprobe mit TLS 1.2 (ebenfalls nur ClientHello). **Achtung Betrieb:** Der ClientHello bietet bewusst alte Verfahren an (RC4, DES, 3DES, Camellia), damit ein Server, der TLS 1.0 kann, nicht nur mangels gemeinsamem Verfahren ablehnt. Das kann im Schannel-Ereignisprotokoll des Servers (z. B. Ereignis 36874/36888) oder in einem IDS/IPS als Alarm erscheinen. Vor dem Lauf beim Kunden ankündigen. |
| Kettenprüfung ohne Nachladen | TLS-Test, IIS-Test und Abfrage der Web-Registrierung laden keine Zwischenzertifikate (AIA) und keine Sperrlisten; die Web-Registrierung wird ohne Proxy direkt abgefragt. |
| Berichtsordner | Wird mit eigenen Rechten angelegt (Benutzer, SYSTEM, Administratoren, ohne Vererbung); Rechte und Besitzer werden zurückgelesen, sonst Warnung. Der Bericht selbst wird nie verworfen. |
| Option „ohne Namen“ | Ersetzt nur Dienstkonten und Zertifikatinhaber/Antragsteller. Server-, CA-, Vorlagen- und Kundennamen sowie der prüfende Benutzer und Rechner bleiben im Bericht. |
| Neue LDAP-Abfragen | Attributname zur schemaIDGUID (Filter mit maskierten Bytes) und SID der Stammdomäne – nur lesend. |
| „Ausgestellte Zertifikate“ standardmäßig aus | Der Bereich liest mit `certutil -view` die ganze CA-Datenbank und schreibt die Namen aller Zertifikatinhaber in den Bericht. Er läuft nur noch, wenn er eingeschaltet wird (Kontrollkästchen, `--mit-zertifikate`, `Zertifikate` oder `Alle` in `--pruefungen`). Weniger Last auf der CA, weniger personenbezogene Daten im Bericht. |

## Nachprüfung 0.5.0

| Teil | Ergebnis |
|---|---|
| Sprache (Deutsch/Englisch) | Neue Eingabe ist nur der Parameter `--sprache`/`--language`; erlaubt sind feste Werte (de, en und Schreibweisen davon), alles andere endet mit Rückgabewert 3. Sonst entscheidet die Anzeigesprache von Windows. Keine neuen Dateien, Verbindungen oder Rechte. |
| Berichte | Der Bericht wird in der Sprache der Prüfung geschrieben; Maskierung (HTML, CSV, Excel) unverändert. Dateinamen, JSON-Felder und -Werte sowie CBOM sind in beiden Sprachen gleich, damit Auswertungen nicht von der Sprache abhängen. |
| Logik an Texten | Stellen, die Befunde am Text wiedererkennen (Fahrplan, „Gruppe prüfen“, Tabellen im Bericht), nutzen gemeinsame zweisprachige Texte; Tests prüfen, dass der Fahrplan in beiden Sprachen gleich viele Einträge hat. |

## Verbleibendes Restrisiko

| Punkt | Bewertung |
|---|---|
| DLLs, die Windows **vor** dem Programmcode lädt | Bestimmte System-DLLs lädt Windows schon beim Start der EXE, bevor das Programm den Suchpfad einschränken kann. Das betrifft jede portable Windows-Anwendung. Abhilfe: Startsperre bei fremden DLLs, als Administrator nur aus geschützten Ordnern, für den Produktivbetrieb das MSI (Programme-Ordner, nur Administratoren können schreiben). Restrisiko: **niedrig**, setzt voraus, dass ein Angreifer bereits Dateien in den Ordner schreiben kann. |
