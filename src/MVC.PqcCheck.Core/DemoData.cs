namespace MVC.PqcCheck.Core;

/// <summary>Beispieldaten für Vorführung, Videos und Tests – nur erfundene Namen (example.local).</summary>
public static class DemoData
{
    /// <summary>Datum im Format der aktuellen Sprache (wie in echten Befunden).</summary>
    private static string D(int y, int m, int d) => Fmt.Date(new DateTime(y, m, d));

    public static CheckResult Create()
    {
        var bis = L.T("gültig bis", "valid until");
        var ab3072 = L.T("Neue Zertifikate mit 3072 Bit ausstellen.", "Issue new certificates with 3072 bits.");
        var f = new List<Finding>
        {
            new(Bereich.Zertifizierungsstelle, "DEMO-CA01 (ca01.example.local)", L.T("CA-Zertifikat", "CA certificate"), $"RSA 2048 · sha256RSA · {bis} {D(2031, 3, 14)}",
                Rating.Hinweis, QuantumSafe.Nein, ab3072 + " " + KeyRater.PqcTipp,
                L.T("RSA 2048 Bit – heute noch sicher, BSI empfiehlt mindestens 3000 Bit", "RSA 2048 bits – still secure today, BSI recommends at least 3000 bits")),
            new(Bereich.Zertifizierungsstelle, "DEMO-CA01", L.T("Antragsteller darf alternativen Namen frei wählen (ESC6)", "Enrollee may freely choose the subject alternative name (ESC6)"),
                L.T("nicht gesetzt", "not set"), Rating.OK),
            new(Bereich.Zertifizierungsstelle, "DEMO-CA01 (ca01.example.local)", L.T("Web-Registrierung über HTTP (ESC8)", "Web enrollment over HTTP (ESC8)"),
                L.T("erreichbar (http://ca01.example.local/certsrv/)", "reachable (http://ca01.example.local/certsrv/)"),
                Rating.Kritisch, QuantumSafe.None, L.T("Web-Registrierung abschalten, wenn nicht benötigt. Sonst nur HTTPS mit EPA.",
                                                       "Disable web enrollment if it is not needed. Otherwise use HTTPS with EPA only.")),
            new(Bereich.Zertifizierungsstelle, "DEMO-ROOT", L.T("Root-CA (im AD vertraut)", "Root CA (trusted in AD)"), $"RSA 4096 · sha256RSA · {bis} {D(2036, 1, 1)}",
                Rating.OK, QuantumSafe.Nein, KeyRater.PqcTipp),
            new(Bereich.Vorlagen, "Webserver-Demo (WebServerDemo)", L.T("Antragsteller wählt Namen selbst + Anmeldung möglich (ESC1)", "Enrollee supplies the subject + authentication possible (ESC1)"),
                L.T("registrieren dürfen: EXAMPLE\\Domänen-Benutzer", "enrollment rights: EXAMPLE\\Domain Users"),
                Rating.Kritisch, QuantumSafe.None, L.T("Registrierungsrecht auf eine kleine Gruppe beschränken.", "Restrict enrollment rights to a small group.")),
            new(Bereich.Vorlagen, "Computer (Machine)", Texte.MlDsaVorlage, L.T("Vorlagen-Version 1 (alter Kryptografie-Anbieter)", "Template version 1 (legacy cryptographic provider)"),
                Rating.Hinweis, QuantumSafe.Nein, L.T("Kopie mit Kompatibilität ab Windows Server 2008 (KSP) anlegen.",
                                                      "Create a copy with compatibility Windows Server 2008 or later (KSP).")),
            new(Bereich.Zertifikate, "DEMO-CA01 – Computer", L.T("Gültige Zertifikate je Vorlage", "Valid certificates per template"),
                L.T($"412 Stück · RSA 2048 · letzter Ablauf {D(2027, 11, 2)}", $"412 certificates · RSA 2048 · last expiry {D(2027, 11, 2)}"),
                Rating.Hinweis, QuantumSafe.Nein, ab3072),
            new(Bereich.Zertifikate, "DEMO-CA01 – AltDrucker", L.T("Gültige Zertifikate je Vorlage", "Valid certificates per template"),
                L.T($"6 Stück · RSA 1024 · letzter Ablauf {D(2027, 6, 30)}", $"6 certificates · RSA 1024 · last expiry {D(2027, 6, 30)}"),
                Rating.Kritisch, QuantumSafe.Nein, L.T("Neu ausstellen mit mindestens 3072 Bit.", "Reissue with at least 3072 bits.")),
            new(Bereich.Kerberos, L.T("Dienstkonto svc-sql", "Service account svc-sql"), L.T("Kerberos-Verschlüsselung / Kennwortalter", "Kerberos encryption / password age"),
                L.T($"nicht gesetzt · Kennwort gesetzt {D(2019, 5, 12)}", $"not set · password set {D(2019, 5, 12)}"),
                Rating.Handeln, QuantumSafe.None, L.T("AES 256 für das Konto aktivieren und Kennwort neu setzen.", "Enable AES 256 for the account and reset the password.")),
            new(Bereich.Kerberos, "DC DC01", L.T("Erlaubte Kerberos-Verschlüsselung", "Allowed Kerberos encryption"), "AES128, AES256", Rating.OK, QuantumSafe.Ja),
            new(Bereich.Tls, "dc01.example.local:636", L.T("Server-Zertifikat", "Server certificate"), $"RSA 2048 · sha256RSA · {bis} {D(2027, 2, 20)}",
                Rating.Hinweis, QuantumSafe.Nein, ab3072),
            new(Bereich.Tls, "app01.example.local:443", L.T("Veraltetes Protokoll TLS 1.0 angeboten", "Outdated protocol TLS 1.0 offered"), L.T("ja", "yes"),
                Rating.Handeln, QuantumSafe.None, L.T("TLS 1.0 auf dem Server deaktivieren.", "Disable TLS 1.0 on the server.")),
            new(Bereich.Lokal, "ADMIN01 C:", L.T("BitLocker-Verschlüsselung", "BitLocker encryption"), "XTS-AES 128", Rating.Hinweis, QuantumSafe.Nein,
                L.T("XTS-AES 256 empfohlen.", "XTS-AES 256 recommended.")),
            new(Bereich.Lokal, "ADMIN01", Texte.WindowsPqc, L.T("ML-KEM: ja · ML-DSA: ja", "ML-KEM: yes · ML-DSA: yes"), Rating.OK, QuantumSafe.Ja),
        };

        var nein = QuantumSafe.Nein.Text();
        var cas = new ReportTable(L.T("Zertifizierungsstellen", "Certification authorities"),
            L.T("Typ", "Type"), "Name", "Server", L.T("Schlüssel", "Key"), L.T("Signatur", "Signature"), L.T("Gültig ab", "Valid from"), L.T("Gültig bis", "Valid until"),
            L.T("Aussteller", "Issuer"), L.T("Quantensicher", "Quantum-safe"), L.T("Bewertung", "Rating"));
        cas.Add(L.T("Ausstellende CA", "Issuing CA"), "DEMO-CA01", "ca01.example.local", "RSA 2048", "sha256RSA", D(2021, 3, 14), D(2031, 3, 14), "CN=DEMO-ROOT", nein, Rating.Hinweis.Text());
        cas.Add(L.T("Root-CA (im AD vertraut)", "Root CA (trusted in AD)"), "DEMO-ROOT", "", "RSA 4096", "sha256RSA", D(2021, 1, 1), D(2036, 1, 1), "CN=DEMO-ROOT", nein, Rating.OK.Text());

        var bestand = new ReportTable(L.T("Zertifikatbestand", "Certificate inventory"),
            "CA", L.T("Vorlage", "Template"), L.T("Schlüssel", "Key"), L.T("Anzahl", "Count"), L.T("Nächster Ablauf", "Next expiry"), L.T("Letzter Ablauf", "Last expiry"),
            L.T("Quantensicher", "Quantum-safe"), L.T("Bewertung", "Rating"));
        bestand.Add("DEMO-CA01", "Computer", "RSA 2048", 412, D(2027, 1, 5), D(2027, 11, 2), nein, Rating.Hinweis.Text());
        bestand.Add("DEMO-CA01", "AltDrucker", "RSA 1024", 6, D(2027, 1, 30), D(2027, 6, 30), nein, Rating.Kritisch.Text());

        var assets = new List<CryptoAsset>
        {
            new("certificate", L.T("CA-Zertifikat DEMO-CA01", "CA certificate DEMO-CA01"), "AD CS DEMO-CA01 (ca01.example.local)", "RSA", 2048, "sha256RSA", "CN=DEMO-CA01", "CN=DEMO-ROOT",
                new DateTime(2021, 3, 14), new DateTime(2031, 3, 14)),
            new("certificate", "DEMO-ROOT", L.T("Active Directory: Root-CA (im AD vertraut)", "Active Directory: root CA (trusted in AD)"), "RSA", 4096, "sha256RSA", "CN=DEMO-ROOT", "CN=DEMO-ROOT",
                new DateTime(2021, 1, 1), new DateTime(2036, 1, 1)),
            new("algorithm", "Computer (RSA 2048)", L.T("AD CS DEMO-CA01: ausgestellte Zertifikate", "AD CS DEMO-CA01: issued certificates"), "RSA", 2048, Count: 412),
            new("protocol", "TLS dc01.example.local:636", "dc01.example.local:636", ProtocolVersion: "TLS 1.2", CipherSuite: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
            new("algorithm", L.T("ML-KEM (Schlüsselaustausch, FIPS 203)", "ML-KEM (key exchange, FIPS 203)"), "ADMIN01: Windows CNG", "ML-KEM"),
        };
        f.Add(new(Bereich.Lokal, "ADMIN01", Texte.HybriderTls,
            L.T("nicht aktiviert (Windows-Standard): curve25519, nistP256, nistP384 (Standard)", "not enabled (Windows default): curve25519, nistP256, nistP384 (default)"),
            Rating.Handeln, QuantumSafe.Nein, L.T("Per Gruppenrichtlinie „ECC Curve Order“ ML-KEM-Gruppen aktivieren – vorher testen.",
                                                  "Enable ML-KEM groups via the Group Policy setting “ECC Curve Order” – test first.")));
        f.Add(new(Bereich.Zertifizierungsstelle, "DEMO-CA01 (ca01.example.local)", Texte.CaBetriebssystem, "Windows Server 2019 Standard 10.0 (17763)",
            Rating.Info, QuantumSafe.Nein, L.T("ML-DSA-Zertifikate kann AD CS nur auf Windows Server 2025 ausstellen.",
                                               "AD CS can issue ML-DSA certificates only on Windows Server 2025.")));
        var sorted = PqcChecker.Sort(f);

        return new CheckResult
        {
            Meta = new CheckMeta
            {
                Kunde = L.T("Demo GmbH (Beispieldaten)", "Demo GmbH (demo data)"),
                Rechner = "ADMIN01",
                Benutzer = "EXAMPLE\\demo",
                Pruefungen = "Demo",
                Domaene = "DC=example,DC=local",
            },
            Findings = sorted,
            Tables = [Roadmap.Build(sorted), cas, bestand],
            Assets = assets,
        };
    }
}
