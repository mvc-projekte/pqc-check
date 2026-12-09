namespace MVC.PqcCheck.Core;

/// <summary>Beispieldaten für Vorführung, Videos und Tests – nur erfundene Namen (example.local).</summary>
public static class DemoData
{
    public static CheckResult Create()
    {
        var f = new List<Finding>
        {
            new(Bereich.Zertifizierungsstelle, "DEMO-CA01 (ca01.example.local)", "CA-Zertifikat", "RSA 2048 · sha256RSA · gültig bis 14.03.2031",
                Rating.Hinweis, QuantumSafe.Nein, "Neue Zertifikate mit 3072 Bit ausstellen. " + KeyRater.PqcTipp, "RSA 2048 Bit – heute noch sicher, BSI empfiehlt mindestens 3000 Bit"),
            new(Bereich.Zertifizierungsstelle, "DEMO-CA01", "Antragsteller darf alternativen Namen frei wählen (ESC6)", "nicht gesetzt", Rating.OK),
            new(Bereich.Zertifizierungsstelle, "DEMO-CA01 (ca01.example.local)", "Web-Registrierung über HTTP (ESC8)", "erreichbar (http://ca01.example.local/certsrv/)",
                Rating.Kritisch, QuantumSafe.None, "Web-Registrierung abschalten, wenn nicht benötigt. Sonst nur HTTPS mit EPA."),
            new(Bereich.Zertifizierungsstelle, "DEMO-ROOT", "Root-CA (im AD vertraut)", "RSA 4096 · sha256RSA · gültig bis 01.01.2036", Rating.OK, QuantumSafe.Nein, KeyRater.PqcTipp),
            new(Bereich.Vorlagen, "Webserver-Demo (WebServerDemo)", "Antragsteller wählt Namen selbst + Anmeldung möglich (ESC1)", "registrieren dürfen: EXAMPLE\\Domänen-Benutzer",
                Rating.Kritisch, QuantumSafe.None, "Registrierungsrecht auf eine kleine Gruppe beschränken."),
            new(Bereich.Vorlagen, "Computer (Machine)", "Vorlage für ML-DSA vorbereitet?", "Vorlagen-Version 1 (alter Kryptografie-Anbieter)",
                Rating.Hinweis, QuantumSafe.Nein, "Kopie mit Kompatibilität ab Windows Server 2008 (KSP) anlegen."),
            new(Bereich.Zertifikate, "DEMO-CA01 – Computer", "Gültige Zertifikate je Vorlage", "412 Stück · RSA 2048 · letzter Ablauf 02.11.2027",
                Rating.Hinweis, QuantumSafe.Nein, "Neue Zertifikate mit 3072 Bit ausstellen."),
            new(Bereich.Zertifikate, "DEMO-CA01 – AltDrucker", "Gültige Zertifikate je Vorlage", "6 Stück · RSA 1024 · letzter Ablauf 30.06.2027",
                Rating.Kritisch, QuantumSafe.Nein, "Neu ausstellen mit mindestens 3072 Bit."),
            new(Bereich.Kerberos, "Dienstkonto svc-sql", "Kerberos-Verschlüsselung / Kennwortalter", "nicht gesetzt · Kennwort gesetzt 12.05.2019",
                Rating.Handeln, QuantumSafe.None, "AES 256 für das Konto aktivieren und Kennwort neu setzen."),
            new(Bereich.Kerberos, "DC DC01", "Erlaubte Kerberos-Verschlüsselung", "AES128, AES256", Rating.OK, QuantumSafe.Ja),
            new(Bereich.Tls, "dc01.example.local:636", "Server-Zertifikat", "RSA 2048 · sha256RSA · gültig bis 20.02.2027",
                Rating.Hinweis, QuantumSafe.Nein, "Neue Zertifikate mit 3072 Bit ausstellen."),
            new(Bereich.Tls, "app01.example.local:443", "Veraltetes Protokoll TLS 1.0 angeboten", "ja", Rating.Handeln, QuantumSafe.None, "TLS 1.0 auf dem Server deaktivieren."),
            new(Bereich.Lokal, "ADMIN01 C:", "BitLocker-Verschlüsselung", "XTS-AES 128", Rating.Hinweis, QuantumSafe.Nein, "XTS-AES 256 empfohlen."),
            new(Bereich.Lokal, "ADMIN01", "Windows kann ML-KEM und ML-DSA (CNG)", "ML-KEM: ja · ML-DSA: ja", Rating.OK, QuantumSafe.Ja),
        };

        var cas = new ReportTable("Zertifizierungsstellen", "Typ", "Name", "Server", "Schlüssel", "Signatur", "Gültig ab", "Gültig bis", "Aussteller", "Quantensicher", "Bewertung");
        cas.Add("Ausstellende CA", "DEMO-CA01", "ca01.example.local", "RSA 2048", "sha256RSA", "14.03.2021", "14.03.2031", "CN=DEMO-ROOT", "Nein", "Hinweis");
        cas.Add("Root-CA (im AD vertraut)", "DEMO-ROOT", "", "RSA 4096", "sha256RSA", "01.01.2021", "01.01.2036", "CN=DEMO-ROOT", "Nein", "OK");

        var bestand = new ReportTable("Zertifikatbestand", "CA", "Vorlage", "Schlüssel", "Anzahl", "Nächster Ablauf", "Letzter Ablauf", "Quantensicher", "Bewertung");
        bestand.Add("DEMO-CA01", "Computer", "RSA 2048", 412, "05.01.2027", "02.11.2027", "Nein", "Hinweis");
        bestand.Add("DEMO-CA01", "AltDrucker", "RSA 1024", 6, "30.01.2027", "30.06.2027", "Nein", "Kritisch");

        var assets = new List<CryptoAsset>
        {
            new("certificate", "CA-Zertifikat DEMO-CA01", "AD CS DEMO-CA01 (ca01.example.local)", "RSA", 2048, "sha256RSA", "CN=DEMO-CA01", "CN=DEMO-ROOT",
                new DateTime(2021, 3, 14), new DateTime(2031, 3, 14)),
            new("certificate", "DEMO-ROOT", "Active Directory: Root-CA (im AD vertraut)", "RSA", 4096, "sha256RSA", "CN=DEMO-ROOT", "CN=DEMO-ROOT",
                new DateTime(2021, 1, 1), new DateTime(2036, 1, 1)),
            new("algorithm", "Computer (RSA 2048)", "AD CS DEMO-CA01: ausgestellte Zertifikate", "RSA", 2048, Count: 412),
            new("protocol", "TLS dc01.example.local:636", "dc01.example.local:636", ProtocolVersion: "TLS 1.2", CipherSuite: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
            new("algorithm", "ML-KEM (Schlüsselaustausch, FIPS 203)", "ADMIN01: Windows CNG", "ML-KEM"),
        };
        f.Add(new(Bereich.Lokal, "ADMIN01", "Hybrider TLS-Schlüsselaustausch (ML-KEM) aktiviert", "nicht aktiviert (Windows-Standard): curve25519, nistP256, nistP384 (Standard)",
            Rating.Handeln, QuantumSafe.Nein, "Per Gruppenrichtlinie „ECC Curve Order“ ML-KEM-Gruppen aktivieren – vorher testen."));
        f.Add(new(Bereich.Zertifizierungsstelle, "DEMO-CA01 (ca01.example.local)", "Betriebssystem des CA-Servers", "Windows Server 2019 Standard 10.0 (17763)",
            Rating.Info, QuantumSafe.Nein, "ML-DSA-Zertifikate kann AD CS nur auf Windows Server 2025 ausstellen."));
        var sorted = PqcChecker.Sort(f);

        return new CheckResult
        {
            Meta = new CheckMeta
            {
                Kunde = "Demo GmbH (Beispieldaten)",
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
