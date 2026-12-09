namespace MVC.PqcCheck.Core;

/// <summary>
/// Erstellt aus den Befunden einen Fahrplan: was sofort, was 2027, was bis 2030 und was bis 2035 zu tun ist.
/// Zeitziele nach EU-Fahrplan der NIS-Kooperationsgruppe (Hochrisiko bis 2030, alles bis 2035).
/// </summary>
public static class Roadmap
{
    public const string TableName = "Fahrplan";

    private static readonly string[] PkiBereiche = [Bereich.Zertifizierungsstelle, Bereich.Vorlagen, Bereich.Zertifikate, Bereich.Tls, Bereich.Iis];

    public static ReportTable Build(IReadOnlyCollection<Finding> findings)
    {
        var t = new ReportTable(TableName, "Zeitraum", "Maßnahme", "Betroffen", "Bereich", "Warum");

        // 0) Was nicht geprüft werden konnte, zuerst nachholen – sonst fehlt der Fahrplan für diese Bereiche
        foreach (var g in findings.Where(f => f.Bewertung == Rating.NichtGeprueft).GroupBy(f => f.Bereich).OrderBy(g => Array.IndexOf(Bereich.Reihenfolge, g.Key)))
        {
            t.Add("Zuerst", "Nicht geprüfte Prüfungen nachholen", g.Count(), g.Key, "Ohne diese Prüfung ist das Ergebnis des Bereichs unvollständig.");
        }

        // 1) Sofort / nächste Wochen: heutige Schwachstellen
        foreach (var (rating, zeit) in new[] { (Rating.Kritisch, "Sofort"), (Rating.Handeln, "Nächste Wochen") })
        {
            foreach (var g in findings.Where(f => f.Bewertung == rating).GroupBy(f => (f.Bereich, f.Pruefung)).OrderBy(g => Array.IndexOf(Bereich.Reihenfolge, g.Key.Bereich)))
            {
                t.Add(zeit, $"Beheben: {g.Key.Pruefung}", g.Count(), g.Key.Bereich,
                    rating == Rating.Kritisch ? "Heute ausnutzbare Schwachstelle." : "Schwachstelle oder veraltete Einstellung.");
            }
        }

        // 2) 2027: Vorbereitung
        t.Add("2027", "Kryptografie-Inventur regelmäßig wiederholen (z. B. vierteljährlich mit diesem Programm)", 1, "Alle",
            "Grundlage jeder Umstellung; zeigt den Fortschritt.");

        var templates = findings.Count(f => f.Pruefung == "Vorlage für ML-DSA vorbereitet?");
        if (templates > 0)
            t.Add("2027", "Zertifikatvorlagen als Kopie mit Schlüsselspeicheranbieter (KSP) und Kompatibilität ab Server 2008 anlegen", templates, Bereich.Vorlagen,
                "Nur solche Vorlagen können später ML-DSA ausstellen.");

        var rsa2048 = findings.Count(f => f.Bewertung == Rating.Hinweis && f.Wert.Contains("RSA 2048", StringComparison.OrdinalIgnoreCase));
        if (rsa2048 > 0)
            t.Add("2027", "Neue Zertifikate mit RSA 3072 ausstellen", rsa2048, "PKI", "BSI empfiehlt mindestens 3000 Bit; Übergangslösung bis ML-DSA.");

        var caOld = findings.Count(f => f.Pruefung == "Betriebssystem des CA-Servers" && f.Quantensicher == QuantumSafe.Nein);
        var caNew = findings.Count(f => f.Pruefung == "Betriebssystem des CA-Servers" && f.Wert.Contains("2025", StringComparison.OrdinalIgnoreCase));
        if (caOld > 0 || caNew == 0)
            t.Add("2027", "Test-CA mit ML-DSA auf Windows Server 2025 im Labor aufbauen (Root + Sub-CA)", 1, Bereich.Zertifizierungsstelle,
                "Eine bestehende CA lässt sich nicht auf ML-DSA umstellen; es braucht eine neue Hierarchie.");

        if (findings.Any(f => f.Pruefung == "Hybrider TLS-Schlüsselaustausch (ML-KEM) aktiviert" && f.Quantensicher == QuantumSafe.Nein))
            t.Add("2027", "Hybriden ML-KEM-Schlüsselaustausch in Schannel testen und aktivieren (TLS 1.3)", 1, Bereich.Lokal,
                "Schützt Verbindungen schon heute gegen „jetzt mitschneiden, später entschlüsseln“.");

        if (findings.Any(f => f.Pruefung == "Windows kann ML-KEM und ML-DSA (CNG)" && f.Quantensicher == QuantumSafe.Nein))
            t.Add("2027", "Windows-Systeme auf Windows 11 24H2/25H2 bzw. Windows Server 2025 mit aktuellen Updates bringen", 1, Bereich.Lokal,
                "Erst diese Versionen können ML-KEM und ML-DSA.");

        t.Add("2027", "Hersteller von Geräten ohne PQC-Unterstützung anfragen (Firewall, Drucker, NAS, Spezialgeräte)", 1, "Alle",
            "Ältere Geräte können neue Zertifikate oft nicht prüfen.");

        // 3) Bis 2030: Hochrisiko-Bereiche
        var pki = findings.Count(f => f.Quantensicher == QuantumSafe.Nein && PkiBereiche.Contains(f.Bereich));
        if (pki > 0)
            t.Add("Bis 2030", "Zertifikate und TLS auf quantensichere Verfahren umstellen (neue ML-DSA-CA, Parallelbetrieb)", pki, "PKI / TLS",
                "EU-Fahrplan: Hochrisiko-Bereiche bis Ende 2030.");

        // 4) Bis 2035: Rest
        var rest = findings.Count(f => f.Quantensicher == QuantumSafe.Nein && !PkiBereiche.Contains(f.Bereich));
        t.Add("Bis 2035", "Übrige Systeme umstellen und alte CA-Hierarchie geordnet abschalten", Math.Max(rest, 1), "Alle",
            "EU-Fahrplan: alle Systeme bis Ende 2035.");

        return t;
    }
}
