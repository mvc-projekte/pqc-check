namespace MVC.PqcCheck.Core;

/// <summary>
/// Erstellt aus den Befunden einen Fahrplan: was sofort, was 2027, was bis 2030 und was bis 2035 zu tun ist.
/// Zeitziele nach EU-Fahrplan der NIS-Kooperationsgruppe (Hochrisiko bis 2030, alles bis 2035).
/// </summary>
public static class Roadmap
{
    /// <summary>Name der Fahrplan-Tabelle in der aktuellen Sprache (Blattname in Excel, wird im HTML-Bericht wiedererkannt).</summary>
    public static string TableName => L.T("Fahrplan", "Roadmap");

    private static string[] PkiBereiche => [Bereich.Zertifizierungsstelle, Bereich.Vorlagen, Bereich.Zertifikate, Bereich.Tls, Bereich.Iis];

    public static ReportTable Build(IReadOnlyCollection<Finding> findings)
    {
        var t = new ReportTable(TableName,
            L.T("Zeitraum", "Period"), L.T("Maßnahme", "Measure"), L.T("Betroffen", "Affected"), L.T("Bereich", "Area"), L.T("Warum", "Reason"));
        var alle = L.T("Alle", "All");
        var pkiBereiche = PkiBereiche;

        // 0) Was nicht geprüft werden konnte, zuerst nachholen – sonst fehlt der Fahrplan für diese Bereiche
        foreach (var g in findings.Where(f => f.Bewertung == Rating.NichtGeprueft).GroupBy(f => f.Bereich).OrderBy(g => Array.IndexOf(Bereich.Reihenfolge, g.Key)))
        {
            t.Add(L.T("Zuerst", "First"), L.T("Nicht geprüfte Prüfungen nachholen", "Repeat the checks that were not run"), g.Count(), g.Key,
                L.T("Ohne diese Prüfung ist das Ergebnis des Bereichs unvollständig.", "Without this check, the result for the area is incomplete."));
        }

        // 1) Sofort / nächste Wochen: heutige Schwachstellen
        foreach (var (rating, zeit) in new[] { (Rating.Kritisch, L.T("Sofort", "Immediately")), (Rating.Handeln, L.T("Nächste Wochen", "Next few weeks")) })
        {
            foreach (var g in findings.Where(f => f.Bewertung == rating).GroupBy(f => (f.Bereich, f.Pruefung)).OrderBy(g => Array.IndexOf(Bereich.Reihenfolge, g.Key.Bereich)))
            {
                t.Add(zeit, L.T($"Beheben: {g.Key.Pruefung}", $"Fix: {g.Key.Pruefung}"), g.Count(), g.Key.Bereich,
                    rating == Rating.Kritisch
                        ? L.T("Heute ausnutzbare Schwachstelle.", "Vulnerability that can be exploited today.")
                        : L.T("Schwachstelle oder veraltete Einstellung.", "Vulnerability or outdated setting."));
            }
        }

        // 2) 2027: Vorbereitung
        t.Add("2027", L.T("Kryptografie-Inventur regelmäßig wiederholen (z. B. vierteljährlich mit diesem Programm)",
                          "Repeat the cryptography inventory regularly (e.g. quarterly with this program)"), 1, alle,
            L.T("Grundlage jeder Umstellung; zeigt den Fortschritt.", "Basis of every migration; shows the progress."));

        // Wiedererkennung über Texte.* – Befunde und Fahrplan entstehen in derselben Sprache
        var templates = findings.Count(f => f.Pruefung == Texte.MlDsaVorlage);
        if (templates > 0)
            t.Add("2027", L.T("Zertifikatvorlagen als Kopie mit Schlüsselspeicheranbieter (KSP) und Kompatibilität ab Server 2008 anlegen",
                              "Create copies of the certificate templates with a key storage provider (KSP) and compatibility Windows Server 2008 or later"),
                templates, Bereich.Vorlagen,
                L.T("Nur solche Vorlagen können später ML-DSA ausstellen.", "Only such templates can issue ML-DSA certificates later."));

        var rsa2048 = findings.Count(f => f.Bewertung == Rating.Hinweis && f.Wert.Contains("RSA 2048", StringComparison.OrdinalIgnoreCase));
        if (rsa2048 > 0)
            t.Add("2027", L.T("Neue Zertifikate mit RSA 3072 ausstellen", "Issue new certificates with RSA 3072"), rsa2048, "PKI",
                L.T("BSI empfiehlt mindestens 3000 Bit; Übergangslösung bis ML-DSA.", "BSI recommends at least 3000 bits; interim solution until ML-DSA."));

        var caOld = findings.Count(f => f.Pruefung == Texte.CaBetriebssystem && f.Quantensicher == QuantumSafe.Nein);
        var caNew = findings.Count(f => f.Pruefung == Texte.CaBetriebssystem && f.Wert.Contains("2025", StringComparison.OrdinalIgnoreCase));
        if (caOld > 0 || caNew == 0)
            t.Add("2027", L.T("Test-CA mit ML-DSA auf Windows Server 2025 im Labor aufbauen (Root + Sub-CA)",
                              "Set up a test CA with ML-DSA on Windows Server 2025 in the lab (root + subordinate CA)"), 1, Bereich.Zertifizierungsstelle,
                L.T("Eine bestehende CA lässt sich nicht auf ML-DSA umstellen; es braucht eine neue Hierarchie.",
                    "An existing CA cannot be migrated to ML-DSA; a new hierarchy is required."));

        if (findings.Any(f => f.Pruefung == Texte.HybriderTls && f.Quantensicher == QuantumSafe.Nein))
            t.Add("2027", L.T("Hybriden ML-KEM-Schlüsselaustausch in Schannel testen und aktivieren (TLS 1.3)",
                              "Test and enable hybrid ML-KEM key exchange in Schannel (TLS 1.3)"), 1, Bereich.Lokal,
                L.T("Schützt Verbindungen schon heute gegen „jetzt mitschneiden, später entschlüsseln“.",
                    "Protects connections today against “harvest now, decrypt later”."));

        if (findings.Any(f => f.Pruefung == Texte.WindowsPqc && f.Quantensicher == QuantumSafe.Nein))
            t.Add("2027", L.T("Windows-Systeme auf Windows 11 24H2/25H2 bzw. Windows Server 2025 mit aktuellen Updates bringen",
                              "Bring Windows systems to Windows 11 24H2/25H2 or Windows Server 2025 with current updates"), 1, Bereich.Lokal,
                L.T("Erst diese Versionen können ML-KEM und ML-DSA.", "Only these versions support ML-KEM and ML-DSA."));

        t.Add("2027", L.T("Hersteller von Geräten ohne PQC-Unterstützung anfragen (Firewall, Drucker, NAS, Spezialgeräte)",
                          "Contact manufacturers of devices without PQC support (firewalls, printers, NAS, special devices)"), 1, alle,
            L.T("Ältere Geräte können neue Zertifikate oft nicht prüfen.", "Older devices often cannot validate new certificates."));

        // 3) Bis 2030: Hochrisiko-Bereiche
        var pki = findings.Count(f => f.Quantensicher == QuantumSafe.Nein && pkiBereiche.Contains(f.Bereich));
        if (pki > 0)
            t.Add(L.T("Bis 2030", "By 2030"), L.T("Zertifikate und TLS auf quantensichere Verfahren umstellen (neue ML-DSA-CA, Parallelbetrieb)",
                                                  "Migrate certificates and TLS to quantum-safe algorithms (new ML-DSA CA, parallel operation)"), pki, "PKI / TLS",
                L.T("EU-Fahrplan: Hochrisiko-Bereiche bis Ende 2030.", "EU roadmap: high-risk areas by the end of 2030."));

        // 4) Bis 2035: Rest
        var rest = findings.Count(f => f.Quantensicher == QuantumSafe.Nein && !pkiBereiche.Contains(f.Bereich));
        t.Add(L.T("Bis 2035", "By 2035"), L.T("Übrige Systeme umstellen und alte CA-Hierarchie geordnet abschalten",
                                              "Migrate the remaining systems and decommission the old CA hierarchy in an orderly manner"), Math.Max(rest, 1), alle,
            L.T("EU-Fahrplan: alle Systeme bis Ende 2035.", "EU roadmap: all systems by the end of 2035."));

        return t;
    }
}
