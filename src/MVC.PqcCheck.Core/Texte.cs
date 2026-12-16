namespace MVC.PqcCheck.Core;

/// <summary>
/// Texte, die an mehreren Stellen gleich sein müssen, weil das Programm Befunde an ihrem Prüfungstext wiedererkennt
/// (Fahrplan, Gesamturteil, Demodaten). Nur hier ändern, nie an einer Stelle allein.
/// </summary>
public static class Texte
{
    public static string MlDsaVorlage => L.T("Vorlage für ML-DSA vorbereitet?", "Template prepared for ML-DSA?");
    public static string CaBetriebssystem => L.T("Betriebssystem des CA-Servers", "Operating system of the CA server");
    public static string HybriderTls => L.T("Hybrider TLS-Schlüsselaustausch (ML-KEM) aktiviert", "Hybrid TLS key exchange (ML-KEM) enabled");
    public static string WindowsPqc => L.T("Windows kann ML-KEM und ML-DSA (CNG)", "Windows supports ML-KEM and ML-DSA (CNG)");

    /// <summary>Endung von Befunden, deren Schwere von einer Gruppe abhängt, deren Größe das Programm nicht kennt.</summary>
    public static string GruppePruefen => L.T("Gruppe prüfen", "review group");

    /// <summary>Erkennt „… – Gruppe prüfen“ (deutsch wie bisher jede Endung „prüfen“) und „… – review group“.</summary>
    public static bool IstGruppePruefen(string pruefung) =>
        pruefung.EndsWith("prüfen", StringComparison.Ordinal) || pruefung.EndsWith("review group", StringComparison.Ordinal);
}
