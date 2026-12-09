using System.Reflection;
using System.Runtime.InteropServices;

// Native Bibliotheken nur aus System32 laden (Schutz vor DLL-Unterschieben)
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace MVC.PqcCheck.Core;

/// <summary>Bewertung eines Befunds – aufsteigend nach Dringlichkeit.</summary>
public enum Rating
{
    Info = 0,
    OK = 1,
    Hinweis = 2,
    Handeln = 3,
    Kritisch = 4,

    /// <summary>
    /// Die Prüfung konnte nicht ausgeführt werden (keine Verbindung, keine Rechte, Fehler, Zeitüberschreitung).
    /// Steht ganz oben, weil sonst ein fehlender Befund wie „in Ordnung“ aussieht.
    /// </summary>
    NichtGeprueft = 5,
}

/// <summary>Ist das Verfahren gegen künftige Quantencomputer sicher?</summary>
public enum QuantumSafe
{
    None = 0,
    Ja = 1,
    Nein = 2,
}

[Flags]
public enum CheckAreas
{
    None = 0,
    CA = 1,
    Vorlagen = 2,
    Zertifikate = 4,
    Kerberos = 8,
    Tls = 16,
    Lokal = 32,
    Iis = 64,
    Alle = CA | Vorlagen | Zertifikate | Kerberos | Tls | Lokal | Iis,

    /// <summary>
    /// Standardauswahl: alles außer „Ausgestellte Zertifikate“. Dieser Bereich liest die ganze CA-Datenbank
    /// (Last auf der CA, Namen aller Zertifikatinhaber im Bericht) und läuft nur, wenn er ausdrücklich eingeschaltet wird.
    /// </summary>
    Standard = Alle & ~Zertifikate,
}

/// <summary>Auswahl der Prüfbereiche für die Kommandozeile.</summary>
public static class Pruefbereiche
{
    public const string Erlaubt = "CA, Vorlagen, Zertifikate, Kerberos, Tls, Lokal, Iis, Standard, Alle";

    /// <summary>
    /// Liest eine Liste wie „CA,Vorlagen,Tls“. Leere Liste = <see cref="CheckAreas.Standard"/> (ohne „Ausgestellte Zertifikate“).
    /// „Alle“ schließt „Ausgestellte Zertifikate“ ein, „Standard“ nicht.
    /// </summary>
    public static CheckAreas Parse(string? text)
    {
        var areas = CheckAreas.None;
        foreach (var part in (text ?? "").Split(['\r', '\n', ',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            // nur benannte Bereiche, keine Zahlen („4“), die Enum.TryParse sonst annimmt
            if (int.TryParse(part, out _) || !Enum.TryParse<CheckAreas>(part, true, out var a) || a == CheckAreas.None)
                throw new ArgumentException(L.T($"Unbekannte Prüfung: {part} (erlaubt: {Erlaubt})", $"Unknown check: {part} (allowed: {Erlaubt})"));
            areas |= a;
        }
        return areas == CheckAreas.None ? CheckAreas.Standard : areas;
    }

    /// <summary>Einzelne Bereiche für den Bericht, z. B. „CA, Vorlagen, Tls“ (nie nur „Standard“ oder „Alle“).</summary>
    public static string Text(CheckAreas areas) =>
        string.Join(", ", new[] { CheckAreas.CA, CheckAreas.Vorlagen, CheckAreas.Zertifikate, CheckAreas.Kerberos, CheckAreas.Tls, CheckAreas.Lokal, CheckAreas.Iis }
            .Where(a => areas.HasFlag(a)));
}

/// <summary>Namen der Prüfbereiche in der aktuellen Sprache (stehen im Befund und im Bericht).</summary>
public static class Bereich
{
    public static string Zertifizierungsstelle => L.T("Zertifizierungsstelle", "Certification authority");
    public static string Vorlagen => L.T("Zertifikatvorlagen", "Certificate templates");
    public static string Zertifikate => L.T("Ausgestellte Zertifikate", "Issued certificates");
    public static string Kerberos => "Kerberos";
    public static string Tls => L.T("TLS-Endpunkte", "TLS endpoints");
    public static string Lokal => L.T("Dieser Rechner", "This computer");
    public static string Iis => L.T("IIS (dieser Server)", "IIS (this server)");

    public static string[] Reihenfolge => [Zertifizierungsstelle, Vorlagen, Zertifikate, Kerberos, Tls, Lokal, Iis];
}

/// <summary>Was das Programm bewusst nicht prüft – steht fest in jedem Bericht, damit ein sauberer Bericht nicht mehr verspricht, als geprüft wurde.</summary>
public static class Grenzen
{
    public static string[] NichtTeilDerPruefung => L.En ? Englisch : Deutsch;

    private static readonly string[] Deutsch =
    [
        "ESC5: Rechte auf PKI-Objekte im AD (Container, CA-Computerkonto)",
        "ESC7: Verwaltungsrechte an der CA (ManageCA, ManageCertificates)",
        "ESC9/ESC10: Zertifikatbindung an Konten (StrongCertificateBindingEnforcement)",
        "ESC13: Ausstellungsrichtlinien mit Gruppenbindung; ESC15: Vorlagen der Version 1 mit Anwendungsrichtlinien; ESC16: Sicherheitserweiterung an der CA",
        "Erweiterter Schutz (EPA) der Web-Registrierung über HTTPS und Einschränkungen für Registrierungs-Agenten an der CA",
        "TLS: nur das ausgehandelte Verfahren und TLS 1.0/1.1 – nicht alle Cipher-Suites, SSL 3.0 nicht eigens, kein ML-KEM je Endpunkt, keine STARTTLS-Dienste",
        "Nur die aktuelle Domäne: weitere Domänen und vertrauende Gesamtstrukturen, Einstellungen einer Offline-Root-CA",
        "Größe von Gruppen (Mitglieder werden nicht aufgelöst; große Gruppen im Profil benennen)",
        "Für eine vollständige AD-CS-Sicherheitsprüfung eignen sich zusätzlich Locksmith oder Certipy",
    ];

    private static readonly string[] Englisch =
    [
        "ESC5: permissions on PKI objects in AD (containers, CA computer account)",
        "ESC7: administrative permissions on the CA (ManageCA, ManageCertificates)",
        "ESC9/ESC10: certificate mapping to accounts (StrongCertificateBindingEnforcement)",
        "ESC13: issuance policies linked to groups; ESC15: version 1 templates with application policies; ESC16: security extension on the CA",
        "Extended Protection (EPA) of web enrollment over HTTPS and enrollment agent restrictions on the CA",
        "TLS: only the negotiated parameters and TLS 1.0/1.1 – not all cipher suites, SSL 3.0 not separately, no ML-KEM per endpoint, no STARTTLS services",
        "Only the current domain: further domains and trusting forests, settings of an offline root CA",
        "Size of groups (members are not resolved; name large groups in the profile)",
        "For a complete AD CS security assessment, use Locksmith or Certipy in addition",
    ];
}

public static class EnumText
{
    public static string Text(this QuantumSafe q) => q switch
    {
        QuantumSafe.Ja => L.T("Ja", "Yes"),
        QuantumSafe.Nein => L.T("Nein", "No"),
        _ => "-",
    };

    public static string Text(this Rating r) => r switch
    {
        Rating.NichtGeprueft => L.T("Nicht geprüft", "Not checked"),
        Rating.Kritisch => L.T("Kritisch", "Critical"),
        Rating.Handeln => L.T("Handeln", "Action"),
        Rating.Hinweis => L.T("Hinweis", "Note"),
        _ => r.ToString(),
    };

    /// <summary>
    /// Schwerste Bewertung für Tabellenzeilen: Kritisch geht vor „Nicht geprüft“ (ein belegter kritischer Befund darf nicht
    /// hinter einer ausgefallenen Teilprüfung verschwinden); „Nicht geprüft“ geht vor Handeln und allem Leichteren.
    /// </summary>
    public static Rating MaxRating(this IEnumerable<Rating> ratings)
    {
        var max = Rating.Info;
        foreach (var r in ratings)
        {
            if (Rang(r) > Rang(max)) max = r;
        }
        return max;
    }

    private static int Rang(Rating r) => r switch
    {
        Rating.Kritisch => 6,
        Rating.NichtGeprueft => 5,
        _ => (int)r,
    };
}

/// <summary>Ein einzelner Befund der Prüfung.</summary>
public sealed record Finding(
    string Bereich,
    string Objekt,
    string Pruefung,
    string Wert,
    Rating Bewertung,
    QuantumSafe Quantensicher = QuantumSafe.None,
    string Empfehlung = "",
    string Details = "");

/// <summary>Einfache Tabelle für Excel/HTML (Spaltennamen sind Anzeigenamen).</summary>
public sealed class ReportTable
{
    public ReportTable(string name, params string[] columns)
    {
        Name = name;
        Columns = columns;
    }

    public string Name { get; }
    public string[] Columns { get; }
    public List<object?[]> Rows { get; } = [];

    public void Add(params object?[] values) => Rows.Add(values);
}

public sealed class CheckMeta
{
    public string Tool { get; set; } = "MVC PQC-Check";
    public string Version { get; set; } = AppInfo.Version;
    public string Kunde { get; set; } = "";
    public DateTime Datum { get; set; } = DateTime.Now;
    public string Rechner { get; set; } = Environment.MachineName;
    public string Benutzer { get; set; } = $"{Environment.UserDomainName}\\{Environment.UserName}";
    public string Pruefungen { get; set; } = "";
    public int DauerSekunden { get; set; }
    public string Domaene { get; set; } = "";

    /// <summary>Sprache, in der die Befunde erzeugt wurden; der Bericht wird in derselben Sprache geschrieben.</summary>
    public Language Sprache { get; set; } = L.Current;
}

public sealed class CheckResult
{
    public CheckMeta Meta { get; init; } = new();
    public List<Finding> Findings { get; init; } = [];
    public List<ReportTable> Tables { get; init; } = [];

    /// <summary>Gefundene Krypto-Bestandteile für den CBOM-Export (CycloneDX).</summary>
    public List<CryptoAsset> Assets { get; init; } = [];

    public int Count(Rating r) => Findings.Count(f => f.Bewertung == r);
    public int CountNotQuantumSafe() => Findings.Count(f => f.Quantensicher == QuantumSafe.Nein);

    /// <summary>Vollständig geprüft heißt: keine Prüfung ist ausgefallen.</summary>
    public bool Vollstaendig => Count(Rating.NichtGeprueft) == 0;

    /// <summary>
    /// Rückgabewert der Kommandozeile: 1 = kritische Befunde (geht vor), 4 = nicht vollständig geprüft, 0 = vollständig geprüft ohne kritische Befunde.
    /// (2 = Fehler und 3 = falsche Parameter setzt die Kommandozeile selbst.)
    /// </summary>
    public int ExitCode => Count(Rating.Kritisch) > 0 ? 1 : Vollstaendig ? 0 : 4;

    /// <summary>Befunde, deren Schwere von einer Gruppe abhängt, deren Größe das Programm nicht kennt.</summary>
    public int UngeklaerteGruppen => Findings.Count(f => f.Bewertung >= Rating.Handeln && f.Bewertung != Rating.NichtGeprueft
        && Texte.IstGruppePruefen(f.Pruefung));

    /// <summary>Gesamturteil in einem Satz – nie „in Ordnung“, wenn etwas nicht geprüft werden konnte.</summary>
    public string Gesamturteil => GesamturteilKern + (UngeklaerteGruppen > 0
        ? L.T($" · {UngeklaerteGruppen} Befunde mit ungeklärter Gruppe – prüfen", $" · {UngeklaerteGruppen} findings with an unresolved group – review")
        : "");

    private string GesamturteilKern =>
        Count(Rating.Kritisch) > 0
            ? L.T($"Kritische Befunde ({Count(Rating.Kritisch)})", $"Critical findings ({Count(Rating.Kritisch)})")
              + (Vollstaendig ? "" : L.T($" – außerdem nicht vollständig geprüft ({Count(Rating.NichtGeprueft)} Prüfungen ausgefallen)",
                                         $" – also not completely checked ({Count(Rating.NichtGeprueft)} checks failed)"))
        : !Vollstaendig ? L.T($"Nicht vollständig geprüft – {Count(Rating.NichtGeprueft)} Prüfungen konnten nicht ausgeführt werden",
                              $"Not completely checked – {Count(Rating.NichtGeprueft)} checks could not be run")
        : L.T("Keine kritischen Befunde in den geprüften Bereichen", "No critical findings in the checked areas");
}

/// <summary>Kundenprofil (wird als JSON gespeichert).</summary>
public sealed class CheckProfile
{
    public string Kunde { get; set; } = "";
    public List<string> CaNamen { get; set; } = [];
    public string DomainController { get; set; } = "";
    public List<string> ZusaetzlicheTlsEndpunkte { get; set; } = [];
    public int ZertifikateMaxAnzahl { get; set; } = 20000;
    public int TlsTimeoutMs { get; set; } = 4000;

    /// <summary>
    /// Zusätzliche Gruppen (SID), die wie „Domänen-Benutzer“ gelten, z. B. eine Gruppe „Alle Mitarbeiter“.
    /// Rechte dieser Gruppen auf Zertifikatvorlagen werden wie Rechte für jeden Benutzer bewertet.
    /// </summary>
    public List<string> GrosseGruppen { get; set; } = [];

    /// <summary>Konten- und Antragstellernamen im Bericht durch laufende Nummern ersetzen.</summary>
    public bool OhneNamen { get; set; }
}

public static class AppInfo
{
    public static string Version { get; } =
        typeof(AppInfo).Assembly.GetName().Version is { } v ? $"{v.Major}.{v.Minor}.{v.Build}" : "0.0.0";

    public static byte[]? GetLogoPng()
    {
        using var s = typeof(AppInfo).Assembly.GetManifestResourceStream("MVC.PqcCheck.Core.mvc-logo.png");
        if (s is null) return null;
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        return ms.ToArray();
    }
}

internal static class Fmt
{
    public static string Date(DateTime? d) => d is null ? "" : d.Value.ToString(L.En ? "yyyy-MM-dd" : "dd.MM.yyyy");

    public static string Key(string keyAlg, int? keySize) =>
        keyAlg.StartsWith("ML-DSA", StringComparison.OrdinalIgnoreCase) || keySize is null or 0 ? keyAlg : $"{keyAlg} {keySize}";

    public static string CnOf(string distinguishedName)
    {
        var m = System.Text.RegularExpressions.Regex.Match(distinguishedName ?? "", @"CN=([^,]+)");
        return m.Success ? m.Groups[1].Value : distinguishedName ?? "";
    }
}

/// <summary>Ein Krypto-Bestandteil (Zertifikat, Verfahren oder Protokoll) für die CBOM.</summary>
public sealed record CryptoAsset(
    string Kind,                 // "certificate", "algorithm", "protocol"
    string Name,
    string Location,
    string? KeyAlg = null,
    int? KeySize = null,
    string? SigAlg = null,
    string? Subject = null,
    string? Issuer = null,
    DateTime? NotBefore = null,
    DateTime? NotAfter = null,
    string? ProtocolVersion = null,
    string? CipherSuite = null,
    int Count = 1)
{
    public QuantumSafe Quantensicher =>
        (KeyAlg ?? "").StartsWith("ML-", StringComparison.OrdinalIgnoreCase) || (CipherSuite ?? "").Contains("MLKEM", StringComparison.OrdinalIgnoreCase)
            ? QuantumSafe.Ja
            : Kind == "protocol" && (CipherSuite ?? "").Length == 0 ? QuantumSafe.None : QuantumSafe.Nein;

    internal static CryptoAsset FromCert(CertInfo c, string location, string name) =>
        new("certificate", name, location, c.KeyAlg, c.KeySize, c.SigAlg, c.Subject, c.Issuer, c.NotBefore, c.NotAfter);
}
