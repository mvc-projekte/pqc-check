using System.IO;
using System.Runtime.InteropServices;
using MVC.PqcCheck.Core;
using MVC.PqcCheck.Core.Export;

namespace MVC.PqcCheck.App;

/// <summary>
/// Betrieb ohne Oberfläche, z. B. auf Servern ohne Desktop.
/// Rückgabewerte: 0 = vollständig geprüft, keine kritischen Befunde; 1 = kritische Befunde; 2 = Fehler; 3 = falsche Parameter;
/// 4 = nicht vollständig geprüft (mindestens eine Prüfung ist ausgefallen), keine kritischen Befunde in den geprüften Bereichen.
/// </summary>
internal static class Headless
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AttachConsole(int processId);

    private const int AttachParentProcess = -1;

    /// <summary>Hilfe in der aktuellen Sprache (Parameter bleiben deutsch, englische Aliase in der englischen Fassung).</summary>
    private static string Hilfe => L.En ? HilfeEn : HilfeDe;

    private const string HilfeDe = """
        MVC PQC-Check – Kryptografie-Inventur (nur lesend)

        Aufruf ohne Parameter startet die Oberfläche.

        Parameter:
          --profil <Pfad oder Name>   Kundenprofil (JSON) verwenden
          --kunde <Name>              Kundenname für den Bericht
          --ca <Name[,Name]>          nur diese Zertifizierungsstellen prüfen
          --dc <Server>               bestimmten Domain Controller verwenden
          --tls <Server:Port[,...]>   zusätzliche TLS-Endpunkte
          --pruefungen <Liste>        CA,Vorlagen,Zertifikate,Kerberos,Tls,Lokal,Iis
                                      (Standard: alle außer Zertifikate; „Alle“ = mit Zertifikate)
          --mit-zertifikate           „Ausgestellte Zertifikate“ zusätzlich prüfen (standardmäßig aus)
          --ausgabe <Ordner>          Ausgabeordner für den Bericht (der Berichtsordner bekommt
                                      Rechte nur für Sie, SYSTEM und Administratoren)
          --ohne-namen                Dienstkonten und Zertifikatinhaber/Antragsteller durch Nummern
                                      ersetzen (teilweise: Server-, CA-, Vorlagen- und Kundennamen
                                      sowie der prüfende Benutzer bleiben im Bericht)
          --grosse-gruppen <Liste>    weitere Gruppen (SID oder DOMÄNE\Gruppe), die wie
                                      „Domänen-Benutzer“ bewertet werden, z. B. „Alle Mitarbeiter“
          --demo                      Bericht mit Beispieldaten erzeugen
          --sprache de|en             Sprache der Ausgabe und des Berichts (Standard: Systemsprache)
          --hilfe                     diese Hilfe

        Rückgabewert: 0 = vollständig geprüft, keine kritischen Befunde, 1 = kritische Befunde,
                      2 = Fehler, 3 = falsche Parameter, 4 = nicht vollständig geprüft

        Hinweise: Der Bericht enthält Schwachstellen, Dienstkonten und – mit „Zertifikate“ – die Namen
        aller Zertifikatinhaber. „Zertifikate“ liest die ganze CA-Datenbank (Last auf der CA, braucht
        Verwaltungsrechte) und ist deshalb standardmäßig aus; einschalten mit --mit-zertifikate.

        Beispiel:
          MVC-PQC-Check.exe --kunde "Beispiel GmbH" --ca CA01 --tls web01.example.local:443 --ausgabe D:\Berichte
        """;

    private const string HilfeEn = """
        MVC PQC-Check – cryptography inventory (read-only)

        Running without parameters starts the user interface.

        Parameters:
          --profile <path or name>    use a customer profile (JSON)
          --kunde <name>              customer name for the report
          --ca <name[,name]>          check only these certification authorities
          --dc <server>               use a specific domain controller
          --tls <server:port[,...]>   additional TLS endpoints
          --checks <list>             CA,Vorlagen,Zertifikate,Kerberos,Tls,Lokal,Iis
                                      (default: all except Zertifikate; "Alle" = including Zertifikate)
          --with-issued               also check "Issued certificates" (off by default)
          --output <folder>           output folder for the report (the report folder gets
                                      permissions only for you, SYSTEM and Administrators)
          --no-names                  replace service accounts and certificate holders/requesters
                                      with numbers (partial: server, CA, template and customer names
                                      and the checking user remain in the report)
          --large-groups <list>       further groups (SID or DOMAIN\group) rated like
                                      "Domain Users", e.g. "All Staff"
          --demo                      create a report with demo data
          --language de|en            language of the output and the report (default: system language)
          --help                      this help

        Exit code: 0 = completely checked, no critical findings, 1 = critical findings,
                   2 = error, 3 = invalid parameters, 4 = not completely checked

        Notes: The report contains vulnerabilities, service accounts and – with "Zertifikate" – the names
        of all certificate holders. "Zertifikate" reads the entire CA database (load on the CA, requires
        administrative permissions) and is therefore off by default; enable it with --with-issued.

        Example:
          MVC-PQC-Check.exe --kunde "Example Ltd" --ca CA01 --tls web01.example.local:443 --output D:\Reports
        """;

    public static int Run(string[] args, StartupGuard.Result guard)
    {
        AttachConsole(AttachParentProcess);
        Console.WriteLine();
        foreach (var w in guard.Warnings) Console.WriteLine(L.T($"WARNUNG: {w}", $"WARNING: {w}"));
        if (guard.Block)
        {
            foreach (var p in guard.Problems) Console.Error.WriteLine(L.T($"SICHERHEIT: {p}", $"SECURITY: {p}"));
            return 2;
        }
        try
        {
            var opt = Parse(args);
            if (opt is null)
            {
                Console.WriteLine(Hilfe);
                return 3;
            }
            if (opt.Help)
            {
                Console.WriteLine(Hilfe);
                return 0;
            }

            CheckResult result;
            if (opt.Demo)
            {
                result = DemoData.Create();
            }
            else
            {
                var progress = new ConsoleProgress();
                result = PqcChecker.Run(opt.Profile, opt.Areas, progress);
            }

            var files = ReportWriter.WriteAll(result, opt.Output);
            Console.WriteLine();
            if (files.Warnung.Length > 0) Console.WriteLine(L.T($"WARNUNG: {files.Warnung}", $"WARNING: {files.Warnung}"));
            Console.WriteLine(L.T($"Gesamturteil: {result.Gesamturteil}", $"Overall result: {result.Gesamturteil}"));
            Console.WriteLine(L.T(
                $"Nicht geprüft: {result.Count(Rating.NichtGeprueft)}   Kritisch: {result.Count(Rating.Kritisch)}   Handeln: {result.Count(Rating.Handeln)}   Hinweis: {result.Count(Rating.Hinweis)}   OK: {result.Count(Rating.OK)}   nicht quantensicher: {result.CountNotQuantumSafe()}",
                $"Not checked: {result.Count(Rating.NichtGeprueft)}   Critical: {result.Count(Rating.Kritisch)}   Action: {result.Count(Rating.Handeln)}   Note: {result.Count(Rating.Hinweis)}   OK: {result.Count(Rating.OK)}   not quantum-safe: {result.CountNotQuantumSafe()}"));
            Console.WriteLine($"Excel: {files.Excel}");
            Console.WriteLine($"HTML : {files.Html}");
            Console.WriteLine($"CBOM : {files.Cbom}");
            return ExitCode(result);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(L.T($"FEHLER: {ex.Message}", $"ERROR: {ex.Message}"));
            return 2;
        }
    }

    /// <summary>Kritische Befunde gehen vor; sonst zeigt 4, dass nicht alles geprüft werden konnte.</summary>
    internal static int ExitCode(CheckResult result) => result.ExitCode;

    private sealed class ConsoleProgress : IProgress<string>
    {
        public void Report(string value) => Console.WriteLine(value);
    }

    internal sealed class Options
    {
        public CheckProfile Profile { get; set; } = new();
        public CheckAreas Areas { get; set; } = CheckAreas.Standard;
        public string Output { get; set; } = DefaultOutput;
        public bool Demo { get; set; }
        public bool Help { get; set; }
    }

    internal static string DefaultOutput =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "MVC PQC-Check");

    internal static Options? Parse(string[] args)
    {
        var o = new Options();
        var mitZertifikate = false;
        for (var i = 0; i < args.Length; i++)
        {
            var a = args[i].ToLowerInvariant().TrimStart('-', '/');
            string Next() => i + 1 < args.Length ? args[++i] : throw new ArgumentException(L.T($"Wert fehlt für {args[i]}", $"Value missing for {args[i]}"));
            switch (a)
            {
                case "hilfe" or "help" or "h" or "?":
                    o.Help = true;
                    break;
                case "demo":
                    o.Demo = true;
                    break;
                case "profil" or "profile":
                    var p = Next();
                    var path = File.Exists(p) ? p : ProfileStore.List().FirstOrDefault(e => e.Name.Equals(p, StringComparison.OrdinalIgnoreCase))?.Path;
                    if (path is null) throw new FileNotFoundException(L.T($"Profil nicht gefunden: {p}", $"Profile not found: {p}"));
                    var loaded = ProfileStore.Load(path);
                    // bereits gesetzte Einzelangaben nicht überschreiben
                    loaded.CaNamen.AddRange(o.Profile.CaNamen);
                    loaded.ZusaetzlicheTlsEndpunkte.AddRange(o.Profile.ZusaetzlicheTlsEndpunkte);
                    if (o.Profile.Kunde.Length > 0) loaded.Kunde = o.Profile.Kunde;
                    if (o.Profile.DomainController.Length > 0) loaded.DomainController = o.Profile.DomainController;
                    loaded.GrosseGruppen.AddRange(o.Profile.GrosseGruppen);
                    loaded.OhneNamen |= o.Profile.OhneNamen;
                    o.Profile = loaded;
                    break;
                case "kunde":
                    o.Profile.Kunde = Next();
                    break;
                case "ca":
                    o.Profile.CaNamen.AddRange(ProfileStore.SplitList(Next()));
                    break;
                case "dc":
                    o.Profile.DomainController = Next();
                    break;
                case "tls":
                    o.Profile.ZusaetzlicheTlsEndpunkte.AddRange(ProfileStore.SplitList(Next()));
                    break;
                case "pruefungen" or "prüfungen" or "checks":
                    o.Areas = ParseAreas(Next());
                    break;
                case "mit-zertifikate" or "mitzertifikate" or "with-issued":
                    mitZertifikate = true;
                    break;
                case "ohne-namen" or "ohnenamen" or "no-names":
                    o.Profile.OhneNamen = true;
                    break;
                case "grosse-gruppen" or "große-gruppen" or "large-groups":
                    o.Profile.GrosseGruppen.AddRange(ProfileStore.SplitList(Next()));
                    break;
                case "ausgabe" or "output":
                    o.Output = Next();
                    break;
                case "sprache" or "language":
                    var s = Next();
                    if (L.Parse(s) is not { } sprache)
                    {
                        Console.Error.WriteLine(L.T($"Ungültige Sprache: {s} (erlaubt: de, en)", $"Invalid language: {s} (allowed: de, en)"));
                        return null;
                    }
                    // in der Regel schon beim Start gesetzt (App.OnStartup), hier für Aufrufe ohne diesen Weg
                    L.SetDefault(sprache);
                    break;
                default:
                    Console.Error.WriteLine(L.T($"Unbekannter Parameter: {args[i]}", $"Unknown parameter: {args[i]}"));
                    return null;
            }
        }
        // unabhängig von der Reihenfolge zu --pruefungen
        if (mitZertifikate) o.Areas |= CheckAreas.Zertifikate;
        return o;
    }

    internal static CheckAreas ParseAreas(string text) => Pruefbereiche.Parse(text);
}
