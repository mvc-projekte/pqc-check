using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using MVC.PqcCheck.Core.Checks;

namespace MVC.PqcCheck.Core.Export;

/// <param name="Warnung">Leer, wenn der Berichtsordner mit engen Rechten angelegt werden konnte; sonst der Grund.</param>
public sealed record ReportFiles(string Ordner, string Excel, string Html, string Json, string Csv, string Cbom, string Warnung = "");

public static class ReportWriter
{
    /// <summary>Schreibt Excel, HTML, JSON und CSV in einen neuen Unterordner.</summary>
    public static ReportFiles WriteAll(CheckResult result, string outputFolder)
    {
        // Alle Berichte in der Sprache, in der die Befunde erzeugt wurden (Datei- und Ordnernamen bleiben in beiden Sprachen gleich)
        using var _ = L.Use(result.Meta.Sprache);
        var safe = Regex.Replace(result.Meta.Kunde ?? "", @"[^\w\-]+", "_").Trim('_');
        if (safe.Length == 0) safe = "Kunde";
        var dir = Path.Combine(outputFolder, $"{safe}_PQC-Check_{result.Meta.Datum:yyyyMMdd_HHmmss}");
        var warnung = CreateProtectedDirectory(dir);

        var files = new ReportFiles(
            dir,
            Path.Combine(dir, $"{safe}_PQC-Check.xlsx"),
            Path.Combine(dir, $"{safe}_PQC-Check.html"),
            Path.Combine(dir, $"{safe}_PQC-Check.json"),
            Path.Combine(dir, $"{safe}_Befunde.csv"),
            Path.Combine(dir, $"{safe}_CBOM.cdx.json"),
            warnung);

        ExcelExporter.Write(result, files.Excel);
        HtmlExporter.Write(result, files.Html);
        JsonExporter.Write(result, files.Json);
        CsvExporter.Write(result, files.Csv);
        CbomExporter.Write(result, files.Cbom);
        return files;
    }

    /// <summary>
    /// Der Bericht enthält Schwachstellen, Dienstkonten und Zertifikatinhaber. Darum bekommt der Berichtsordner
    /// eigene Rechte ohne Vererbung: nur der ausführende Benutzer, SYSTEM und die lokalen Administratoren.
    /// Gelingt das nicht (z. B. Dateisystem ohne Rechte), wird der Ordner normal angelegt und eine Warnung zurückgegeben.
    /// </summary>
    internal static string CreateProtectedDirectory(string dir)
    {
        var parent = Path.GetDirectoryName(Path.GetFullPath(dir));
        if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
        try
        {
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var me = WindowsIdentity.GetCurrent().User ?? throw new InvalidOperationException(L.T("Benutzer-SID unbekannt", "User SID unknown"));
            foreach (var sid in new[] { me, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) })
            {
                sec.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            }
            new DirectoryInfo(dir).Create(sec);
            // Nachprüfen: Dateisysteme ohne Rechte (FAT/exFAT, manche Netzlaufwerke) verwerfen die Rechte ohne Fehler
            return IsProtected(dir, sec.GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().Select(r => r.IdentityReference.Value).ToHashSet())
                ? ""
                : L.T("Die Rechte am Berichtsordner ließen sich nicht einschränken (Dateisystem ohne Rechteverwaltung?). Der Bericht enthält Schwachstellen – Ordner selbst schützen.",
                      "The permissions on the report folder could not be restricted (file system without permission management?). The report contains vulnerabilities – protect the folder yourself.");
        }
        catch (Exception ex)
        {
            // Der Bericht darf nicht verloren gehen: normal anlegen und warnen (scheitert auch das, bricht der Lauf mit Fehler ab)
            Directory.CreateDirectory(dir);
            return L.T($"Die Rechte am Berichtsordner konnten nicht eingeschränkt werden ({ex.Message}). Der Bericht enthält Schwachstellen – Ordner selbst schützen.",
                       $"The permissions on the report folder could not be restricted ({ex.Message}). The report contains vulnerabilities – protect the folder yourself.");
        }
    }

    /// <summary>
    /// Liest die Rechte zurück: ohne Vererbung, nur die erlaubten Konten und ein erlaubter Besitzer
    /// (gab es den Ordner schon, könnte ein fremder Besitzer die Rechte jederzeit ändern).
    /// </summary>
    internal static bool IsProtected(string dir, IReadOnlySet<string> allowedSids)
    {
        try
        {
            var actual = new DirectoryInfo(dir).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
            if (!actual.AreAccessRulesProtected) return false;
            if (actual.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !allowedSids.Contains(owner.Value)) return false;
            var rules = actual.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
            return rules.Count > 0 && rules.All(r => allowedSids.Contains(r.IdentityReference.Value));
        }
        catch
        {
            return false;
        }
    }
}

public static class JsonExporter
{
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() },
    };

    public static void Write(CheckResult result, string path)
    {
        var data = new
        {
            result.Meta,
            Befunde = result.Findings,
            Tabellen = result.Tables.Select(t => new
            {
                t.Name,
                Spalten = t.Columns,
                Zeilen = t.Rows.Select(r => r.Select(v => v?.ToString()).ToArray()),
            }),
        };
        File.WriteAllText(path, JsonSerializer.Serialize(data, Options), new UTF8Encoding(false));
    }
}

public static class CsvExporter
{
    public static void Write(CheckResult result, string path)
    {
        using var _ = L.Use(result.Meta.Sprache);
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(";", ExcelExporter.FindingColumns));
        foreach (var f in result.Findings)
        {
            sb.AppendLine(string.Join(";", new[] { f.Bereich, f.Objekt, f.Pruefung, f.Wert, f.Bewertung.Text(), f.Quantensicher.Text(), f.Empfehlung, f.Details }
                .Select(v => Csv.Escape(v))));
        }
        File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true));
    }
}

public static class HtmlExporter
{
    private static string E(object? s) => WebUtility.HtmlEncode(s?.ToString() ?? "");

    private const string KurzDe = """
        Dieser Bericht zeigt, welche Verschlüsselung im Netzwerk eingesetzt wird. <b>Kritisch</b> und <b>Handeln</b> sind heutige Schwachstellen.
        <b>Nicht quantensicher</b> heißt: heute sicher, aber künftige Quantencomputer könnten das Verfahren knacken. Die EU empfiehlt die Umstellung bis 2030, spätestens 2035.
        Das Programm hat nur gelesen und nichts verändert.
        """;

    private const string KurzEn = """
        This report shows which encryption is used in the network. <b>Critical</b> and <b>Action</b> are current vulnerabilities.
        <b>Not quantum-safe</b> means: secure today, but future quantum computers could break the algorithm. The EU recommends migrating by 2030, by 2035 at the latest.
        The program only read data and changed nothing.
        """;

    /// <summary>Spaltenköpfe der Befundtabelle im HTML-Bericht (Reihenfolge wie die Zellen unten).</summary>
    private static string[] BefundSpalten => L.En
        ? ["Rating", "Area", "Object", "Check", "Value", "Quantum-safe", "Recommendation"]
        : ["Bewertung", "Bereich", "Objekt", "Prüfung", "Wert", "Quantensicher", "Empfehlung"];

    public static void Write(CheckResult result, string path) =>
        File.WriteAllText(path, Render(result), new UTF8Encoding(true));

    private static string RenderTable(ReportTable? t, string title)
    {
        if (t is null || t.Rows.Count == 0) return "";
        var sb = new StringBuilder();
        // Spalte „Bewertung“ in beiden Sprachen erkennen
        var ratingCol = Array.FindIndex(t.Columns, c => c is "Bewertung" or "Rating");
        sb.Append($"<div class=\"box\"><h2>{E(title)}</h2><table><tr>");
        foreach (var c in t.Columns) sb.Append($"<th>{E(c)}</th>");
        sb.Append("</tr>");
        foreach (var row in t.Rows)
        {
            var cls = ratingCol >= 0 && ratingCol < row.Length ? RowClass(row[ratingCol]) : "";
            sb.Append($"<tr class=\"{cls}\">");
            for (var i = 0; i < t.Columns.Length; i++)
            {
                var v = i < row.Length ? row[i] : null;
                sb.Append(i == ratingCol ? $"<td class=\"b\">{E(v)}</td>" : $"<td>{E(v)}</td>");
            }
            sb.Append("</tr>");
        }
        sb.Append("</table></div>");
        return sb.ToString();
    }

    /// <summary>
    /// CSS-Klasse einer Tabellenzeile aus dem Text der Bewertung. Deutsch wie bisher der Text selbst;
    /// Englisch der Name der Bewertung (Kritisch, Handeln, …, NichtGeprueft), damit die Farben gleich bleiben.
    /// </summary>
    private static string RowClass(object? value)
    {
        var text = value?.ToString() ?? "";
        if (L.En)
        {
            foreach (var r in Enum.GetValues<Rating>())
            {
                if (r.Text() == text) return r.ToString();
            }
        }
        return E(text);
    }

    public static string Render(CheckResult result)
    {
        // Bericht in der Sprache, in der die Befunde erzeugt wurden
        using var _ = L.Use(result.Meta.Sprache);
        var en = L.En;
        var m = result.Meta;
        var stand = en ? $"{Fmt.Date(m.Datum)} {m.Datum:HH:mm}" : $"{m.Datum:dd.MM.yyyy HH:mm}";
        var logo = AppInfo.GetLogoPng() is { } png ? $"<img src=\"data:image/png;base64,{Convert.ToBase64String(png)}\" alt=\"MVC\" class=\"logo\">" : "";
        var sb = new StringBuilder();
        sb.Append($$"""
            <!DOCTYPE html><html lang="{{(en ? "en" : "de")}}"><head><meta charset="utf-8">
            <meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
            <meta name="referrer" content="no-referrer"><title>MVC PQC-Check – {{E(m.Kunde)}}</title>
            <style>
            body{font-family:'Segoe UI',Arial,sans-serif;margin:0;background:#F4F7FB;color:#1b2533}
            header{background:#1F497D;color:#fff;padding:18px 32px;display:flex;align-items:center;gap:20px}
            header .logo{height:46px;background:#fff;border-radius:6px;padding:4px}
            header h1{margin:0;font-size:22px} header p{margin:4px 0 0;opacity:.85;font-size:13px}
            main{padding:24px 32px;max-width:1400px}
            .tiles{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:20px}
            .tile{border-radius:8px;padding:14px 18px;min-width:150px;background:#fff;border-left:6px solid #ccc;box-shadow:0 1px 3px rgba(0,0,0,.08)}
            .tile b{display:block;font-size:28px} .tile span{font-size:13px}
            .k{border-color:#C00000}.h{border-color:#E26B0A}.w{border-color:#D4A017}.o{border-color:#2E8B57}.q{border-color:#2E75B6}
            .box{background:#fff;border-radius:8px;padding:16px 20px;margin-bottom:20px;box-shadow:0 1px 3px rgba(0,0,0,.08);overflow-x:auto}
            h2{color:#1F497D;font-size:17px;margin:0 0 10px}
            table{border-collapse:collapse;width:100%;font-size:12.5px}
            th{background:#1F497D;color:#fff;text-align:left;padding:7px 8px}
            td{padding:6px 8px;border-bottom:1px solid #e3e8ef;vertical-align:top}
            tr.NichtGeprueft td.b,tr.Nicht td.b{background:#E4DFEC}.n{border-color:#7030A0}
            .warn{background:#F3EEF9;border-left:6px solid #7030A0}
            tr.Kritisch td.b{background:#FFC7CE}tr.Handeln td.b{background:#FCD5B4}tr.Hinweis td.b{background:#FFF2CC}tr.OK td.b{background:#C6EFCE}tr.Info td.b{background:#EDEDED}
            .small{font-size:12px;color:#555}
            </style></head><body>
            <header>{{logo}}<div><h1>{{(en ? "Cryptography inventory &amp; post-quantum readiness" : "Kryptografie-Inventur &amp; Post-Quanten-Bereitschaft")}}</h1>
            <p>{{E(m.Kunde)}} · {{(en ? "As of" : "Stand")}} {{stand}} · {{(en ? "checked by" : "geprüft von")}} {{E(m.Benutzer)}} {{(en ? "on" : "auf")}} {{E(m.Rechner)}} · {{E(m.Tool)}} {{E(m.Version)}}</p></div></header>
            <main>
            <div class="box{{(result.Vollstaendig ? "" : " warn")}}"><h2>{{(en ? "Overall result" : "Gesamturteil")}}: {{E(result.Gesamturteil)}}</h2>{{(result.Vollstaendig ? "" : en
                ? "<p class=\"small\">Areas that were not checked are not “OK”. They are listed in the findings above with the rating “Not checked”.</p>"
                : "<p class=\"small\">Nicht geprüfte Bereiche sind kein „in Ordnung“. Sie stehen in den Befunden oben mit der Bewertung „Nicht geprüft“.</p>")}}</div>
            <div class="tiles">
            <div class="tile n"><b>{{result.Count(Rating.NichtGeprueft)}}</b><span>{{(en ? "Not checked – repeat" : "Nicht geprüft – nachholen")}}</span></div>
            <div class="tile k"><b>{{result.Count(Rating.Kritisch)}}</b><span>{{(en ? "Critical – fix immediately" : "Kritisch – sofort beheben")}}</span></div>
            <div class="tile h"><b>{{result.Count(Rating.Handeln)}}</b><span>{{(en ? "Action – within the next few weeks" : "Handeln – in den nächsten Wochen")}}</span></div>
            <div class="tile w"><b>{{result.Count(Rating.Hinweis)}}</b><span>{{(en ? "Note – improve" : "Hinweis – verbessern")}}</span></div>
            <div class="tile o"><b>{{result.Count(Rating.OK)}}</b><span>OK</span></div>
            <div class="tile q"><b>{{result.CountNotQuantumSafe()}}</b><span>{{(en ? "not quantum-safe (migrate by 2030)" : "nicht quantensicher (bis 2030 umstellen)")}}</span></div>
            </div>
            <div class="box"><h2>{{(en ? "In brief" : "Kurz erklärt")}}</h2><p class="small">
            {{(en ? KurzEn : KurzDe)}}</p></div>
            <div class="box"><h2>{{(en ? "Not part of the check" : "Nicht Teil der Prüfung")}}</h2><ul class="small">{{string.Concat(Grenzen.NichtTeilDerPruefung.Select(g => $"<li>{E(g)}</li>"))}}</ul></div>
            {{RenderTable(result.Tables.FirstOrDefault(t => t.Name == Roadmap.TableName), en ? "Roadmap: what needs to be done when?" : "Fahrplan: was ist wann zu tun?")}}
            <div class="box"><h2>{{(en ? "Findings" : "Befunde")}}</h2><table><tr>{{string.Concat(BefundSpalten.Select(c => $"<th>{E(c)}</th>"))}}</tr>
            """);
        foreach (var f in result.Findings)
        {
            var details = f.Details.Length > 0 ? $"<div class=\"small\">{E(f.Details)}</div>" : "";
            sb.Append($"<tr class=\"{f.Bewertung}\"><td class=\"b\">{E(f.Bewertung.Text())}</td><td>{E(f.Bereich)}</td><td>{E(f.Objekt)}</td><td>{E(f.Pruefung)}</td><td>{E(f.Wert)}</td><td>{f.Quantensicher.Text()}</td><td>{E(f.Empfehlung)}{details}</td></tr>");
        }
        sb.Append("</table></div>");

        // Detailtabelle der Zertifikate (zu lang) und Fahrplan (steht schon oben) nicht noch einmal
        foreach (var t in result.Tables.Where(t => t.Name != IssuedInspector.DetailTabelle && t.Name != Roadmap.TableName))
        {
            sb.Append(RenderTable(t, t.Name));
        }
        sb.Append(en
            ? "<p class=\"small\">Created with MVC PQC-Check – MVC Computertechnik. Read-only check.</p></main></body></html>"
            : "<p class=\"small\">Erstellt mit MVC PQC-Check – MVC Computertechnik. Nur lesende Prüfung.</p></main></body></html>");
        return sb.ToString();
    }
}

/// <summary>Kundenprofile als JSON (AppData und optional Ordner „Profile“ neben der EXE).</summary>
public static class ProfileStore
{
    public static string UserFolder { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "MVC Computertechnik", "PQC-Check", "Profile");

    public static string PortableFolder { get; } = Path.Combine(AppContext.BaseDirectory, "Profile");

    public sealed record Entry(string Name, string Path)
    {
        public override string ToString() => Name;
    }

    public static List<Entry> List()
    {
        var list = new List<Entry>();
        foreach (var dir in new[] { UserFolder, PortableFolder }.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(dir)) continue;
            foreach (var f in Directory.GetFiles(dir, "*.json").OrderBy(f => f, StringComparer.CurrentCultureIgnoreCase))
            {
                list.Add(new Entry(System.IO.Path.GetFileNameWithoutExtension(f), f));
            }
        }
        return list;
    }

    public static CheckProfile Load(string path) =>
        JsonSerializer.Deserialize<CheckProfile>(File.ReadAllText(path), JsonExporter.Options) ?? new CheckProfile();

    public static string Save(CheckProfile profile, string? folder = null)
    {
        var dir = folder ?? UserFolder;
        Directory.CreateDirectory(dir);
        var name = Regex.Replace(profile.Kunde.Trim(), @"[^\w\-. ]+", "_");
        if (name.Length == 0) name = "Kunde";
        var path = System.IO.Path.Combine(dir, name + ".json");
        File.WriteAllText(path, JsonSerializer.Serialize(profile, JsonExporter.Options), new UTF8Encoding(false));
        return path;
    }

    /// <summary>Liste aus Text (eine Angabe pro Zeile oder durch Komma/Semikolon getrennt).</summary>
    public static List<string> SplitList(string? text) =>
        (text ?? "").Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
}
