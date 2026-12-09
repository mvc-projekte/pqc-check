using System.Globalization;
using System.Text.RegularExpressions;

namespace MVC.PqcCheck.Core.Checks;

internal sealed record IssuedCert(string Ca, string Id, string Antragsteller, string Name, string Vorlage, string KeyAlg, int Bits, DateTime? GueltigBis);

internal sealed record IssuedInventory(List<Finding> Findings, ReportTable Summary, ReportTable Detail, List<CryptoAsset> Assets);

internal static class IssuedInspector
{
    private static string B => Bereich.Zertifikate;
    internal static string Ausgeblendet => L.T("(ausgeblendet)", "(hidden)");

    /// <summary>Name der Tabelle mit allen einzelnen Zertifikaten (der HTML-Bericht lässt sie weg).</summary>
    internal static string DetailTabelle => L.T("Zertifikate", "Certificates");

    private const string Columns = "RequestID,RequesterName,CommonName,CertificateTemplate,NotAfter,PublicKeyAlgorithm,PublicKeyLength";

    public static IssuedInventory Run(IReadOnlyList<CaInfo> cas, IReadOnlyDictionary<string, string> oidMap, int maxRows, Action<string> log, bool ohneNamen = false)
    {
        var findings = new List<Finding>();
        var summary = new ReportTable(L.T("Zertifikatbestand", "Certificate inventory"), "CA", L.T("Vorlage", "Template"), L.T("Schlüssel", "Key"),
            L.T("Anzahl", "Count"), L.T("Nächster Ablauf", "Next expiry"), L.T("Letzter Ablauf", "Last expiry"), L.T("Quantensicher", "Quantum-safe"), L.T("Bewertung", "Rating"));
        var detail = new ReportTable(DetailTabelle, "CA", "ID", "Name", L.T("Antragsteller", "Requester"), L.T("Vorlage", "Template"), L.T("Schlüssel", "Key"), L.T("Gültig bis", "Valid until"));
        var now = DateTime.Now;
        var assets = new List<CryptoAsset>();
        var datenbankLesen = L.T("CA-Datenbank lesen", "Read CA database");

        foreach (var ca in cas.Where(c => !c.Reachable))
        {
            findings.Add(new Finding(B, ca.Name, datenbankLesen,
                L.T("CA-Server nicht erreichbar – Zertifikate dieser CA nicht geprüft", "CA server not reachable – certificates of this CA not checked"), Rating.NichtGeprueft,
                Empfehlung: L.T("Programm auf einem Rechner im selben Netz wie die CA starten.", "Run the program on a computer in the same network as the CA.")));
        }

        foreach (var ca in cas.Where(c => c.Reachable))
        {
            log(L.T($"Lese gültige Zertifikate aus der Datenbank von {ca.Name} ...", $"Reading valid certificates from the database of {ca.Name} ..."));
            var r = CertUtil.Run(TimeSpan.FromMinutes(10), "-config", ca.Config, "-view", "-restrict", "Disposition=20,NotAfter>=now", "-out", Columns, "csv");
            var filterLater = false;
            if (r.ExitCode != 0)
            {
                r = CertUtil.Run(TimeSpan.FromMinutes(10), "-config", ca.Config, "-view", "-restrict", "Disposition=20", "-out", Columns, "csv");
                filterLater = true;
            }
            if (r.ExitCode != 0)
            {
                findings.Add(new Finding(B, ca.Name, datenbankLesen,
                    L.T("keine Berechtigung oder nicht erreichbar – Zertifikate dieser CA nicht geprüft", "no permission or not reachable – certificates of this CA not checked"), Rating.NichtGeprueft,
                    Empfehlung: L.T("Mit einem Konto mit dem Recht „Zertifikate ausstellen und verwalten“ erneut starten.", "Run again with an account that has the “Issue and Manage Certificates” permission."),
                    Details: r.Text.Trim()));
                continue;
            }

            var certs = Parse(ca.Name, r.Text, oidMap).Where(c => !filterLater || c.GueltigBis is null || c.GueltigBis >= now).ToList();
            log(L.T($"{ca.Name}: {certs.Count} gültige Zertifikate gefunden", $"{ca.Name}: {certs.Count} valid certificates found"));
            if (certs.Count == 0)
            {
                findings.Add(new Finding(B, ca.Name, L.T("Gültige Zertifikate", "Valid certificates"), "0", Rating.Info));
                continue;
            }

            foreach (var g in certs.GroupBy(c => (c.Vorlage, c.KeyAlg, c.Bits)).OrderByDescending(g => g.Count()))
            {
                var dates = g.Where(c => c.GueltigBis is not null).Select(c => c.GueltigBis!.Value).OrderBy(d => d).ToList();
                var rt = KeyRater.Evaluate(g.Key.KeyAlg, g.Key.Bits, null, null, skipExpiry: true);
                var key = Fmt.Key(g.Key.KeyAlg, g.Key.Bits);
                var first = dates.Count > 0 ? Fmt.Date(dates[0]) : "";
                var last = dates.Count > 0 ? Fmt.Date(dates[^1]) : "";
                summary.Add(ca.Name, g.Key.Vorlage, key, g.Count(), first, last, rt.Quantensicher.Text(), rt.Bewertung.Text());
                assets.Add(new CryptoAsset("algorithm", $"{g.Key.Vorlage} ({key})", $"AD CS {ca.Name}: ausgestellte Zertifikate", g.Key.KeyAlg,
                    g.Key.Bits > 0 ? g.Key.Bits : null, Count: g.Count(), NotAfter: dates.Count > 0 ? dates[^1] : null));
                findings.Add(new Finding(B, $"{ca.Name} – {g.Key.Vorlage}", L.T("Gültige Zertifikate je Vorlage", "Valid certificates per template"),
                    L.T($"{g.Count()} Stück · {key} · letzter Ablauf {(last.Length > 0 ? last : "?")}", $"{g.Count()} certificates · {key} · last expiry {(last.Length > 0 ? last : "?")}"),
                    rt.Bewertung, rt.Quantensicher, rt.Empfehlung, rt.Begruendung));
            }

            var soon = certs.Where(c => c.GueltigBis is { } d && d < now.AddDays(30)).OrderBy(c => c.GueltigBis).ToList();
            if (soon.Count > 0)
            {
                var names = ohneNamen
                    ? string.Join("; ", soon.Take(20).Select(c => $"ID {c.Id} ({Fmt.Date(c.GueltigBis)})"))
                    : string.Join("; ", soon.Take(20).Select(c => $"{c.Name} ({Fmt.Date(c.GueltigBis)})"));
                findings.Add(new Finding(B, ca.Name, L.T("Laufen in den nächsten 30 Tagen ab", "Expire in the next 30 days"),
                    L.T($"{soon.Count} Zertifikate", $"{soon.Count} certificates"), Rating.Hinweis,
                    Empfehlung: L.T("Prüfen, ob die automatische Erneuerung greift.", "Check whether automatic renewal is working."), Details: names));
            }

            foreach (var c in certs.Take(maxRows))
            {
                detail.Add(c.Ca, c.Id, ohneNamen ? Ausgeblendet : c.Name, ohneNamen ? Ausgeblendet : c.Antragsteller, c.Vorlage, Fmt.Key(c.KeyAlg, c.Bits), Fmt.Date(c.GueltigBis));
            }
        }

        if (detail.Rows.Count > 0 && !ohneNamen)
        {
            findings.Add(new Finding(B, L.T("Bericht", "Report"), L.T("Namen und Antragsteller aller gültigen Zertifikate", "Names and requesters of all valid certificates"),
                L.T("im Bericht enthalten", "included in the report"), Rating.Info,
                Empfehlung: L.T("Bericht vertraulich behandeln. Für die Weitergabe mit der Option „ohne Namen“ (--ohne-namen) erzeugen.",
                    "Treat the report as confidential. For sharing, create it with the option “without names” (--ohne-namen).")));
        }
        return new IssuedInventory(findings, summary, detail, assets);
    }

    /// <summary>Wertet die CSV-Ausgabe von certutil -view aus (erste Zeile = Kopfzeile).</summary>
    internal static List<IssuedCert> Parse(string caName, string certutilOutput, IReadOnlyDictionary<string, string> oidMap)
    {
        var list = new List<IssuedCert>();
        var lines = certutilOutput.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None).Where(l => l.StartsWith('"')).ToList();
        foreach (var line in lines.Skip(1))
        {
            var f = Csv.ParseLine(line);
            if (f.Count < 7) continue;

            DateTime? notAfter = null;
            if (DateTime.TryParse(f[4], CultureInfo.CurrentCulture, DateTimeStyles.AllowWhiteSpaces, out var d1)) notAfter = d1;
            else if (DateTime.TryParse(f[4], CultureInfo.InvariantCulture, DateTimeStyles.AllowWhiteSpaces, out var d2)) notAfter = d2;
            else if (DateTime.TryParse(f[4], CultureInfo.GetCultureInfo("de-DE"), DateTimeStyles.AllowWhiteSpaces, out var d3)) notAfter = d3;

            var bits = int.TryParse(Regex.Replace(f[6], @"\D", ""), out var b) ? b : 0;
            list.Add(new IssuedCert(caName, f[0], f[1], f[2], TemplateName(f[3], oidMap), KeyAlg(f[5]), bits, notAfter));
        }
        return list;
    }

    internal static string KeyAlg(string raw)
    {
        if (Regex.IsMatch(raw, @"1\.2\.840\.113549\.1\.1\.1(\D|$)")) return "RSA";
        if (raw.Contains("1.2.840.10045.2.1")) return "ECC";
        if (raw.Contains("2.16.840.1.101.3.4.3.17")) return "ML-DSA-44";
        if (raw.Contains("2.16.840.1.101.3.4.3.18")) return "ML-DSA-65";
        if (raw.Contains("2.16.840.1.101.3.4.3.19")) return "ML-DSA-87";
        if (Regex.IsMatch(raw, "ML-?DSA", RegexOptions.IgnoreCase)) return raw.Trim().ToUpperInvariant();
        if (raw.Contains("RSA", StringComparison.OrdinalIgnoreCase)) return "RSA";
        if (Regex.IsMatch(raw, "ECC|ECDSA|ECDH", RegexOptions.IgnoreCase)) return "ECC";
        return raw.Trim();
    }

    internal static string TemplateName(string raw, IReadOnlyDictionary<string, string> oidMap)
    {
        var t = raw.Trim();
        var m = Regex.Match(t, @"^(\d+(\.\d+)+)\s*(.*)$");
        if (m.Success)
        {
            if (oidMap.TryGetValue(m.Groups[1].Value, out var name)) return name;
            if (m.Groups[3].Value.Length > 0) return m.Groups[3].Value.Trim();
        }
        return t.Length > 0 ? t : L.T("(ohne Vorlage)", "(no template)");
    }
}
