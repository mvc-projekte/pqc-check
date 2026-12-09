using System.Diagnostics;
using MVC.PqcCheck.Core.Checks;

namespace MVC.PqcCheck.Core;

/// <summary>
/// Führt die Kryptografie-Inventur aus. Alle Prüfungen sind nur lesend:
/// es werden keine Einstellungen, Vorlagen, Zertifikate oder Registry-Werte geändert.
/// </summary>
public static class PqcChecker
{
    public static CheckResult Run(CheckProfile profile, CheckAreas areas, IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var all = new List<Finding>();
        var tables = new List<ReportTable>();
        var assets = new List<CryptoAsset>();
        var kunde = string.IsNullOrWhiteSpace(profile.Kunde) ? Environment.UserDomainName : profile.Kunde.Trim();
        void Log(string m) => progress?.Report($"{DateTime.Now:HH:mm:ss}  {m}");

        Log($"MVC PQC-Check {AppInfo.Version} – Start für „{kunde}“ (nur lesend)");

        AdContext? ctx = null;
        var needAd = (areas & (CheckAreas.CA | CheckAreas.Vorlagen | CheckAreas.Zertifikate | CheckAreas.Kerberos | CheckAreas.Tls)) != 0;
        if (needAd)
        {
            try
            {
                ctx = AdContext.Connect(profile.DomainController);
                Log($"Verbunden mit AD: {ctx.DefaultNc} über {ctx.DcHost}");
            }
            catch (Exception ex)
            {
                Log($"AD nicht erreichbar: {ex.Message}");
                // Jeder gewählte AD-Bereich bekommt einen eigenen Befund „nicht geprüft“ – ein leerer Bereich darf nicht wie „in Ordnung“ aussehen.
                foreach (var (flag, bereich) in new[]
                         {
                             (CheckAreas.CA, Bereich.Zertifizierungsstelle), (CheckAreas.Vorlagen, Bereich.Vorlagen),
                             (CheckAreas.Zertifikate, Bereich.Zertifikate), (CheckAreas.Kerberos, Bereich.Kerberos),
                         })
                {
                    if (!areas.HasFlag(flag)) continue;
                    all.Add(new Finding(bereich, "-", "Verbindung zum Active Directory", "nicht möglich – Bereich nicht geprüft", Rating.NichtGeprueft,
                        Empfehlung: "Programm auf einem Rechner in der Domäne mit einem Domänenkonto starten.", Details: ex.Message));
                }
                if (areas.HasFlag(CheckAreas.Tls))
                {
                    all.Add(new Finding(Bereich.Tls, "-", "Domain Controller und CA-Webserver ermitteln", "ohne AD-Verbindung nicht möglich – nur eingetragene Endpunkte geprüft",
                        Rating.NichtGeprueft, Empfehlung: "LDAPS der Domain Controller und CA-Webserver im Profil eintragen oder in der Domäne erneut prüfen.", Details: ex.Message));
                }
            }
        }

        bool Step(string bereich, Action action)
        {
            ct.ThrowIfCancellationRequested();
            try { action(); return true; }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                Log($"FEHLER in „{bereich}“: {ex.Message}");
                all.Add(new Finding(bereich, "-", "Prüfung ausführen", "fehlgeschlagen – Bereich nicht oder nur teilweise geprüft", Rating.NichtGeprueft,
                    Empfehlung: "Ursache in den Details beheben und den Bereich erneut prüfen.", Details: ex.Message));
                return false;
            }
        }

        var cas = new List<CaInfo>();
        IReadOnlyDictionary<string, string> oidMap = new Dictionary<string, string>();
        var dcs = new List<DcInfo>();

        if (ctx is not null && (areas & (CheckAreas.CA | CheckAreas.Vorlagen | CheckAreas.Zertifikate | CheckAreas.Tls)) != 0)
        {
            var caOk = Step(Bereich.Zertifizierungsstelle, () =>
            {
                var inv = CaInspector.Run(ctx, profile.CaNamen, Log);
                cas = inv.Cas;
                if (areas.HasFlag(CheckAreas.CA)) { all.AddRange(inv.Findings); tables.Add(inv.Table); assets.AddRange(inv.Assets); }
            });
            // Im Profil oder mit --ca genannte CA nicht gefunden (Tippfehler): sonst blieben CA, Vorlagen (ESC1–3) und Zertifikate still leer
            var fehlend = profile.CaNamen.Where(n => !string.IsNullOrWhiteSpace(n)).Select(n => n.Trim())
                .Where(n => !cas.Any(c => c.Name.Equals(n, StringComparison.OrdinalIgnoreCase))).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (caOk && fehlend.Count > 0)
            {
                foreach (var (flag, bereich) in new[] { (CheckAreas.CA, Bereich.Zertifizierungsstelle), (CheckAreas.Vorlagen, Bereich.Vorlagen), (CheckAreas.Zertifikate, Bereich.Zertifikate) })
                {
                    if (!areas.HasFlag(flag)) continue;
                    all.Add(new Finding(bereich, string.Join(", ", fehlend), "Zertifizierungsstelle aus Profil/--ca", "im AD nicht gefunden – für diese CA nicht geprüft", Rating.NichtGeprueft,
                        Empfehlung: "CA-Namen prüfen (Schreibweise wie im AD unter „Enrollment Services“) oder leer lassen für alle CAs."));
                }
            }
            if (!caOk)
            {
                // Ohne CA-Liste weiß die Vorlagenprüfung nicht, was veröffentlicht ist, und die Zertifikatsprüfung hat keine CA.
                if (areas.HasFlag(CheckAreas.Vorlagen))
                    all.Add(new Finding(Bereich.Vorlagen, "-", "Veröffentlichte Vorlagen ermitteln", "CA-Liste fehlt – ESC1 bis ESC3 nicht geprüft", Rating.NichtGeprueft,
                        Empfehlung: "Fehler im Bereich Zertifizierungsstelle beheben und erneut prüfen."));
                if (areas.HasFlag(CheckAreas.Zertifikate))
                    all.Add(new Finding(Bereich.Zertifikate, "-", "Zertifizierungsstellen ermitteln", "CA-Liste fehlt – Bereich nicht geprüft", Rating.NichtGeprueft,
                        Empfehlung: "Fehler im Bereich Zertifizierungsstelle beheben und erneut prüfen."));
            }
        }

        if (ctx is not null && (areas & (CheckAreas.Vorlagen | CheckAreas.Zertifikate)) != 0)
        {
            Step(Bereich.Vorlagen, () =>
            {
                var inv = TemplateInspector.Run(ctx, cas, profile.GrosseGruppen, Log);
                oidMap = inv.OidMap;
                if (areas.HasFlag(CheckAreas.Vorlagen)) { all.AddRange(inv.Findings); tables.Add(inv.Table); assets.AddRange(inv.Assets); }
            });
        }

        if (ctx is not null && areas.HasFlag(CheckAreas.Zertifikate))
        {
            Step(Bereich.Zertifikate, () =>
            {
                var inv = IssuedInspector.Run(cas, oidMap, Math.Max(100, profile.ZertifikateMaxAnzahl), Log, profile.OhneNamen);
                all.AddRange(inv.Findings);
                tables.Add(inv.Summary);
                tables.Add(inv.Detail);
                assets.AddRange(inv.Assets);
            });
        }

        if (ctx is not null && (areas & (CheckAreas.Kerberos | CheckAreas.Tls)) != 0)
        {
            Step(Bereich.Kerberos, () =>
            {
                var inv = KerberosInspector.Run(ctx, Log, profile.OhneNamen);
                dcs = inv.Dcs;
                if (areas.HasFlag(CheckAreas.Kerberos)) { all.AddRange(inv.Findings); tables.Add(inv.Table); }
            });
        }

        if (areas.HasFlag(CheckAreas.Tls))
        {
            Step(Bereich.Tls, () =>
            {
                var eps = new List<string>();
                eps.AddRange(dcs.Where(d => d.Dns.Length > 0).Select(d => $"{d.Dns}:636"));
                eps.AddRange(cas.Where(c => c.Host.Length > 0).Select(c => $"{c.Host}:443"));
                eps.AddRange(profile.ZusaetzlicheTlsEndpunkte);
                var inv = TlsInspector.Run(eps, Math.Max(1000, profile.TlsTimeoutMs), Log);
                all.AddRange(inv.Findings);
                tables.Add(inv.Table);
                assets.AddRange(inv.Assets);
            });
        }

        if (areas.HasFlag(CheckAreas.Lokal))
        {
            Step(Bereich.Lokal, () => all.AddRange(LocalInspector.Run(Log)));
            Step(Bereich.Lokal, () =>
            {
                var (f, t, a) = WindowsCryptoInspector.Run(Log);
                all.AddRange(f);
                tables.Add(t);
                assets.AddRange(a);
            });
        }

        if (areas.HasFlag(CheckAreas.Iis))
        {
            Step(Bereich.Iis, () =>
            {
                var (f, t, a) = IisInspector.Run(Math.Max(1000, profile.TlsTimeoutMs), Log);
                all.AddRange(f);
                tables.Add(t);
                assets.AddRange(a);
            });
        }

        var sorted = Sort(all);
        sw.Stop();
        Log($"Fertig nach {(int)sw.Elapsed.TotalSeconds} s – {sorted.Count} Befunde ({sorted.Count(f => f.Bewertung == Rating.Kritisch)} kritisch, {sorted.Count(f => f.Bewertung == Rating.Handeln)} handeln)");

        return new CheckResult
        {
            Meta = new CheckMeta
            {
                Kunde = kunde,
                Pruefungen = Pruefbereiche.Text(areas),
                DauerSekunden = (int)sw.Elapsed.TotalSeconds,
                Domaene = ctx?.DefaultNc ?? "",
            },
            Findings = sorted,
            Tables = new[] { Roadmap.Build(sorted) }.Concat(tables.Where(t => t.Rows.Count > 0)).ToList(),
            Assets = assets,
        };
    }

    public static List<Finding> Sort(IEnumerable<Finding> findings) =>
        findings
            .OrderByDescending(f => f.Bewertung)
            .ThenBy(f => BereichIndex(f.Bereich))
            .ThenBy(f => f.Objekt, StringComparer.CurrentCultureIgnoreCase)
            .ToList();

    private static int BereichIndex(string bereich)
    {
        var i = Array.IndexOf(Bereich.Reihenfolge, bereich);
        return i < 0 ? 99 : i;
    }
}
