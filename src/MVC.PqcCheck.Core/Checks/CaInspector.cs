using System.DirectoryServices;
using System.Net;
using System.Text.RegularExpressions;

namespace MVC.PqcCheck.Core.Checks;

internal sealed class CaInfo
{
    public required string Name { get; init; }
    public required string Host { get; init; }
    public List<string> Templates { get; init; } = [];
    public CertInfo? Cert { get; init; }
    public bool Reachable { get; set; }
    public string Config => $"{Host}\\{Name}";
}

internal sealed record CaInventory(List<Finding> Findings, ReportTable Table, List<CaInfo> Cas, List<CryptoAsset> Assets);

internal static class CaInspector
{
    private const string B = Bereich.Zertifizierungsstelle;

    /// <summary>Jede Änderung an der CA braucht einen Neustart des CA-Dienstes – nie als Sofortbefehl empfehlen.</summary>
    internal const string ChangeCa = "als Change planen (CA-Dienst-Neustart)";

    // Empfehlungen ohne fertigen Befehl; der Befehl steht in den Details.
    internal const string EmpfehlungEsc6 = "Flag EDITF_ATTRIBUTESUBJECTALTNAME2 entfernen – " + ChangeCa + ".";
    internal const string BefehlEsc6 = @"Befehl (nach Freigabe des Change): certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2, danach CA-Dienst neu starten.";
    internal const string EmpfehlungEsc11 = "IF_ENFORCEENCRYPTICERTREQUEST aktivieren (Kompatibilität alter Clients vorher prüfen) – " + ChangeCa + ".";
    internal const string BefehlEsc11 = @"Befehl (nach Freigabe des Change): certutil -setreg CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST, danach CA-Dienst neu starten.";
    internal const string EmpfehlungHash = "Signatur-Hash der CA auf SHA256 umstellen – " + ChangeCa + ".";
    internal const string BefehlHash = @"Befehl (nach Freigabe des Change): certutil -setreg CA\CSP\CNGHashAlgorithm SHA256, danach CA-Dienst neu starten.";

    public static CaInventory Run(AdContext ctx, IReadOnlyCollection<string> caNamen, Action<string> log)
    {
        var findings = new List<Finding>();
        var table = new ReportTable("Zertifizierungsstellen", "Typ", "Name", "Server", "Schlüssel", "Signatur", "Gültig ab", "Gültig bis", "Aussteller", "Quantensicher", "Bewertung");
        var cas = new List<CaInfo>();
        var assets = new List<CryptoAsset>();
        var filter = caNamen.Where(n => !string.IsNullOrWhiteSpace(n)).Select(n => n.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);

        log("Suche Unternehmens-Zertifizierungsstellen im AD ...");
        var es = ctx.Search($"CN=Enrollment Services,{ctx.PkiBase}", "(objectClass=pKIEnrollmentService)",
            ["cn", "dNSHostName", "cACertificate", "certificateTemplates"], SearchScope.OneLevel);

        foreach (var r in es)
        {
            var cn = AdContext.Str(r, "cn");
            if (filter.Count > 0 && !filter.Contains(cn)) continue;
            var host = AdContext.Str(r, "dNSHostName");
            var templates = AdContext.Props(r, "certificateTemplates").Select(o => o.ToString() ?? "").Where(s => s.Length > 0).ToList();
            CertInfo? info = null;
            if (AdContext.Prop(r, "cACertificate") is byte[] bytes)
            {
                try { info = CertAnalyzer.Analyze(bytes); }
                catch (Exception ex)
                {
                    findings.Add(new Finding(B, $"{cn} ({host})", "CA-Zertifikat", "nicht auswertbar – nicht geprüft", Rating.NichtGeprueft, Details: ex.Message));
                }
            }
            else
            {
                findings.Add(new Finding(B, $"{cn} ({host})", "CA-Zertifikat", "im AD nicht vorhanden oder nicht lesbar – nicht geprüft", Rating.NichtGeprueft));
            }

            var ca = new CaInfo { Name = cn, Host = host, Templates = templates, Cert = info };
            cas.Add(ca);
            log($"CA gefunden: {cn} auf {host} ({templates.Count} veröffentlichte Vorlagen)");

            if (info is not null)
            {
                var rt = KeyRater.Evaluate(info.KeyAlg, info.KeySize, info.SigAlg, info.NotAfter, isRoot: info.SelfSigned, isCa: true);
                findings.Add(new Finding(B, $"{cn} ({host})", "CA-Zertifikat",
                    $"{info.KeyText} · {info.SigAlg} · gültig bis {Fmt.Date(info.NotAfter)}", rt.Bewertung, rt.Quantensicher, rt.Empfehlung, rt.Begruendung));
                table.Add("Ausstellende CA", cn, host, info.KeyText, info.SigAlg, Fmt.Date(info.NotBefore), Fmt.Date(info.NotAfter), info.Issuer, info.Quantensicher.Text(), rt.Bewertung.Text());
                assets.Add(CryptoAsset.FromCert(info, $"AD CS {cn} ({host})", $"CA-Zertifikat {cn}"));
            }

            CheckCaServerOs(ctx, ca, findings);

            if (string.IsNullOrEmpty(host)) continue;
            if (!Net.TcpPortOpen(host, 135, 2500))
            {
                findings.Add(new Finding(B, $"{cn} ({host})", "Erreichbarkeit", "CA-Server nicht erreichbar (RPC/135) – ESC6, ESC8, ESC11 und CA-Einstellungen nicht geprüft", Rating.NichtGeprueft,
                    Empfehlung: "Programm auf einem Rechner im selben Netz wie die CA starten, um die CA-Einstellungen zu prüfen."));
                continue;
            }
            ca.Reachable = true;
            CheckCaConfig(ca, findings);
            CheckWebEnrollment(ca, findings);
        }

        log("Lese vertrauenswürdige Root-Zertifikate und NTAuth-Speicher ...");
        ReadStore(ctx, $"CN=Certification Authorities,{ctx.PkiBase}", "(objectClass=certificationAuthority)", SearchScope.OneLevel, "Root-CA (im AD vertraut)", findings, table, assets);
        ReadStore(ctx, $"CN=NTAuthCertificates,{ctx.PkiBase}", "(objectClass=*)", SearchScope.Base, "NTAuth (darf Anmelde-Zertifikate ausstellen)", findings, table, assets);

        if (cas.Count == 0)
        {
            findings.Add(new Finding(B, "-", "Unternehmens-CA", "keine (passende) CA im AD gefunden", Rating.Info,
                Empfehlung: "CA-Namen im Profil prüfen."));
        }
        return new CaInventory(findings, table, cas, assets);
    }

    /// <summary>
    /// ML-DSA-Zertifikate kann AD CS nur auf Windows Server 2025 ab Update KB5087539 (12.05.2026, Build 26100.32860) ausstellen;
    /// Clients brauchen Windows 11 24H2/25H2 ab KB5067036. Eine bestehende CA lässt sich nicht auf ML-DSA umstellen.
    /// Quellen (abgerufen 07.12.2026): https://support.microsoft.com/kb/5087539 (12.05.2026),
    /// https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/ml-dsa-overview (Stand 20.05.2026).
    /// </summary>
    private static void CheckCaServerOs(AdContext ctx, CaInfo ca, List<Finding> findings)
    {
        if (string.IsNullOrEmpty(ca.Host)) return;
        List<System.DirectoryServices.SearchResult> res;
        try
        {
            var safeHost = ca.Host.Replace("\\", "\\5c").Replace("*", "\\2a").Replace("(", "\\28").Replace(")", "\\29");
            res = ctx.Search(ctx.DefaultNc, $"(&(objectCategory=computer)(dNSHostName={safeHost}))", ["operatingSystem", "operatingSystemVersion"]);
        }
        catch (Exception ex)
        {
            findings.Add(new Finding(B, $"{ca.Name} ({ca.Host})", "Betriebssystem des CA-Servers", "nicht lesbar", Rating.NichtGeprueft, Details: ex.Message));
            return;
        }
        if (res.Count == 0) return;
        var os = AdContext.Str(res[0], "operatingSystem");
        var ver = AdContext.Str(res[0], "operatingSystemVersion");
        var is2025 = os.Contains("2025", StringComparison.OrdinalIgnoreCase);
        // Der Name „2025“ allein belegt keine ML-DSA-Fähigkeit: der Patchstand des CA-Servers wird hier nicht gelesen.
        findings.Add(new Finding(B, $"{ca.Name} ({ca.Host})", "Betriebssystem des CA-Servers", $"{os} {ver}".Trim(),
            is2025 ? Rating.Hinweis : Rating.Info, is2025 ? QuantumSafe.None : QuantumSafe.Nein,
            is2025
                ? "Windows Server 2025 kann ML-DSA-Zertifikate erst ab dem Update KB5087539 (Mai 2026) ausstellen. Der Patchstand des CA-Servers wird hier nicht geprüft – auf dem Server selbst nachsehen."
                : "ML-DSA-Zertifikate kann AD CS nur auf Windows Server 2025 ausstellen. Für die PQC-Umstellung wird eine neue CA auf Server 2025 gebraucht."));
    }

    private static void CheckCaConfig(CaInfo ca, List<Finding> findings)
    {
        var cn = ca.Name;
        var r1 = CertUtil.Run("-config", ca.Config, "-getreg", @"policy\EditFlags");
        if (r1.ExitCode == 0)
        {
            var bad = r1.Text.Contains("EDITF_ATTRIBUTESUBJECTALTNAME2", StringComparison.OrdinalIgnoreCase);
            findings.Add(bad
                ? new Finding(B, cn, "Antragsteller darf alternativen Namen frei wählen (ESC6)", "EDITF_ATTRIBUTESUBJECTALTNAME2 ist gesetzt", Rating.Kritisch,
                    Empfehlung: EmpfehlungEsc6,
                    Details: "Damit kann sich jeder mit Registrierungsrecht ein Zertifikat für einen beliebigen Benutzer (auch Administratoren) ausstellen lassen. " + BefehlEsc6)
                : new Finding(B, cn, "Antragsteller darf alternativen Namen frei wählen (ESC6)", "nicht gesetzt", Rating.OK));
        }
        else
        {
            findings.Add(new Finding(B, cn, "CA-Einstellungen lesen", "certutil konnte die Einstellungen nicht lesen – ESC6, ESC11 und CA-Einstellungen nicht geprüft", Rating.NichtGeprueft,
                Empfehlung: "Mit einem Konto mit Leserechten auf die CA erneut ausführen.", Details: r1.Text.Trim()));
            return;
        }

        var r2 = CertUtil.Run("-config", ca.Config, "-getreg", @"CA\InterfaceFlags");
        if (r2.ExitCode == 0)
        {
            var ok = r2.Text.Contains("IF_ENFORCEENCRYPTICERTREQUEST", StringComparison.OrdinalIgnoreCase);
            findings.Add(new Finding(B, cn, "Verschlüsselte Zertifikatanträge erzwungen (ESC11)", ok ? "ja" : "nein", ok ? Rating.OK : Rating.Handeln,
                Empfehlung: ok ? "" : EmpfehlungEsc11, Details: ok ? "" : BefehlEsc11));
        }
        else
        {
            findings.Add(NotRead(cn, "Verschlüsselte Zertifikatanträge erzwungen (ESC11)", r2));
        }

        var r3 = CertUtil.Run("-config", ca.Config, "-getreg", @"CA\CSP\CNGHashAlgorithm");
        var m3 = Regex.Match(r3.Text, @"CNGHashAlgorithm\s+REG_\w+\s*=\s*(\S+)");
        if (r3.ExitCode == 0 && m3.Success)
        {
            var hash = m3.Groups[1].Value;
            var weak = Regex.IsMatch(hash, "SHA1|MD5", RegexOptions.IgnoreCase);
            findings.Add(new Finding(B, cn, "Hash-Verfahren beim Signieren", hash, weak ? Rating.Kritisch : Rating.OK,
                Empfehlung: weak ? EmpfehlungHash : "", Details: weak ? BefehlHash : ""));
        }
        else
        {
            findings.Add(NotRead(cn, "Hash-Verfahren beim Signieren", r3));
        }

        var r4 = CertUtil.Run("-config", ca.Config, "-getreg", @"CA\CSP\Provider");
        var m4 = Regex.Match(r4.Text, @"Provider\s+REG_\w+\s*=\s*(.+)");
        if (r4.ExitCode == 0 && m4.Success)
        {
            var prov = m4.Groups[1].Value.Trim();
            var legacy = prov.Contains("Cryptographic Provider", StringComparison.OrdinalIgnoreCase);
            findings.Add(new Finding(B, cn, "Kryptografie-Anbieter der CA", prov, legacy ? Rating.Hinweis : Rating.Info, QuantumSafe.Nein,
                "Der Schlüssel einer bestehenden CA kann nicht auf ML-DSA umgestellt werden – für PQC wird eine neue CA-Hierarchie (Windows Server 2025) aufgebaut."));
        }
        else
        {
            findings.Add(NotRead(cn, "Kryptografie-Anbieter der CA", r4));
        }
    }

    private static Finding NotRead(string cn, string pruefung, CertUtil.Output r) =>
        new(B, cn, pruefung, "nicht lesbar", Rating.NichtGeprueft,
            Empfehlung: "Mit einem Konto mit Leserechten auf die CA erneut ausführen.", Details: r.Text.Trim());

    private static void CheckWebEnrollment(CaInfo ca, List<Finding> findings)
    {
        foreach (var scheme in new[] { "http", "https" })
        {
            var url = $"{scheme}://{ca.Host}/certsrv/";
            var probe = ProbeHttp(url);
            if (probe.KeinDienst) continue;
            if (probe.Status is not { } status)
            {
                findings.Add(new Finding(B, $"{ca.Name} ({ca.Host})", scheme == "http" ? "Web-Registrierung über HTTP (ESC8)" : "Web-Registrierung über HTTPS",
                    $"nicht geprüft – {probe.Fehler}", Rating.NichtGeprueft,
                    Empfehlung: $"Von einem Rechner erneut prüfen, der {url} direkt (ohne Proxy) erreicht."));
                continue;
            }
            var exists = status is HttpStatusCode.OK or HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden
                or HttpStatusCode.Redirect or HttpStatusCode.MovedPermanently;
            if (!exists) continue;

            findings.Add(scheme == "http"
                ? new Finding(B, $"{ca.Name} ({ca.Host})", "Web-Registrierung über HTTP (ESC8)", $"erreichbar ({url})", Rating.Kritisch,
                    Empfehlung: "Web-Registrierung abschalten, wenn nicht benötigt. Sonst nur HTTPS mit erweitertem Schutz (EPA) zulassen und NTLM einschränken.",
                    Details: "Über unverschlüsseltes HTTP kann ein Angreifer Anmeldungen weiterleiten (NTLM-Relay) und Zertifikate für fremde Konten erhalten.")
                : new Finding(B, $"{ca.Name} ({ca.Host})", "Web-Registrierung über HTTPS", $"erreichbar ({url})", Rating.Hinweis,
                    Empfehlung: "Prüfen, ob erweiterter Schutz (EPA) aktiv ist und ob die Web-Registrierung noch gebraucht wird."));
        }
    }

    /// <summary>Ergebnis der Abfrage: Statuscode, oder „kein Dienst“ (Verbindung abgewiesen), oder unklar mit Grund.</summary>
    internal sealed record HttpProbe(HttpStatusCode? Status, bool KeinDienst, string Fehler);

    /// <summary>
    /// Fragt nur ab, ob die Seite existiert. Zertifikatsfehler werden dafür bewusst ignoriert.
    /// Direkt, ohne Proxy: die Anfrage soll nur die CA erreichen. Zeitüberschreitung und andere Fehler sind „unklar“, nicht „kein Dienst“.
    /// </summary>
    internal static HttpProbe ProbeHttp(string url, int timeoutMs = 5000)
    {
        try
        {
            using var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseProxy = false,
                Credentials = null,
                SslOptions = new System.Net.Security.SslClientAuthenticationOptions
                {
                    RemoteCertificateValidationCallback = (_, _, _, _) => true,
                    // Keine Zwischenzertifikate oder Sperrlisten aus dem Netz nachladen
                    CertificateChainPolicy = TlsInspector.OfflineChainPolicy(),
                },
            };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromMilliseconds(timeoutMs) };
            using var resp = http.Send(new HttpRequestMessage(HttpMethod.Get, url));
            return new HttpProbe(resp.StatusCode, false, "");
        }
        catch (HttpRequestException ex) when (ex.GetBaseException() is System.Net.Sockets.SocketException { SocketErrorCode: System.Net.Sockets.SocketError.ConnectionRefused })
        {
            return new HttpProbe(null, true, "");
        }
        catch (Exception ex)
        {
            var msg = ex is TaskCanceledException ? "Zeitüberschreitung" : ex.GetBaseException().Message;
            return new HttpProbe(null, false, msg);
        }
    }

    private static void ReadStore(AdContext ctx, string baseDn, string filter, SearchScope scope, string typ, List<Finding> findings, ReportTable table, List<CryptoAsset> assets)
    {
        List<SearchResult> res;
        try { res = ctx.Search(baseDn, filter, ["cn", "cACertificate"], scope); }
        catch (Exception ex)
        {
            findings.Add(new Finding(B, "-", typ, "nicht lesbar – nicht geprüft", Rating.NichtGeprueft, Details: ex.Message));
            return;
        }

        foreach (var r in res)
        {
            foreach (var o in AdContext.Props(r, "cACertificate"))
            {
                if (o is not byte[] bytes) continue;
                CertInfo info;
                try { info = CertAnalyzer.Analyze(bytes); }
                catch (Exception ex)
                {
                    findings.Add(new Finding(B, Fmt.CnOf(AdContext.Str(r, "cn")), typ, "Zertifikat nicht auswertbar – nicht geprüft", Rating.NichtGeprueft, Details: ex.Message));
                    continue;
                }
                var name = Fmt.CnOf(info.Subject);
                var rt = KeyRater.Evaluate(info.KeyAlg, info.KeySize, info.SigAlg, info.NotAfter, isRoot: info.SelfSigned, isCa: true);
                findings.Add(new Finding(B, name, typ, $"{info.KeyText} · {info.SigAlg} · gültig bis {Fmt.Date(info.NotAfter)}",
                    rt.Bewertung, rt.Quantensicher, rt.Empfehlung, rt.Begruendung));
                table.Add(typ, name, "", info.KeyText, info.SigAlg, Fmt.Date(info.NotBefore), Fmt.Date(info.NotAfter), info.Issuer, info.Quantensicher.Text(), rt.Bewertung.Text());
                assets.Add(CryptoAsset.FromCert(info, $"Active Directory: {typ}", name));
            }
        }
    }
}
