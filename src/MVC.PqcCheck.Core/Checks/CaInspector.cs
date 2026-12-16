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
    private static string B => Bereich.Zertifizierungsstelle;

    /// <summary>Jede Änderung an der CA braucht einen Neustart des CA-Dienstes – nie als Sofortbefehl empfehlen.</summary>
    internal static string ChangeCa => L.T("als Change planen (CA-Dienst-Neustart)", "plan as a change (CA service restart)");

    // Empfehlungen ohne fertigen Befehl; der Befehl steht in den Details.
    internal static string EmpfehlungEsc6 => L.T(
        "Flag EDITF_ATTRIBUTESUBJECTALTNAME2 entfernen – " + ChangeCa + ".",
        "Remove the flag EDITF_ATTRIBUTESUBJECTALTNAME2 – " + ChangeCa + ".");
    internal static string BefehlEsc6 => L.T(
        @"Befehl (nach Freigabe des Change): certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2, danach CA-Dienst neu starten.",
        @"Command (after the change is approved): certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2, then restart the CA service.");
    internal static string EmpfehlungEsc11 => L.T(
        "IF_ENFORCEENCRYPTICERTREQUEST aktivieren (Kompatibilität alter Clients vorher prüfen) – " + ChangeCa + ".",
        "Enable IF_ENFORCEENCRYPTICERTREQUEST (check compatibility of old clients first) – " + ChangeCa + ".");
    internal static string BefehlEsc11 => L.T(
        @"Befehl (nach Freigabe des Change): certutil -setreg CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST, danach CA-Dienst neu starten.",
        @"Command (after the change is approved): certutil -setreg CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST, then restart the CA service.");
    internal static string EmpfehlungHash => L.T(
        "Signatur-Hash der CA auf SHA256 umstellen – " + ChangeCa + ".",
        "Change the signature hash of the CA to SHA256 – " + ChangeCa + ".");
    internal static string BefehlHash => L.T(
        @"Befehl (nach Freigabe des Change): certutil -setreg CA\CSP\CNGHashAlgorithm SHA256, danach CA-Dienst neu starten.",
        @"Command (after the change is approved): certutil -setreg CA\CSP\CNGHashAlgorithm SHA256, then restart the CA service.");

    private static string MitLeserechtenErneut => L.T("Mit einem Konto mit Leserechten auf die CA erneut ausführen.", "Run again with an account that has read permissions on the CA.");

    public static CaInventory Run(AdContext ctx, IReadOnlyCollection<string> caNamen, Action<string> log)
    {
        var findings = new List<Finding>();
        var table = new ReportTable(L.T("Zertifizierungsstellen", "Certification authorities"), L.T("Typ", "Type"), "Name", "Server",
            L.T("Schlüssel", "Key"), L.T("Signatur", "Signature"), L.T("Gültig ab", "Valid from"), L.T("Gültig bis", "Valid until"),
            L.T("Aussteller", "Issuer"), L.T("Quantensicher", "Quantum-safe"), L.T("Bewertung", "Rating"));
        var cas = new List<CaInfo>();
        var assets = new List<CryptoAsset>();
        var filter = caNamen.Where(n => !string.IsNullOrWhiteSpace(n)).Select(n => n.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);

        log(L.T("Suche Unternehmens-Zertifizierungsstellen im AD ...", "Searching for enterprise certification authorities in AD ..."));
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
                    findings.Add(new Finding(B, $"{cn} ({host})", L.T("CA-Zertifikat", "CA certificate"),
                        L.T("nicht auswertbar – nicht geprüft", "cannot be evaluated – not checked"), Rating.NichtGeprueft, Details: ex.Message));
                }
            }
            else
            {
                findings.Add(new Finding(B, $"{cn} ({host})", L.T("CA-Zertifikat", "CA certificate"),
                    L.T("im AD nicht vorhanden oder nicht lesbar – nicht geprüft", "not present in AD or not readable – not checked"), Rating.NichtGeprueft));
            }

            var ca = new CaInfo { Name = cn, Host = host, Templates = templates, Cert = info };
            cas.Add(ca);
            log(L.T($"CA gefunden: {cn} auf {host} ({templates.Count} veröffentlichte Vorlagen)", $"CA found: {cn} on {host} ({templates.Count} published templates)"));

            if (info is not null)
            {
                var rt = KeyRater.Evaluate(info.KeyAlg, info.KeySize, info.SigAlg, info.NotAfter, isRoot: info.SelfSigned, isCa: true);
                findings.Add(new Finding(B, $"{cn} ({host})", L.T("CA-Zertifikat", "CA certificate"),
                    L.T($"{info.KeyText} · {info.SigAlg} · gültig bis {Fmt.Date(info.NotAfter)}", $"{info.KeyText} · {info.SigAlg} · valid until {Fmt.Date(info.NotAfter)}"),
                    rt.Bewertung, rt.Quantensicher, rt.Empfehlung, rt.Begruendung));
                table.Add(L.T("Ausstellende CA", "Issuing CA"), cn, host, info.KeyText, info.SigAlg, Fmt.Date(info.NotBefore), Fmt.Date(info.NotAfter), info.Issuer, info.Quantensicher.Text(), rt.Bewertung.Text());
                // CBOM-Werte bleiben unübersetzt
                assets.Add(CryptoAsset.FromCert(info, $"AD CS {cn} ({host})", $"CA-Zertifikat {cn}"));
            }

            CheckCaServerOs(ctx, ca, findings);

            if (string.IsNullOrEmpty(host)) continue;
            if (!Net.TcpPortOpen(host, 135, 2500))
            {
                findings.Add(new Finding(B, $"{cn} ({host})", L.T("Erreichbarkeit", "Reachability"),
                    L.T("CA-Server nicht erreichbar (RPC/135) – ESC6, ESC8, ESC11 und CA-Einstellungen nicht geprüft", "CA server not reachable (RPC/135) – ESC6, ESC8, ESC11 and CA settings not checked"),
                    Rating.NichtGeprueft,
                    Empfehlung: L.T("Programm auf einem Rechner im selben Netz wie die CA starten, um die CA-Einstellungen zu prüfen.",
                        "Run the program on a computer in the same network as the CA to check the CA settings.")));
                continue;
            }
            ca.Reachable = true;
            CheckCaConfig(ca, findings);
            CheckWebEnrollment(ca, findings);
        }

        log(L.T("Lese vertrauenswürdige Root-Zertifikate und NTAuth-Speicher ...", "Reading trusted root certificates and NTAuth store ..."));
        ReadStore(ctx, $"CN=Certification Authorities,{ctx.PkiBase}", "(objectClass=certificationAuthority)", SearchScope.OneLevel,
            L.T("Root-CA (im AD vertraut)", "Root CA (trusted in AD)"), "Root-CA (im AD vertraut)", findings, table, assets);
        ReadStore(ctx, $"CN=NTAuthCertificates,{ctx.PkiBase}", "(objectClass=*)", SearchScope.Base,
            L.T("NTAuth (darf Anmelde-Zertifikate ausstellen)", "NTAuth (may issue logon certificates)"), "NTAuth (darf Anmelde-Zertifikate ausstellen)", findings, table, assets);

        if (cas.Count == 0)
        {
            findings.Add(new Finding(B, "-", L.T("Unternehmens-CA", "Enterprise CA"), L.T("keine (passende) CA im AD gefunden", "no (matching) CA found in AD"), Rating.Info,
                Empfehlung: L.T("CA-Namen im Profil prüfen.", "Check the CA names in the profile.")));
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
            findings.Add(new Finding(B, $"{ca.Name} ({ca.Host})", Texte.CaBetriebssystem, L.T("nicht lesbar", "not readable"), Rating.NichtGeprueft, Details: ex.Message));
            return;
        }
        if (res.Count == 0) return;
        var os = AdContext.Str(res[0], "operatingSystem");
        var ver = AdContext.Str(res[0], "operatingSystemVersion");
        var is2025 = os.Contains("2025", StringComparison.OrdinalIgnoreCase);
        // Der Name „2025“ allein belegt keine ML-DSA-Fähigkeit: der Patchstand des CA-Servers wird hier nicht gelesen.
        findings.Add(new Finding(B, $"{ca.Name} ({ca.Host})", Texte.CaBetriebssystem, $"{os} {ver}".Trim(),
            is2025 ? Rating.Hinweis : Rating.Info, is2025 ? QuantumSafe.None : QuantumSafe.Nein,
            is2025
                ? L.T("Windows Server 2025 kann ML-DSA-Zertifikate erst ab dem Update KB5087539 (Mai 2026) ausstellen. Der Patchstand des CA-Servers wird hier nicht geprüft – auf dem Server selbst nachsehen.",
                    "Windows Server 2025 can only issue ML-DSA certificates from update KB5087539 (May 2026) onwards. The patch level of the CA server is not checked here – check on the server itself.")
                : L.T("ML-DSA-Zertifikate kann AD CS nur auf Windows Server 2025 ausstellen. Für die PQC-Umstellung wird eine neue CA auf Server 2025 gebraucht.",
                    "AD CS can only issue ML-DSA certificates on Windows Server 2025. The PQC migration requires a new CA on Server 2025.")));
    }

    private static void CheckCaConfig(CaInfo ca, List<Finding> findings)
    {
        var cn = ca.Name;
        var esc6 = L.T("Antragsteller darf alternativen Namen frei wählen (ESC6)", "Enrollee may freely choose the subject alternative name (ESC6)");
        var r1 = CertUtil.Run("-config", ca.Config, "-getreg", @"policy\EditFlags");
        if (r1.ExitCode == 0)
        {
            var bad = r1.Text.Contains("EDITF_ATTRIBUTESUBJECTALTNAME2", StringComparison.OrdinalIgnoreCase);
            findings.Add(bad
                ? new Finding(B, cn, esc6, L.T("EDITF_ATTRIBUTESUBJECTALTNAME2 ist gesetzt", "EDITF_ATTRIBUTESUBJECTALTNAME2 is set"), Rating.Kritisch,
                    Empfehlung: EmpfehlungEsc6,
                    Details: L.T("Damit kann sich jeder mit Registrierungsrecht ein Zertifikat für einen beliebigen Benutzer (auch Administratoren) ausstellen lassen. ",
                        "This allows anyone with enroll permission to obtain a certificate for any user (including administrators). ") + BefehlEsc6)
                : new Finding(B, cn, esc6, L.T("nicht gesetzt", "not set"), Rating.OK));
        }
        else
        {
            findings.Add(new Finding(B, cn, L.T("CA-Einstellungen lesen", "Read CA settings"),
                L.T("certutil konnte die Einstellungen nicht lesen – ESC6, ESC11 und CA-Einstellungen nicht geprüft", "certutil could not read the settings – ESC6, ESC11 and CA settings not checked"),
                Rating.NichtGeprueft, Empfehlung: MitLeserechtenErneut, Details: r1.Text.Trim()));
            return;
        }

        var esc11 = L.T("Verschlüsselte Zertifikatanträge erzwungen (ESC11)", "Encrypted certificate requests enforced (ESC11)");
        var r2 = CertUtil.Run("-config", ca.Config, "-getreg", @"CA\InterfaceFlags");
        if (r2.ExitCode == 0)
        {
            var ok = r2.Text.Contains("IF_ENFORCEENCRYPTICERTREQUEST", StringComparison.OrdinalIgnoreCase);
            findings.Add(new Finding(B, cn, esc11, ok ? L.T("ja", "yes") : L.T("nein", "no"), ok ? Rating.OK : Rating.Handeln,
                Empfehlung: ok ? "" : EmpfehlungEsc11, Details: ok ? "" : BefehlEsc11));
        }
        else
        {
            findings.Add(NotRead(cn, esc11, r2));
        }

        var hashText = L.T("Hash-Verfahren beim Signieren", "Hash algorithm for signing");
        var r3 = CertUtil.Run("-config", ca.Config, "-getreg", @"CA\CSP\CNGHashAlgorithm");
        var m3 = Regex.Match(r3.Text, @"CNGHashAlgorithm\s+REG_\w+\s*=\s*(\S+)");
        if (r3.ExitCode == 0 && m3.Success)
        {
            var hash = m3.Groups[1].Value;
            var weak = Regex.IsMatch(hash, "SHA1|MD5", RegexOptions.IgnoreCase);
            findings.Add(new Finding(B, cn, hashText, hash, weak ? Rating.Kritisch : Rating.OK,
                Empfehlung: weak ? EmpfehlungHash : "", Details: weak ? BefehlHash : ""));
        }
        else
        {
            findings.Add(NotRead(cn, hashText, r3));
        }

        var provText = L.T("Kryptografie-Anbieter der CA", "Cryptographic provider of the CA");
        var r4 = CertUtil.Run("-config", ca.Config, "-getreg", @"CA\CSP\Provider");
        var m4 = Regex.Match(r4.Text, @"Provider\s+REG_\w+\s*=\s*(.+)");
        if (r4.ExitCode == 0 && m4.Success)
        {
            var prov = m4.Groups[1].Value.Trim();
            var legacy = prov.Contains("Cryptographic Provider", StringComparison.OrdinalIgnoreCase);
            findings.Add(new Finding(B, cn, provText, prov, legacy ? Rating.Hinweis : Rating.Info, QuantumSafe.Nein,
                L.T("Der Schlüssel einer bestehenden CA kann nicht auf ML-DSA umgestellt werden – für PQC wird eine neue CA-Hierarchie (Windows Server 2025) aufgebaut.",
                    "The key of an existing CA cannot be migrated to ML-DSA – PQC requires building a new CA hierarchy (Windows Server 2025).")));
        }
        else
        {
            findings.Add(NotRead(cn, provText, r4));
        }
    }

    private static Finding NotRead(string cn, string pruefung, CertUtil.Output r) =>
        new(B, cn, pruefung, L.T("nicht lesbar", "not readable"), Rating.NichtGeprueft,
            Empfehlung: MitLeserechtenErneut, Details: r.Text.Trim());

    private static void CheckWebEnrollment(CaInfo ca, List<Finding> findings)
    {
        var httpText = L.T("Web-Registrierung über HTTP (ESC8)", "Web enrollment over HTTP (ESC8)");
        var httpsText = L.T("Web-Registrierung über HTTPS", "Web enrollment over HTTPS");
        foreach (var scheme in new[] { "http", "https" })
        {
            var url = $"{scheme}://{ca.Host}/certsrv/";
            var probe = ProbeHttp(url);
            if (probe.KeinDienst) continue;
            if (probe.Status is not { } status)
            {
                findings.Add(new Finding(B, $"{ca.Name} ({ca.Host})", scheme == "http" ? httpText : httpsText,
                    L.T($"nicht geprüft – {probe.Fehler}", $"not checked – {probe.Fehler}"), Rating.NichtGeprueft,
                    Empfehlung: L.T($"Von einem Rechner erneut prüfen, der {url} direkt (ohne Proxy) erreicht.", $"Check again from a computer that reaches {url} directly (without a proxy).")));
                continue;
            }
            var exists = status is HttpStatusCode.OK or HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden
                or HttpStatusCode.Redirect or HttpStatusCode.MovedPermanently;
            if (!exists) continue;

            var erreichbar = L.T($"erreichbar ({url})", $"reachable ({url})");
            findings.Add(scheme == "http"
                ? new Finding(B, $"{ca.Name} ({ca.Host})", httpText, erreichbar, Rating.Kritisch,
                    Empfehlung: L.T("Web-Registrierung abschalten, wenn nicht benötigt. Sonst nur HTTPS mit erweitertem Schutz (EPA) zulassen und NTLM einschränken.",
                        "Disable web enrollment if not needed. Otherwise allow only HTTPS with Extended Protection (EPA) and restrict NTLM."),
                    Details: L.T("Über unverschlüsseltes HTTP kann ein Angreifer Anmeldungen weiterleiten (NTLM-Relay) und Zertifikate für fremde Konten erhalten.",
                        "Over unencrypted HTTP an attacker can relay authentications (NTLM relay) and obtain certificates for other accounts."))
                : new Finding(B, $"{ca.Name} ({ca.Host})", httpsText, erreichbar, Rating.Hinweis,
                    Empfehlung: L.T("Prüfen, ob erweiterter Schutz (EPA) aktiv ist und ob die Web-Registrierung noch gebraucht wird.",
                        "Check whether Extended Protection (EPA) is enabled and whether web enrollment is still needed.")));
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
            var msg = ex is TaskCanceledException ? L.T("Zeitüberschreitung", "timeout") : ex.GetBaseException().Message;
            return new HttpProbe(null, false, msg);
        }
    }

    /// <param name="typ">Typ in der aktuellen Sprache (Befund, Tabelle).</param>
    /// <param name="typCbom">Typ für die CBOM (bleibt unübersetzt).</param>
    private static void ReadStore(AdContext ctx, string baseDn, string filter, SearchScope scope, string typ, string typCbom, List<Finding> findings, ReportTable table, List<CryptoAsset> assets)
    {
        List<SearchResult> res;
        try { res = ctx.Search(baseDn, filter, ["cn", "cACertificate"], scope); }
        catch (Exception ex)
        {
            findings.Add(new Finding(B, "-", typ, L.T("nicht lesbar – nicht geprüft", "not readable – not checked"), Rating.NichtGeprueft, Details: ex.Message));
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
                    findings.Add(new Finding(B, Fmt.CnOf(AdContext.Str(r, "cn")), typ,
                        L.T("Zertifikat nicht auswertbar – nicht geprüft", "certificate cannot be evaluated – not checked"), Rating.NichtGeprueft, Details: ex.Message));
                    continue;
                }
                var name = Fmt.CnOf(info.Subject);
                var rt = KeyRater.Evaluate(info.KeyAlg, info.KeySize, info.SigAlg, info.NotAfter, isRoot: info.SelfSigned, isCa: true);
                findings.Add(new Finding(B, name, typ,
                    L.T($"{info.KeyText} · {info.SigAlg} · gültig bis {Fmt.Date(info.NotAfter)}", $"{info.KeyText} · {info.SigAlg} · valid until {Fmt.Date(info.NotAfter)}"),
                    rt.Bewertung, rt.Quantensicher, rt.Empfehlung, rt.Begruendung));
                table.Add(typ, name, "", info.KeyText, info.SigAlg, Fmt.Date(info.NotBefore), Fmt.Date(info.NotAfter), info.Issuer, info.Quantensicher.Text(), rt.Bewertung.Text());
                assets.Add(CryptoAsset.FromCert(info, $"Active Directory: {typCbom}", name));
            }
        }
    }
}
