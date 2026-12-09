using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Xml.Linq;
using Microsoft.Win32;

namespace MVC.PqcCheck.Core.Checks;

internal sealed record IisBinding(string Site, string Host, int Port, bool Sni);

/// <summary>
/// Prüft die HTTPS-Bindungen des IIS auf diesem Server: Zertifikat je Website und das tatsächlich
/// ausgehandelte TLS-Verfahren. Liest applicationHost.config und die HTTP.sys-Bindungen (nur lesend, Adminrechte nötig).
/// </summary>
internal static class IisInspector
{
    private static string B => Bereich.Iis;

    internal static List<IisBinding> ParseBindings(string applicationHostXml)
    {
        var list = new List<IisBinding>();
        var doc = XDocument.Parse(applicationHostXml);
        foreach (var site in doc.Descendants("site"))
        {
            var name = (string?)site.Attribute("name") ?? "?";
            foreach (var b in site.Descendants("binding"))
            {
                if (!string.Equals((string?)b.Attribute("protocol"), "https", StringComparison.OrdinalIgnoreCase)) continue;
                var info = (string?)b.Attribute("bindingInformation") ?? "";
                // Format: IP:Port:Hostname
                var parts = info.Split(':');
                if (parts.Length < 3 || !int.TryParse(parts[^2], out var port)) continue;
                var host = parts[^1];
                var flags = int.TryParse((string?)b.Attribute("sslFlags"), out var f) ? f : 0;
                list.Add(new IisBinding(name, host, port, (flags & 1) != 0));
            }
        }
        return list;
    }

    public static (List<Finding> Findings, ReportTable Table, List<CryptoAsset> Assets) Run(int timeoutMs, Action<string> log)
    {
        var findings = new List<Finding>();
        var assets = new List<CryptoAsset>();
        var table = new ReportTable("IIS", "Website", L.T("Bindung", "Binding"), L.T("Schlüssel", "Key"), L.T("Signatur", "Signature"), L.T("Gültig bis", "Valid until"),
            L.T("Protokoll", "Protocol"), "Cipher Suite", L.T("Bewertung", "Rating"));
        var cfg = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "inetsrv", "config", "applicationHost.config");

        if (!File.Exists(cfg))
        {
            findings.Add(new Finding(B, Environment.MachineName, "IIS", L.T("auf diesem Rechner nicht installiert", "not installed on this computer"), Rating.Info));
            return (findings, table, assets);
        }

        log(L.T("Prüfe IIS-Websites (HTTPS-Bindungen) ...", "Checking IIS websites (HTTPS bindings) ..."));
        List<IisBinding> bindings;
        try
        {
            bindings = ParseBindings(File.ReadAllText(cfg));
        }
        catch (Exception ex)
        {
            findings.Add(new Finding(B, Environment.MachineName, L.T("IIS-Konfiguration lesen", "Read IIS configuration"),
                L.T("nicht möglich (Programm als Administrator starten) – IIS nicht geprüft", "not possible (run the program as administrator) – IIS not checked"),
                Rating.NichtGeprueft, Details: ex.Message));
            return (findings, table, assets);
        }
        if (bindings.Count == 0)
        {
            findings.Add(new Finding(B, Environment.MachineName, L.T("HTTPS-Bindungen", "HTTPS bindings"), L.T("keine", "none"), Rating.Info));
            return (findings, table, assets);
        }

        var fqdn = Dns.GetHostEntry("").HostName;
        foreach (var b in bindings)
        {
            var obj = $"{b.Site} – {(b.Host.Length > 0 ? b.Host : "*")}:{b.Port}";
            var cert = FindBoundCertificate(b);
            var ratings = new List<Rating>();
            CertInfo? info = null;
            if (cert is not null)
            {
                info = CertAnalyzer.Analyze(cert);
                var rt = KeyRater.Evaluate(info.KeyAlg, info.KeySize, info.SigAlg, info.NotAfter);
                ratings.Add(rt.Bewertung);
                findings.Add(new Finding(B, obj, L.T("Zertifikat der Website", "Website certificate"),
                    L.T($"{info.KeyText} · {info.SigAlg} · gültig bis {Fmt.Date(info.NotAfter)} · Aussteller {Fmt.CnOf(info.Issuer)}",
                        $"{info.KeyText} · {info.SigAlg} · valid until {Fmt.Date(info.NotAfter)} · issuer {Fmt.CnOf(info.Issuer)}"),
                    rt.Bewertung, rt.Quantensicher, rt.Empfehlung, rt.Begruendung));
                assets.Add(CryptoAsset.FromCert(info, $"IIS {b.Site}", $"Website-Zertifikat {obj}"));
                cert.Dispose();
            }
            else
            {
                findings.Add(new Finding(B, obj, L.T("Zertifikat der Website", "Website certificate"),
                    L.T("nicht gefunden (Bindung ohne Zertifikat oder keine Leserechte)", "not found (binding without a certificate or no read permission)"), Rating.Info));
            }

            // Tatsächlich ausgehandeltes Verfahren
            var probeHost = b.Host.Length > 0 && InputGuard.IsHostName(b.Host) ? b.Host : fqdn;
            var p = TlsInspector.Probe(probeHost, b.Port, timeoutMs, SslProtocols.None);
            if (p.Protocol.Length > 0)
            {
                var modern = p.Protocol is "TLS 1.3" or "TLS 1.2";
                ratings.Add(modern ? Rating.OK : Rating.Handeln);
                findings.Add(new Finding(B, obj, L.T("Ausgehandeltes TLS-Verfahren", "Negotiated TLS parameters"), $"{p.Protocol} · {p.Cipher}", modern ? Rating.OK : Rating.Handeln,
                    p.Protocol == "TLS 1.3" ? QuantumSafe.None : QuantumSafe.Nein,
                    p.Protocol == "TLS 1.3"
                        ? L.T("Ob ML-KEM genutzt wird, hängt von den Schannel-Gruppen ab (siehe „Dieser Rechner“).", "Whether ML-KEM is used depends on the Schannel groups (see “This computer”).")
                        : L.T("TLS 1.3 aktivieren – Voraussetzung für quantensicheren Schlüsselaustausch.", "Enable TLS 1.3 – a prerequisite for quantum-safe key exchange.")));
                assets.Add(new CryptoAsset("protocol", $"TLS {obj}", $"IIS {b.Site}", ProtocolVersion: p.Protocol, CipherSuite: p.Cipher));
            }

            table.Add(b.Site, $"{(b.Host.Length > 0 ? b.Host : "*")}:{b.Port}{(b.Sni ? " (SNI)" : "")}", info?.KeyText ?? "", info?.SigAlg ?? "",
                Fmt.Date(info?.NotAfter), p.Protocol, p.Cipher, ratings.MaxRating().Text());
        }
        return (findings, table, assets);
    }

    /// <summary>Liest das an HTTP.sys gebundene Zertifikat (SNI- oder IP-Bindung) aus der Registry und dem Zertifikatspeicher.</summary>
    private static X509Certificate2? FindBoundCertificate(IisBinding b)
    {
        var keys = new List<string>();
        if (b.Host.Length > 0) keys.Add($@"SYSTEM\CurrentControlSet\Services\HTTP\Parameters\SslSniBindingInfo\{b.Host}:{b.Port}");
        keys.Add($@"SYSTEM\CurrentControlSet\Services\HTTP\Parameters\SslBindingInfo\0.0.0.0:{b.Port}");
        keys.Add($@"SYSTEM\CurrentControlSet\Services\HTTP\Parameters\SslBindingInfo\[::]:{b.Port}");

        foreach (var path in keys)
        {
            using var k = Registry.LocalMachine.OpenSubKey(path);
            if (k?.GetValue("SslCertHash") is not byte[] hash) continue;
            var storeName = k.GetValue("SslCertStoreName") as string ?? "MY";
            var thumb = Convert.ToHexString(hash);
            using var store = new X509Store(storeName, StoreLocation.LocalMachine);
            try
            {
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumb, false);
                if (found.Count > 0) return found[0];
            }
            catch
            {
                // kein Zugriff – weiter mit der nächsten Bindung
            }
        }
        return null;
    }
}
