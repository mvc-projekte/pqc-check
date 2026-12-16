using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace MVC.PqcCheck.Core.Checks;

internal sealed record TlsProbe(bool Reachable, string Protocol, string Cipher, CertInfo? Cert, string ChainErrors, string Error);

internal sealed record TlsInventory(List<Finding> Findings, ReportTable Table, List<CryptoAsset> Assets);

internal static class TlsInspector
{
    private static string B => Bereich.Tls;

    /// <summary>SCHANNEL-Protokolle wirken erst nach einem Neustart des Servers.</summary>
    internal static string ChangeNeustart => L.T("als Change planen (Neustart des Servers nötig)", "plan as a change (server restart required)");

    public static (string Host, int Port) ParseEndpoint(string endpoint)
    {
        var e = endpoint.Trim();
        var i = e.LastIndexOf(':');
        if (i > 0 && int.TryParse(e[(i + 1)..], out var port)) return (e[..i], port);
        return (e, 443);
    }

    /// <summary>
    /// Kettenprüfung nur mit dem, was auf diesem Rechner liegt: keine Zwischenzertifikate über AIA nachladen,
    /// keine Sperrlisten abrufen – so verlässt beim Prüfen keine Anfrage das Netz in Richtung fremder Adressen.
    /// </summary>
    internal static X509ChainPolicy OfflineChainPolicy() => new()
    {
        DisableCertificateDownloads = true,
        RevocationMode = X509RevocationMode.NoCheck,
    };

    internal static SslClientAuthenticationOptions ClientOptions(string host, SslProtocols protocols, RemoteCertificateValidationCallback callback) => new()
    {
        TargetHost = host,
        EnabledSslProtocols = protocols,
        CertificateChainPolicy = OfflineChainPolicy(),
        RemoteCertificateValidationCallback = callback,
    };

    public static TlsProbe Probe(string host, int port, int timeoutMs, SslProtocols protocols)
    {
        try
        {
            using var client = new TcpClient();
            var connect = client.ConnectAsync(host, port);
            if (!connect.Wait(timeoutMs) || !client.Connected) return new TlsProbe(false, "", "", null, "", L.T("Zeitüberschreitung", "timeout"));

            X509Certificate2? captured = null;
            var chainErrors = SslPolicyErrors.None;
            using var ssl = new SslStream(client.GetStream(), false);
            var options = ClientOptions(host, protocols, (_, cert, _, errors) =>
            {
                // Nur lesen: Zertifikat wird ausgewertet, nicht vertraut. Es werden keine Daten gesendet.
                if (cert is not null) captured = cert as X509Certificate2 ?? new X509Certificate2(cert);
                chainErrors = errors;
                return true;
            });
            var auth = ssl.AuthenticateAsClientAsync(options);
            if (!auth.Wait(timeoutMs)) return new TlsProbe(true, "", "", null, "", L.T("Zeitüberschreitung beim TLS-Handshake", "timeout during the TLS handshake"));

            var cert = captured is null ? null : CertAnalyzer.Analyze(captured);
            var errText = chainErrors == SslPolicyErrors.None ? "" : chainErrors.ToString();
            string cipher;
            try { cipher = ssl.NegotiatedCipherSuite.ToString(); } catch { cipher = ""; }
            return new TlsProbe(true, ProtocolName(ssl.SslProtocol), cipher, cert, errText, "");
        }
        catch (Exception ex)
        {
            var root = ex is AggregateException ag ? ag.GetBaseException() : ex;
            return new TlsProbe(root is not SocketException, "", "", null, "", root.Message);
        }
    }

    public static string ProtocolName(SslProtocols p) => p switch
    {
        SslProtocols.Tls13 => "TLS 1.3",
        SslProtocols.Tls12 => "TLS 1.2",
        SslProtocols.Tls11 => "TLS 1.1",
        SslProtocols.Tls => "TLS 1.0",
        _ => p.ToString(),
    };

    public static TlsInventory Run(IEnumerable<string> endpoints, int timeoutMs, Action<string> log)
    {
        var findings = new List<Finding>();
        var assets = new List<CryptoAsset>();
        var table = new ReportTable(L.T("TLS-Endpunkte", "TLS endpoints"), L.T("Endpunkt", "Endpoint"), L.T("Protokoll", "Protocol"), "Cipher Suite",
            L.T("Schlüssel", "Key"), L.T("Signatur", "Signature"), L.T("Gültig bis", "Valid until"), L.T("Aussteller", "Issuer"), L.T("Bewertung", "Rating"));

        foreach (var ep in endpoints.Where(e => !string.IsNullOrWhiteSpace(e)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var (host, port) = ParseEndpoint(ep);
            var obj = $"{host}:{port}";
            if (!InputGuard.IsHostName(host) || port is < 1 or > 65535)
            {
                findings.Add(new Finding(B, ep, L.T("Eingabe", "Input"), L.T("ungültiger Endpunkt – übersprungen", "invalid endpoint – skipped"), Rating.Info,
                    Empfehlung: L.T("Im Profil nur Servername oder IP und Port angeben, z. B. server01.example.local:443.",
                        "In the profile, enter only a server name or IP address and port, e.g. server01.example.local:443.")));
                continue;
            }
            log(L.T($"Prüfe TLS auf {obj} ...", $"Checking TLS on {obj} ..."));

            var res = Probe(host, port, timeoutMs, SslProtocols.None);
            if (!res.Reachable)
            {
                findings.Add(new Finding(B, obj, L.T("Erreichbarkeit", "Reachability"),
                    L.T($"nicht erreichbar – {res.Error} – Endpunkt nicht geprüft", $"not reachable – {res.Error} – endpoint not checked"), Rating.NichtGeprueft,
                    Empfehlung: L.T("Erreichbarkeit vom Prüfrechner herstellen oder den Endpunkt aus dem Profil nehmen.",
                        "Make the endpoint reachable from the checking computer or remove it from the profile.")));
                continue;
            }
            if (res.Protocol.Length == 0)
            {
                findings.Add(new Finding(B, obj, L.T("TLS-Verbindung", "TLS connection"),
                    L.T($"kein TLS-Handshake möglich – {res.Error} – Endpunkt nicht geprüft", $"no TLS handshake possible – {res.Error} – endpoint not checked"), Rating.NichtGeprueft,
                    Empfehlung: L.T("Prüfen, ob der Dienst TLS anbietet (z. B. Zertifikat für LDAPS) oder ob der Prüfrechner die Version des Servers nicht kann.",
                        "Check whether the service offers TLS (e.g. a certificate for LDAPS) or whether the checking computer does not support the server's version."),
                    Details: L.T("Der Handshake läuft über den Windows-Client dieses Rechners. Bietet der Server nur Protokolle an, die hier abgeschaltet sind, scheitert er.",
                        "The handshake uses the Windows client of this computer. If the server only offers protocols that are disabled here, it fails.")));
                continue;
            }

            var ratings = new List<Rating>();
            assets.Add(new CryptoAsset("protocol", $"TLS {obj}", obj, ProtocolVersion: res.Protocol, CipherSuite: res.Cipher));
            if (res.Cert is { } c)
            {
                assets.Add(CryptoAsset.FromCert(c, obj, $"Server-Zertifikat {obj}"));
                var rt = KeyRater.Evaluate(c.KeyAlg, c.KeySize, c.SigAlg, c.NotAfter);
                ratings.Add(rt.Bewertung);
                findings.Add(new Finding(B, obj, L.T("Server-Zertifikat", "Server certificate"),
                    L.T($"{c.KeyText} · {c.SigAlg} · gültig bis {Fmt.Date(c.NotAfter)} · Aussteller {Fmt.CnOf(c.Issuer)}",
                        $"{c.KeyText} · {c.SigAlg} · valid until {Fmt.Date(c.NotAfter)} · issuer {Fmt.CnOf(c.Issuer)}"),
                    rt.Bewertung, rt.Quantensicher, rt.Empfehlung, rt.Begruendung));
            }
            if (res.ChainErrors.Length > 0)
            {
                ratings.Add(Rating.Hinweis);
                findings.Add(new Finding(B, obj, L.T("Zertifikat passt / vertraut", "Certificate matches / trusted"), res.ChainErrors, Rating.Hinweis,
                    Empfehlung: L.T("Name im Zertifikat und Vertrauenskette prüfen (aus Sicht dieses Rechners).",
                        "Check the name in the certificate and the chain of trust (as seen from this computer).")));
            }

            var modern = res.Protocol is "TLS 1.3" or "TLS 1.2";
            ratings.Add(modern ? Rating.OK : Rating.Handeln);
            findings.Add(new Finding(B, obj, L.T("Ausgehandeltes Protokoll", "Negotiated protocol"), $"{res.Protocol} · {res.Cipher}", modern ? Rating.OK : Rating.Handeln, QuantumSafe.Nein,
                L.T("Ob der Server quantensicheren Schlüsselaustausch (ML-KEM) anbietet, kann Windows derzeit nicht abfragen – folgt in einer späteren Version.",
                    "Windows cannot currently query whether the server offers quantum-safe key exchange (ML-KEM) – to follow in a later version.")));

            // Eigener ClientHello statt Windows-Client: ist TLS 1.0/1.1 auf diesem Rechner abgeschaltet, würde ein
            // fehlgeschlagener Versuch sonst wie „Server bietet es nicht an“ aussehen.
            foreach (var version in new[] { LegacyTlsProbe.Tls10, LegacyTlsProbe.Tls11 })
            {
                var name = LegacyTlsProbe.Name(version);
                var old = LegacyTlsProbe.Probe(host, port, version, timeoutMs);
                switch (old.Ergebnis)
                {
                    case LegacyTlsResult.Angeboten:
                        ratings.Add(Rating.Handeln);
                        findings.Add(new Finding(B, obj, VeraltetAngeboten(name), L.T("ja", "yes"), Rating.Handeln,
                            Empfehlung: L.T($"{name} auf dem Server deaktivieren (SCHANNEL) – {ChangeNeustart}.", $"Disable {name} on the server (SCHANNEL) – {ChangeNeustart}."),
                            Details: old.Grund));
                        break;
                    case LegacyTlsResult.Aelter:
                        ratings.Add(Rating.Kritisch);
                        findings.Add(new Finding(B, obj, L.T($"Noch älteres Protokoll statt {name} angeboten", $"Even older protocol offered instead of {name}"), L.T("ja", "yes"), Rating.Kritisch,
                            Empfehlung: L.T($"SSL 3.0 und älter auf dem Server deaktivieren (SCHANNEL) – {ChangeNeustart}, vorrangig.",
                                $"Disable SSL 3.0 and older on the server (SCHANNEL) – {ChangeNeustart}, as a priority."),
                            Details: old.Grund));
                        break;
                    case LegacyTlsResult.Abgelehnt:
                        findings.Add(new Finding(B, obj, VeraltetAngeboten(name), L.T("nein", "no"), Rating.OK, Details: old.Grund));
                        break;
                    default:
                        ratings.Add(Rating.NichtGeprueft);
                        findings.Add(new Finding(B, obj, VeraltetAngeboten(name), L.T("nicht geprüft – keine eindeutige Antwort", "not checked – no clear response"), Rating.NichtGeprueft,
                            Empfehlung: L.T("Erneut prüfen, ggf. mit höherer Zeitgrenze (TlsTimeoutMs im Profil).", "Check again, if necessary with a longer time limit (TlsTimeoutMs in the profile)."),
                            Details: old.Grund));
                        break;
                }
            }

            table.Add(obj, res.Protocol, res.Cipher, res.Cert?.KeyText ?? "", res.Cert?.SigAlg ?? "", Fmt.Date(res.Cert?.NotAfter),
                res.Cert?.Issuer ?? "", ratings.MaxRating().Text());
        }
        return new TlsInventory(findings, table, assets);
    }

    private static string VeraltetAngeboten(string name) => L.T($"Veraltetes Protokoll {name} angeboten", $"Outdated protocol {name} offered");
}
