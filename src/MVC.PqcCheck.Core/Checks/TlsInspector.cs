using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace MVC.PqcCheck.Core.Checks;

internal sealed record TlsProbe(bool Reachable, string Protocol, string Cipher, CertInfo? Cert, string ChainErrors, string Error);

internal sealed record TlsInventory(List<Finding> Findings, ReportTable Table, List<CryptoAsset> Assets);

internal static class TlsInspector
{
    private const string B = Bereich.Tls;

    /// <summary>SCHANNEL-Protokolle wirken erst nach einem Neustart des Servers.</summary>
    internal const string ChangeNeustart = "als Change planen (Neustart des Servers nötig)";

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
            if (!connect.Wait(timeoutMs) || !client.Connected) return new TlsProbe(false, "", "", null, "", "Zeitüberschreitung");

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
            if (!auth.Wait(timeoutMs)) return new TlsProbe(true, "", "", null, "", "Zeitüberschreitung beim TLS-Handshake");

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
        var table = new ReportTable("TLS-Endpunkte", "Endpunkt", "Protokoll", "Cipher Suite", "Schlüssel", "Signatur", "Gültig bis", "Aussteller", "Bewertung");

        foreach (var ep in endpoints.Where(e => !string.IsNullOrWhiteSpace(e)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var (host, port) = ParseEndpoint(ep);
            var obj = $"{host}:{port}";
            if (!InputGuard.IsHostName(host) || port is < 1 or > 65535)
            {
                findings.Add(new Finding(B, ep, "Eingabe", "ungültiger Endpunkt – übersprungen", Rating.Info,
                    Empfehlung: "Im Profil nur Servername oder IP und Port angeben, z. B. server01.example.local:443."));
                continue;
            }
            log($"Prüfe TLS auf {obj} ...");

            var res = Probe(host, port, timeoutMs, SslProtocols.None);
            if (!res.Reachable)
            {
                findings.Add(new Finding(B, obj, "Erreichbarkeit", $"nicht erreichbar – {res.Error} – Endpunkt nicht geprüft", Rating.NichtGeprueft,
                    Empfehlung: "Erreichbarkeit vom Prüfrechner herstellen oder den Endpunkt aus dem Profil nehmen."));
                continue;
            }
            if (res.Protocol.Length == 0)
            {
                findings.Add(new Finding(B, obj, "TLS-Verbindung", $"kein TLS-Handshake möglich – {res.Error} – Endpunkt nicht geprüft", Rating.NichtGeprueft,
                    Empfehlung: "Prüfen, ob der Dienst TLS anbietet (z. B. Zertifikat für LDAPS) oder ob der Prüfrechner die Version des Servers nicht kann.",
                    Details: "Der Handshake läuft über den Windows-Client dieses Rechners. Bietet der Server nur Protokolle an, die hier abgeschaltet sind, scheitert er."));
                continue;
            }

            var ratings = new List<Rating>();
            assets.Add(new CryptoAsset("protocol", $"TLS {obj}", obj, ProtocolVersion: res.Protocol, CipherSuite: res.Cipher));
            if (res.Cert is { } c)
            {
                assets.Add(CryptoAsset.FromCert(c, obj, $"Server-Zertifikat {obj}"));
                var rt = KeyRater.Evaluate(c.KeyAlg, c.KeySize, c.SigAlg, c.NotAfter);
                ratings.Add(rt.Bewertung);
                findings.Add(new Finding(B, obj, "Server-Zertifikat",
                    $"{c.KeyText} · {c.SigAlg} · gültig bis {Fmt.Date(c.NotAfter)} · Aussteller {Fmt.CnOf(c.Issuer)}",
                    rt.Bewertung, rt.Quantensicher, rt.Empfehlung, rt.Begruendung));
            }
            if (res.ChainErrors.Length > 0)
            {
                ratings.Add(Rating.Hinweis);
                findings.Add(new Finding(B, obj, "Zertifikat passt / vertraut", res.ChainErrors, Rating.Hinweis,
                    Empfehlung: "Name im Zertifikat und Vertrauenskette prüfen (aus Sicht dieses Rechners)."));
            }

            var modern = res.Protocol is "TLS 1.3" or "TLS 1.2";
            ratings.Add(modern ? Rating.OK : Rating.Handeln);
            findings.Add(new Finding(B, obj, "Ausgehandeltes Protokoll", $"{res.Protocol} · {res.Cipher}", modern ? Rating.OK : Rating.Handeln, QuantumSafe.Nein,
                "Ob der Server quantensicheren Schlüsselaustausch (ML-KEM) anbietet, kann Windows derzeit nicht abfragen – folgt in einer späteren Version."));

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
                        findings.Add(new Finding(B, obj, $"Veraltetes Protokoll {name} angeboten", "ja", Rating.Handeln,
                            Empfehlung: $"{name} auf dem Server deaktivieren (SCHANNEL) – {ChangeNeustart}.", Details: old.Grund));
                        break;
                    case LegacyTlsResult.Aelter:
                        ratings.Add(Rating.Kritisch);
                        findings.Add(new Finding(B, obj, $"Noch älteres Protokoll statt {name} angeboten", "ja", Rating.Kritisch,
                            Empfehlung: $"SSL 3.0 und älter auf dem Server deaktivieren (SCHANNEL) – {ChangeNeustart}, vorrangig.", Details: old.Grund));
                        break;
                    case LegacyTlsResult.Abgelehnt:
                        findings.Add(new Finding(B, obj, $"Veraltetes Protokoll {name} angeboten", "nein", Rating.OK, Details: old.Grund));
                        break;
                    default:
                        ratings.Add(Rating.NichtGeprueft);
                        findings.Add(new Finding(B, obj, $"Veraltetes Protokoll {name} angeboten", "nicht geprüft – keine eindeutige Antwort", Rating.NichtGeprueft,
                            Empfehlung: "Erneut prüfen, ggf. mit höherer Zeitgrenze (TlsTimeoutMs im Profil).", Details: old.Grund));
                        break;
                }
            }

            table.Add(obj, res.Protocol, res.Cipher, res.Cert?.KeyText ?? "", res.Cert?.SigAlg ?? "", Fmt.Date(res.Cert?.NotAfter),
                res.Cert?.Issuer ?? "", ratings.MaxRating().Text());
        }
        return new TlsInventory(findings, table, assets);
    }
}
