using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace MVC.PqcCheck.Core.Checks;

internal enum LegacyTlsResult
{
    /// <summary>Der Server hat die alte Version angenommen (ServerHello mit genau dieser Version).</summary>
    Angeboten,
    /// <summary>Der Server antwortet mit SSL 3.0 oder älter.</summary>
    Aelter,
    /// <summary>Der Server hat die Version abgelehnt (Alert 70, Antwort mit anderer TLS-Version oder Gegenprobe mit TLS 1.2 angenommen).</summary>
    Abgelehnt,
    /// <summary>Keine eindeutige Antwort – nicht geprüft.</summary>
    Unklar,
}

/// <param name="Gegenprobe">Ablehnung ohne Beweis (anderer Alert, Verbindung beendet): erst eine Gegenprobe mit TLS 1.2 entscheidet.</param>
internal sealed record LegacyTlsProbeResult(LegacyTlsResult Ergebnis, string Grund, bool Gegenprobe = false);

/// <summary>
/// Prüft, ob ein Server TLS 1.0 oder TLS 1.1 annimmt – unabhängig davon, ob der Windows-Client dieses Rechners
/// die alten Protokolle noch kann. Dafür wird nur ein ClientHello gesendet und die erste Antwort gelesen;
/// danach wird die Verbindung geschlossen. Es kommt kein Handshake zustande, es werden keine Daten übertragen.
/// Hinweis für den Betrieb: Der ClientHello bietet bewusst auch alte Verfahren (RC4, DES, 3DES) an; das kann in
/// Ereignisprotokollen des Servers (Schannel) oder in einem IDS als Alarm erscheinen.
/// </summary>
internal static class LegacyTlsProbe
{
    public const ushort Ssl30 = 0x0300;
    public const ushort Tls10 = 0x0301;
    public const ushort Tls11 = 0x0302;
    public const ushort Tls12 = 0x0303;

    /// <summary>
    /// Breite Auswahl an Verfahren aus der Zeit von TLS 1.0/1.1, damit ein Server, der die alte Version kann,
    /// nicht nur mangels gemeinsamem Verfahren ablehnt. Schwache Verfahren stehen nur im Angebot – es wird nie verschlüsselt.
    /// </summary>
    private static readonly ushort[] CipherSuites =
    [
        0xC014, 0xC013, 0xC00A, 0xC009, // ECDHE mit AES-CBC
        0x0039, 0x0033, 0x0038, 0x0032, // DHE-RSA/DHE-DSS mit AES-CBC
        0x0035, 0x002F,                 // RSA mit AES-CBC
        0x0084, 0x0041,                 // RSA mit Camellia
        0xC012, 0xC008, 0x0016, 0x0013, 0x000A, // 3DES
        0x0009,                         // DES
        0xC011, 0xC007, 0x0005, 0x0004, // RC4
        0x00FF,                         // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
    ];

    /// <summary>Für die Gegenprobe mit TLS 1.2 zusätzlich AES-GCM, damit auch gehärtete Server antworten.</summary>
    private static readonly ushort[] GcmSuites = [0xC02F, 0xC030, 0xC02B, 0xC02C, 0x009E, 0x009F, 0x009C, 0x009D];

    /// <summary>signature_algorithms für die Gegenprobe (RSA-PKCS1, ECDSA, RSA-PSS mit SHA-256/384/512, dazu SHA-1).</summary>
    private static readonly ushort[] SignatureSchemes = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201];

    public static string Name(ushort version) => version switch
    {
        Ssl30 => "SSL 3.0",
        Tls10 => "TLS 1.0",
        Tls11 => "TLS 1.1",
        Tls12 => "TLS 1.2",
        _ => $"0x{version:X4}",
    };

    /// <summary>Baut einen ClientHello-Datensatz für die angegebene Version (mit SNI, wenn der Zielname keine IP-Adresse ist).</summary>
    internal static byte[] BuildClientHello(string host, ushort version, bool gegenprobe = false)
    {
        var ext = new List<byte>();
        if (!IPAddress.TryParse(host, out _))
        {
            var name = Encoding.ASCII.GetBytes(host);
            AddU16(ext, 0x0000);                    // server_name
            AddU16(ext, name.Length + 5);
            AddU16(ext, name.Length + 3);
            ext.Add(0);                             // host_name
            AddU16(ext, name.Length);
            ext.AddRange(name);
        }
        AddU16(ext, 0x000A);                        // supported_groups: x25519, secp256r1, secp384r1, secp521r1
        AddU16(ext, 10);
        AddU16(ext, 8);
        AddU16(ext, 0x001D); AddU16(ext, 0x0017); AddU16(ext, 0x0018); AddU16(ext, 0x0019);
        AddU16(ext, 0x000B);                        // ec_point_formats: uncompressed
        AddU16(ext, 2);
        ext.Add(1); ext.Add(0);
        if (gegenprobe)
        {
            AddU16(ext, 0x000D);                    // signature_algorithms
            AddU16(ext, SignatureSchemes.Length * 2 + 2);
            AddU16(ext, SignatureSchemes.Length * 2);
            foreach (var s in SignatureSchemes) AddU16(ext, s);
        }

        var suites = gegenprobe ? [.. GcmSuites, .. CipherSuites] : CipherSuites;
        var body = new List<byte>();
        AddU16(body, version);
        body.AddRange(RandomNumberGenerator.GetBytes(32));
        body.Add(0);                                // keine Session-ID
        AddU16(body, suites.Length * 2);
        foreach (var c in suites) AddU16(body, c);
        body.Add(1); body.Add(0);                   // Kompression: keine
        AddU16(body, ext.Count);
        body.AddRange(ext);

        var hs = new List<byte> { 0x01, (byte)(body.Count >> 16), (byte)(body.Count >> 8), (byte)body.Count };
        hs.AddRange(body);

        var record = new List<byte> { 0x16, 0x03, 0x01 };
        AddU16(record, hs.Count);
        record.AddRange(hs);
        return record.ToArray();
    }

    /// <summary>
    /// Wertet die ersten Bytes der Serverantwort aus. Eindeutig abgelehnt ist nur Alert 70 (protocol_version) oder eine Antwort
    /// mit einer anderen TLS-Version. Ein anderer Alert und eine beendete Verbindung brauchen eine Gegenprobe.
    /// </summary>
    internal static LegacyTlsProbeResult Evaluate(ReadOnlySpan<byte> response, ushort version)
    {
        var name = Name(version);
        if (response.Length == 0)
            return new(LegacyTlsResult.Unklar, L.T($"{name}: Server hat die Verbindung ohne Antwort beendet", $"{name}: server closed the connection without a response"), Gegenprobe: true);

        if (response[0] == 0x15)
        {
            if (response.Length < 7) return new(LegacyTlsResult.Unklar, L.T($"{name}: Alert unvollständig", $"{name}: alert incomplete"));
            var code = response[6];
            return code == 70
                ? new(LegacyTlsResult.Abgelehnt, L.T($"{name}: Server lehnt die Version ab (Alert 70 protocol_version)", $"{name}: server rejects the version (alert 70 protocol_version)"))
                : new(LegacyTlsResult.Unklar, L.T($"{name}: Server antwortet mit Alert {code}{(code == 40 ? " (handshake_failure)" : "")} – Version nicht eindeutig abgelehnt",
                    $"{name}: server responds with alert {code}{(code == 40 ? " (handshake_failure)" : "")} – version not clearly rejected"), Gegenprobe: true);
        }

        if (response[0] == 0x16)
        {
            if (response.Length < 11) return new(LegacyTlsResult.Unklar, L.T($"{name}: Antwort zu kurz", $"{name}: response too short"));
            if (response[5] != 0x02) return new(LegacyTlsResult.Unklar, L.T($"{name}: unerwartete Handshake-Nachricht {response[5]}", $"{name}: unexpected handshake message {response[5]}"));
            var server = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(9, 2));
            if (server == version) return new(LegacyTlsResult.Angeboten, L.T($"{name}: Server nimmt die Version an", $"{name}: server accepts the version"));
            // SSL 3.0 oder älter ist ein eigener, schwerer Befund
            if (server <= Ssl30) return new(LegacyTlsResult.Aelter, L.T($"{name}: Server antwortet mit {Name(server)}", $"{name}: server responds with {Name(server)}"));
            // Andere ältere TLS-Version (z. B. TLS 1.0 auf eine 1.1-Anfrage): diese Version kann der Server nicht;
            // die ältere Version prüft der eigene Durchgang für sie
            if (server < version) return new(LegacyTlsResult.Abgelehnt, L.T($"{name}: Server antwortet nur mit {Name(server)}", $"{name}: server responds only with {Name(server)}"));
            return new(LegacyTlsResult.Unklar, L.T($"{name}: Server antwortet regelwidrig mit {Name(server)}", $"{name}: server responds non-compliantly with {Name(server)}"));
        }

        return new(LegacyTlsResult.Unklar, L.T($"{name}: Antwort ist kein TLS (erstes Byte 0x{response[0]:X2})", $"{name}: response is not TLS (first byte 0x{response[0]:X2})"));
    }

    /// <summary>
    /// Sendet den ClientHello an einen eingetragenen Endpunkt. Ist die Ablehnung nicht eindeutig (anderer Alert als 70,
    /// beendete Verbindung), folgt eine Gegenprobe mit TLS 1.2: Nimmt der Server sie an, war die Ablehnung versionsbedingt.
    /// </summary>
    public static LegacyTlsProbeResult Probe(string host, int port, ushort version, int timeoutMs)
    {
        var first = Exchange(host, port, version, timeoutMs, gegenprobe: false);
        if (!first.Gegenprobe) return first;

        var control = Exchange(host, port, Tls12, timeoutMs, gegenprobe: true);
        return control.Ergebnis == LegacyTlsResult.Angeboten
            ? new(LegacyTlsResult.Abgelehnt, L.T($"{first.Grund}; Gegenprobe: TLS 1.2 angenommen – Ablehnung ist versionsbedingt",
                $"{first.Grund}; control probe: TLS 1.2 accepted – rejection is due to the version"))
            : new(LegacyTlsResult.Unklar, L.T($"{first.Grund}; Gegenprobe mit TLS 1.2 ohne Ergebnis ({control.Grund})",
                $"{first.Grund}; control probe with TLS 1.2 without result ({control.Grund})"));
    }

    private static LegacyTlsProbeResult Exchange(string host, int port, ushort version, int timeoutMs, bool gegenprobe)
    {
        var name = Name(version);
        try
        {
            using var client = new TcpClient();
            var connect = client.ConnectAsync(host, port);
            if (!connect.Wait(timeoutMs) || !client.Connected)
                return new(LegacyTlsResult.Unklar, L.T($"{name}: Zeitüberschreitung beim Verbindungsaufbau", $"{name}: timeout while connecting"));

            client.ReceiveTimeout = timeoutMs;
            client.SendTimeout = timeoutMs;
            var stream = client.GetStream();
            var hello = BuildClientHello(host, version, gegenprobe);
            stream.Write(hello, 0, hello.Length);

            var buffer = new byte[16];
            var read = 0;
            while (read < 11)
            {
                int n;
                try { n = stream.Read(buffer, read, buffer.Length - read); }
                catch (IOException ex) when (ex.InnerException is SocketException se)
                {
                    if (se.SocketErrorCode == SocketError.TimedOut)
                        return new(LegacyTlsResult.Unklar, read > 0
                            ? L.T($"{name}: Zeitüberschreitung, Antwort unvollständig", $"{name}: timeout, response incomplete")
                            : L.T($"{name}: Zeitüberschreitung, keine Antwort", $"{name}: timeout, no response"));
                    if (se.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionAborted)
                        return read > 0 ? Evaluate(buffer.AsSpan(0, read), version)
                                        : new(LegacyTlsResult.Unklar, L.T($"{name}: Server hat die Verbindung zurückgesetzt", $"{name}: server reset the connection"), Gegenprobe: true);
                    throw;
                }
                if (n == 0) break;
                read += n;
                // Ein Alert ist nach 7 Bytes vollständig
                if (read >= 7 && buffer[0] == 0x15) break;
            }
            return Evaluate(buffer.AsSpan(0, read), version);
        }
        catch (Exception ex)
        {
            var root = ex is AggregateException ag ? ag.GetBaseException() : ex;
            return new(LegacyTlsResult.Unklar, $"{name}: {root.Message}");
        }
    }

    private static void AddU16(List<byte> list, int value)
    {
        list.Add((byte)(value >> 8));
        list.Add((byte)value);
    }
}
