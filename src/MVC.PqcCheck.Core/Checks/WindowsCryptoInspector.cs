using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace MVC.PqcCheck.Core.Checks;

/// <summary>Windows-Version und Patchstand dieses Rechners.</summary>
internal sealed record WindowsInfo(string ProductName, string DisplayVersion, int Build, int Ubr, bool IsServer)
{
    public string Text => $"{ProductName} {DisplayVersion} (Build {Build}.{Ubr})".Replace("  ", " ").Trim();

    public static WindowsInfo Read()
    {
        using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        var build = int.TryParse(k?.GetValue("CurrentBuildNumber") as string, out var b) ? b : Environment.OSVersion.Version.Build;
        var ubr = k?.GetValue("UBR") is int u ? u : 0;
        var product = k?.GetValue("ProductName") as string ?? "Windows";
        var server = string.Equals(k?.GetValue("InstallationType") as string, "Server", StringComparison.OrdinalIgnoreCase)
                     || product.Contains("Server", StringComparison.OrdinalIgnoreCase);
        // Windows 11 meldet sich in der Registry teils noch als „Windows 10“
        if (!server && build >= 22000) product = product.Replace("Windows 10", "Windows 11");
        return new WindowsInfo(product, k?.GetValue("DisplayVersion") as string ?? "", build, ubr, server);
    }
}

/// <summary>
/// Prüft Windows-Kryptografie dieses Rechners: verfügbare PQC-Verfahren (CNG), Patchstand für
/// hybriden ML-KEM-Schlüsselaustausch in Schannel, konfigurierte TLS-Gruppen, TLS 1.3, Cipher-Suites
/// per Gruppenrichtlinie und installierte Kryptografie-Anbieter. Alles nur lesend.
/// </summary>
internal static class WindowsCryptoInspector
{
    private static string B => Bereich.Lokal;

    [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int BCryptOpenAlgorithmProvider(out IntPtr phAlgorithm, string pszAlgId, string? pszImplementation, uint dwFlags);

    [DllImport("bcrypt.dll")]
    private static extern int BCryptCloseAlgorithmProvider(IntPtr hAlgorithm, uint dwFlags);

    /// <summary>Fragt Windows (CNG) direkt, ob ein Verfahren verfügbar ist.</summary>
    internal static bool CngHas(string algorithm)
    {
        try
        {
            var rc = BCryptOpenAlgorithmProvider(out var h, algorithm, null, 0);
            if (rc != 0) return false;
            BCryptCloseAlgorithmProvider(h, 0);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Namen der hybriden bzw. reinen ML-KEM-Gruppen in Schannel.</summary>
    internal static readonly string[] MlKemGroups = ["x25519_mlkem768", "secp256r1_mlkem768", "secp384r1_mlkem1024", "mlkem512", "mlkem768", "mlkem1024"];

    /// <summary>
    /// Mindest-Patchstand für hybriden ML-KEM-Schlüsselaustausch in Schannel (TLS 1.3), allgemein verteilte Updates:
    /// Windows 11 24H2/25H2 ab 26100.8524 bzw. 26200.8524 (KB5089573, 26.05.2026, optionales Vorschau-Update),
    /// Windows 11 26H1 ab 28000.2340 (KB5095091, 23.06.2026, optionales Vorschau-Update),
    /// Windows Server 2025 ab 26100.33158 (KB5099536, 14.07.2026, Sicherheitsupdate).
    /// Die früher genannten Stände 26100.8514 und 28000.2173 waren Insider-Builds (Release Preview).
    /// Quellen (abgerufen 07.12.2026):
    /// https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389 (Fassung 2.0 vom 28.09.2026),
    /// https://support.microsoft.com/kb/5099536 (14.07.2026),
    /// https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later (Gruppennamen, Stand 20.10.2026).
    /// </summary>
    internal static bool SchannelMlKemExpected(WindowsInfo w) => w switch
    {
        { IsServer: true, Build: 26100 } => w.Ubr >= 33158,
        { IsServer: true } => w.Build > 26100,
        { Build: 26100 or 26200 } => w.Ubr >= 8524,
        { Build: 28000 } => w.Ubr >= 2340,
        _ => w.Build > 28000,
    };

    internal static List<string> ReadMultiOrList(RegistryKey? key, string name) => key?.GetValue(name) switch
    {
        string[] arr => arr.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()).ToList(),
        string s => s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList(),
        _ => [],
    };

    /// <summary>Bewertet eine Cipher-Suite: Kritisch = gebrochen, Handeln = ohne Forward Secrecy.</summary>
    internal static Rating CipherRating(string suite)
    {
        var s = suite.ToUpperInvariant();
        if (s.Contains("NULL") || s.Contains("RC4") || s.Contains("3DES") || s.Contains("_DES_") || s.Contains("EXPORT") || s.Contains("MD5")) return Rating.Kritisch;
        if (s.StartsWith("TLS_RSA_") || s.StartsWith("TLS_PSK_")) return Rating.Handeln;
        if (s.Contains("_CBC_") && s.EndsWith("_SHA")) return Rating.Hinweis;
        return Rating.OK;
    }

    public static (List<Finding> Findings, ReportTable Table, List<CryptoAsset> Assets) Run(Action<string> log)
    {
        var findings = new List<Finding>();
        var assets = new List<CryptoAsset>();
        var table = new ReportTable(L.T("Windows-Kryptografie", "Windows cryptography"), L.T("Bereich", "Area"), L.T("Eintrag", "Entry"), L.T("Wert", "Value"),
            L.T("Quantensicher", "Quantum-safe"));
        var me = Environment.MachineName;
        log(L.T("Prüfe Windows-Kryptografie (CNG, Schannel, Gruppenrichtlinien) ...", "Checking Windows cryptography (CNG, Schannel, group policies) ..."));

        // 1) Windows-Version und Patchstand
        var w = WindowsInfo.Read();
        findings.Add(new Finding(B, me, L.T("Windows-Version und Patchstand", "Windows version and patch level"), w.Text, Rating.Info));
        table.Add("Windows", "Version", w.Text, "-");

        // 2) PQC-Verfahren in CNG (direkt bei Windows nachgefragt)
        // Text bleibt als Name in der CBOM unverändert, Anzeige steht in der Tabelle
        var algs = new (string Id, string Text, string Anzeige, bool Pqc)[]
        {
            ("ML-KEM", "ML-KEM (Schlüsselaustausch, FIPS 203)", L.T("ML-KEM (Schlüsselaustausch, FIPS 203)", "ML-KEM (key exchange, FIPS 203)"), true),
            ("ML-DSA", "ML-DSA (Signatur, FIPS 204)", L.T("ML-DSA (Signatur, FIPS 204)", "ML-DSA (signature, FIPS 204)"), true),
            ("SLH-DSA", "SLH-DSA (Signatur, FIPS 205)", L.T("SLH-DSA (Signatur, FIPS 205)", "SLH-DSA (signature, FIPS 205)"), true),
            ("RSA", "RSA", "RSA", false),
            ("ECDH_P256", "ECDH P-256", "ECDH P-256", false),
            ("ECDSA_P256", "ECDSA P-256", "ECDSA P-256", false),
            ("AES", "AES", "AES", false),
            ("SHA256", "SHA-256", "SHA-256", false),
            ("SHA3-256", "SHA3-256", "SHA3-256", false),
        };
        var avail = new Dictionary<string, bool>();
        foreach (var (id, text, anzeige, pqc) in algs)
        {
            var has = CngHas(id);
            avail[id] = has;
            table.Add(L.T("CNG-Verfahren", "CNG algorithm"), anzeige, has ? L.T("verfügbar", "available") : L.T("nicht verfügbar", "not available"),
                pqc ? (has ? QuantumSafe.Ja.Text() : "-") : QuantumSafe.Nein.Text());
            if (has) assets.Add(new CryptoAsset("algorithm", text, $"{me}: Windows CNG", id));
        }
        var mlkem = avail["ML-KEM"];
        var mldsa = avail["ML-DSA"];
        var ja = L.T("ja", "yes");
        var nein = L.T("nein", "no");
        findings.Add(new Finding(B, me, Texte.WindowsPqc,
            $"ML-KEM: {(mlkem ? ja : nein)} · ML-DSA: {(mldsa ? ja : nein)}",
            mlkem && mldsa ? Rating.OK : Rating.Hinweis, mlkem && mldsa ? QuantumSafe.Ja : QuantumSafe.Nein,
            mlkem && mldsa ? "" : L.T("Windows 11 24H2/25H2 bzw. Windows Server 2025 mit Updates ab November 2025 (KB5068861, 11.11.2025) einsetzen.",
                "Use Windows 11 24H2/25H2 or Windows Server 2025 with updates from November 2025 onwards (KB5068861, 2025-11-11).")));

        // 3) Schannel: hybrider ML-KEM-Schlüsselaustausch
        var expected = SchannelMlKemExpected(w);
        using var polKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002");
        using var locKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002");
        var polGroups = ReadMultiOrList(polKey, "EccCurves");
        var locGroups = ReadMultiOrList(locKey, "EccCurves");
        var groups = polGroups.Count > 0 ? polGroups : locGroups;
        var source = polGroups.Count > 0 ? L.T("Gruppenrichtlinie", "group policy")
            : locGroups.Count > 0 ? L.T("lokale Einstellung", "local setting") : L.T("Windows-Standard", "Windows default");
        var groupText = groups.Count > 0 ? string.Join(", ", groups) : L.T("curve25519, nistP256, nistP384 (Standard)", "curve25519, nistP256, nistP384 (default)");
        var mlkemOn = groups.Any(g => MlKemGroups.Contains(g, StringComparer.OrdinalIgnoreCase));
        table.Add("Schannel", L.T($"TLS-Gruppen ({source})", $"TLS groups ({source})"), groupText, mlkemOn ? QuantumSafe.Ja.Text() : QuantumSafe.Nein.Text());

        findings.Add(new Finding(B, me, L.T("Schannel kann hybriden ML-KEM-Schlüsselaustausch (Patchstand)", "Schannel supports hybrid ML-KEM key exchange (patch level)"),
            expected ? L.T("ja, laut Patchstand", "yes, according to patch level") : L.T("nein – Patchstand zu alt oder Windows-Version zu alt", "no – patch level too old or Windows version too old"),
            expected ? Rating.OK : Rating.Hinweis, expected ? QuantumSafe.Ja : QuantumSafe.Nein,
            expected ? "" : L.T("Windows 11 24H2/25H2 ab 26100.8524 bzw. 26200.8524 (KB5089573), 26H1 ab 28000.2340 (KB5095091) oder Windows Server 2025 ab 26100.33158 (KB5099536, 14.07.2026) einspielen.",
                "Install Windows 11 24H2/25H2 from 26100.8524 or 26200.8524 (KB5089573), 26H1 from 28000.2340 (KB5095091) or Windows Server 2025 from 26100.33158 (KB5099536, 2026-07-14).")));

        findings.Add(new Finding(B, me, Texte.HybriderTls,
            mlkemOn ? L.T($"aktiviert ({source}): {groupText}", $"enabled ({source}): {groupText}") : L.T($"nicht aktiviert ({source}): {groupText}", $"not enabled ({source}): {groupText}"),
            mlkemOn ? Rating.OK : expected ? Rating.Handeln : Rating.Hinweis, mlkemOn ? QuantumSafe.Ja : QuantumSafe.Nein,
            mlkemOn ? "" : expected
                ? L.T("Per Gruppenrichtlinie „ECC Curve Order“ (Netzwerk > SSL-Konfigurationseinstellungen) z. B. x25519_mlkem768 und secp256r1_mlkem768 vor die klassischen Gruppen setzen – vorher mit Clients und Geräten testen.",
                    "Use the group policy “ECC Curve Order” (Network > SSL Configuration Settings) to place e.g. x25519_mlkem768 and secp256r1_mlkem768 before the classic groups – test with clients and devices first.")
                : L.T("Erst Patchstand anheben, dann ML-KEM-Gruppen per Gruppenrichtlinie aktivieren.", "First raise the patch level, then enable the ML-KEM groups via group policy."),
            L.T("Ohne aktivierte ML-KEM-Gruppen nutzt Windows auch mit TLS 1.3 nur klassische Verfahren. Mitgeschnittene Verbindungen könnten später entschlüsselt werden („Harvest now, decrypt later“).",
                "Without enabled ML-KEM groups, Windows uses only classic algorithms even with TLS 1.3. Recorded connections could be decrypted later (“harvest now, decrypt later”).")));
        assets.Add(new CryptoAsset("protocol", "Schannel TLS-Gruppen", $"{me}: Schannel", ProtocolVersion: "TLS 1.3",
            CipherSuite: mlkemOn ? string.Join(",", groups.Where(g => g.Contains("mlkem", StringComparison.OrdinalIgnoreCase))).ToUpperInvariant() : ""));

        // 4) TLS 1.3 (Voraussetzung für ML-KEM)
        foreach (var side in new[] { "Server", "Client" })
        {
            using var k = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3\{side}");
            var enabled = k?.GetValue("Enabled") is int e ? e : (int?)null;
            var off = enabled == 0;
            findings.Add(new Finding(B, me, $"TLS 1.3 ({side})",
                off ? L.T("deaktiviert", "disabled") : enabled is null ? L.T("Windows-Standard (aktiv ab Windows 11 / Server 2022)", "Windows default (active from Windows 11 / Server 2022)") : L.T("aktiviert", "enabled"),
                off ? Rating.Handeln : Rating.OK,
                Empfehlung: off ? L.T("TLS 1.3 einschalten – nur damit ist quantensicherer Schlüsselaustausch möglich.", "Enable TLS 1.3 – quantum-safe key exchange is only possible with it.") : ""));
        }

        // 5) Cipher-Suites per Gruppenrichtlinie
        var suites = ReadMultiOrList(polKey, "Functions");
        if (suites.Count == 0)
        {
            findings.Add(new Finding(B, me, L.T("Cipher-Suites (Gruppenrichtlinie)", "Cipher suites (group policy)"),
                L.T("nicht per Richtlinie festgelegt (Windows-Standard)", "not specified by policy (Windows default)"), Rating.Info,
                Empfehlung: L.T("Optional per Gruppenrichtlinie „SSL Cipher Suite Order“ auf moderne Suites (TLS 1.3, ECDHE mit AES-GCM) beschränken.",
                    "Optionally restrict to modern suites (TLS 1.3, ECDHE with AES-GCM) via the group policy “SSL Cipher Suite Order”.")));
        }
        else
        {
            foreach (var s in suites) table.Add("Schannel", L.T("Cipher-Suite (GPO)", "Cipher suite (GPO)"), s, QuantumSafe.Nein.Text());
            var bad = suites.Select(s => (Suite: s, Rate: CipherRating(s))).Where(x => x.Rate >= Rating.Hinweis).ToList();
            var worst = bad.Select(x => x.Rate).MaxRating();
            var veraltet = string.Join(", ", bad.Take(6).Select(x => x.Suite));
            findings.Add(new Finding(B, me, L.T("Cipher-Suites (Gruppenrichtlinie)", "Cipher suites (group policy)"),
                bad.Count == 0 ? L.T($"{suites.Count} Suites, alle modern", $"{suites.Count} suites, all modern")
                    : L.T($"{bad.Count} von {suites.Count} Suites veraltet: {veraltet}", $"{bad.Count} of {suites.Count} suites outdated: {veraltet}"),
                bad.Count == 0 ? Rating.OK : worst,
                Empfehlung: bad.Count == 0 ? "" : L.T("Suites ohne Forward Secrecy (TLS_RSA_…), mit RC4/3DES/NULL und alte CBC-SHA1-Suites aus der Richtlinie entfernen.",
                    "Remove suites without forward secrecy (TLS_RSA_…), with RC4/3DES/NULL and old CBC-SHA1 suites from the policy.")));
        }

        // 6) Installierte Kryptografie-Anbieter (CAPI und CNG-Schlüsselspeicher)
        using (var csp = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography\Defaults\Provider"))
        {
            var names = csp?.GetSubKeyNames() ?? Array.Empty<string>();
            foreach (var n in names) table.Add(L.T("Anbieter (CAPI, veraltet)", "Provider (CAPI, outdated)"), n, L.T("installiert", "installed"), QuantumSafe.Nein.Text());
            findings.Add(new Finding(B, me, L.T("Alte Kryptografie-Anbieter (CAPI/CSP)", "Old cryptographic providers (CAPI/CSP)"),
                L.T($"{names.Length} installiert", $"{names.Length} installed"), Rating.Info,
                Empfehlung: L.T("CAPI-Anbieter können keine PQC-Verfahren. Neue Zertifikatvorlagen immer mit Schlüsselspeicheranbieter (KSP/CNG) anlegen.",
                    "CAPI providers do not support PQC algorithms. Always create new certificate templates with a key storage provider (KSP/CNG).")));
        }
        using (var ksp = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Cryptography\Providers"))
        {
            foreach (var n in ksp?.GetSubKeyNames() ?? Array.Empty<string>()) table.Add(L.T("Anbieter (CNG)", "Provider (CNG)"), n, L.T("registriert", "registered"), "-");
        }

        return (findings, table, assets);
    }
}
