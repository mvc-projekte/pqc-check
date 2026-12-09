using System.Diagnostics;
using System.DirectoryServices;
using System.Globalization;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace MVC.PqcCheck.Core;

/// <summary>Verbindung zum Active Directory (nur lesend, ohne RSAT).</summary>
internal sealed class AdContext
{
    public string Server { get; private init; } = "";
    public string ConfigNc { get; private init; } = "";
    public string DefaultNc { get; private init; } = "";
    public string DcHost { get; private init; } = "";
    public string DomainSid { get; private init; } = "";
    public string SchemaNc { get; private init; } = "";
    public string RootDomainSid { get; private init; } = "";

    /// <summary>Eigene Domäne und Stammdomäne des Forests – nur deren Administratorgruppen gelten als erwartet.</summary>
    public string[] EigeneDomaenen => new[] { DomainSid, RootDomainSid }.Where(s => s.Length > 0).Distinct().ToArray();
    private readonly Dictionary<Guid, string> _attributeNames = [];
    public string PkiBase => $"CN=Public Key Services,CN=Services,{ConfigNc}";

    /// <summary>Gruppen, die praktisch jeder Benutzer oder Computer hat.</summary>
    public string[] LowPrivSids =>
    [
        "S-1-1-0",          // Jeder
        "S-1-5-11",         // Authentifizierte Benutzer
        "S-1-5-32-545",     // Benutzer
        $"{DomainSid}-513", // Domänen-Benutzer
        $"{DomainSid}-514", // Domänen-Gäste
        $"{DomainSid}-515", // Domänencomputer
    ];

    /// <summary>
    /// LDAP mit Kerberos/Negotiate, signiert und verschlüsselt – schützt die gelesenen Daten gegen Manipulation unterwegs.
    /// </summary>
    internal const AuthenticationTypes Auth = AuthenticationTypes.Secure | AuthenticationTypes.Signing | AuthenticationTypes.Sealing;

    public static AdContext Connect(string? server)
    {
        var srv = server?.Trim() ?? "";
        if (srv.Length > 0) EnsureDomainController(srv);
        using var rootDse = new DirectoryEntry(Path(srv, "RootDSE"), null, null, Auth);
        var configNc = rootDse.Properties["configurationNamingContext"].Value as string ?? throw new InvalidOperationException(L.T("RootDSE ohne configurationNamingContext", "RootDSE without configurationNamingContext"));
        var defaultNc = rootDse.Properties["defaultNamingContext"].Value as string ?? throw new InvalidOperationException(L.T("RootDSE ohne defaultNamingContext", "RootDSE without defaultNamingContext"));
        var dcHost = rootDse.Properties["dnsHostName"].Value as string ?? "";
        var schemaNc = rootDse.Properties["schemaNamingContext"].Value as string ?? "";
        var rootNc = rootDse.Properties["rootDomainNamingContext"].Value as string ?? "";

        using var dom = new DirectoryEntry(Path(srv, defaultNc), null, null, Auth);
        var sidBytes = (byte[])dom.Properties["objectSid"].Value!;
        var sid = new SecurityIdentifier(sidBytes, 0).Value;

        var rootSid = sid;
        if (rootNc.Length > 0 && !rootNc.Equals(defaultNc, StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                using var root = new DirectoryEntry(Path(srv, rootNc), null, null, Auth);
                rootSid = root.Properties["objectSid"].Value is byte[] rb ? new SecurityIdentifier(rb, 0).Value : "";
            }
            catch
            {
                // Stammdomäne nicht lesbar: deren Admin-Gruppen gelten dann als „prüfen“ (mehr Befunde, kein Falsch-Negativ)
                rootSid = "";
            }
        }

        return new AdContext { Server = srv, ConfigNc = configNc, DefaultNc = defaultNc, DcHost = dcHost, DomainSid = sid, SchemaNc = schemaNc, RootDomainSid = rootSid };
    }

    /// <summary>Name eines Attributs zur schemaIDGUID (nur lesend, mit Zwischenspeicher). Unbekannt: die GUID selbst.</summary>
    public string AttributeName(Guid schemaIdGuid)
    {
        if (_attributeNames.TryGetValue(schemaIdGuid, out var known)) return known;
        var name = schemaIdGuid.ToString();
        if (SchemaNc.Length > 0)
        {
            try
            {
                var filter = $"(schemaIDGUID={LdapBytes(schemaIdGuid.ToByteArray())})";
                var res = Search(SchemaNc, filter, ["lDAPDisplayName"], SearchScope.OneLevel);
                if (res.Count > 0 && Str(res[0], "lDAPDisplayName") is { Length: > 0 } n) name = n;
            }
            catch
            {
                // Name ist nur Anzeige – die Bewertung hängt nicht davon ab
            }
        }
        _attributeNames[schemaIdGuid] = name;
        return name;
    }

    /// <summary>Bytes für einen LDAP-Filter maskieren (\xx je Byte).</summary>
    internal static string LdapBytes(byte[] bytes) => string.Concat(bytes.Select(b => "\\" + b.ToString("x2")));

    /// <summary>
    /// Ein im Profil eingetragener Domain Controller muss wirklich zur eigenen Domäne gehören.
    /// Sonst könnte ein manipuliertes Profil die Windows-Anmeldung an einen fremden Server schicken.
    /// </summary>
    private static void EnsureDomainController(string server)
    {
        if (!InputGuard.IsHostName(server)) throw new ArgumentException(L.T($"Ungültiger Name für den Domain Controller: {server}", $"Invalid name for the domain controller: {server}"));
        using var domain = System.DirectoryServices.ActiveDirectory.Domain.GetCurrentDomain();
        foreach (System.DirectoryServices.ActiveDirectory.DomainController dc in domain.DomainControllers)
        {
            var name = dc.Name ?? "";
            if (name.Equals(server, StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith(server + ".", StringComparison.OrdinalIgnoreCase)) return;
        }
        throw new InvalidOperationException(L.T($"„{server}“ ist kein Domain Controller der Domäne {domain.Name}. Aus Sicherheitsgründen wird keine Verbindung aufgebaut.",
            $"“{server}” is not a domain controller of the domain {domain.Name}. For security reasons, no connection is established."));
    }

    private static string Path(string server, string dn) => string.IsNullOrEmpty(server) ? $"LDAP://{dn}" : $"LDAP://{server}/{dn}";

    public List<SearchResult> Search(string baseDn, string filter, string[] properties, SearchScope scope = SearchScope.Subtree, bool withAcl = false)
    {
        using var root = new DirectoryEntry(Path(Server, baseDn), null, null, Auth);
        using var searcher = new DirectorySearcher(root)
        {
            Filter = filter,
            PageSize = 1000,
            SearchScope = scope,
        };
        foreach (var p in properties) searcher.PropertiesToLoad.Add(p);
        if (withAcl)
        {
            searcher.SecurityMasks = SecurityMasks.Dacl | SecurityMasks.Owner;
            searcher.PropertiesToLoad.Add("ntsecuritydescriptor");
        }

        var list = new List<SearchResult>();
        using var results = searcher.FindAll();
        foreach (SearchResult r in results) list.Add(r);
        return list;
    }

    public static object? Prop(SearchResult r, string name)
    {
        var v = r.Properties[name.ToLowerInvariant()];
        return v is { Count: > 0 } ? v[0] : null;
    }

    public static IEnumerable<object> Props(SearchResult r, string name)
    {
        var v = r.Properties[name.ToLowerInvariant()];
        if (v is null) yield break;
        foreach (var x in v) if (x is not null) yield return x;
    }

    public static string Str(SearchResult r, string name) => Prop(r, name)?.ToString() ?? "";

    public static long Long(SearchResult r, string name) => Prop(r, name) switch
    {
        int i => i,
        long l => l,
        string s when long.TryParse(s, out var x) => x,
        _ => 0,
    };

    public static string SidName(string sid)
    {
        try { return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value; }
        catch { return sid; }
    }
}

/// <summary>Aufruf von certutil.exe (signiertes Microsoft-Programm) – nur lesende Befehle.</summary>
internal static class CertUtil
{
    static CertUtil() => Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

    public sealed record Output(int ExitCode, string Text);

    public static Output Run(params string[] args) => Run(TimeSpan.FromSeconds(120), args);

    public static Output Run(TimeSpan timeout, params string[] args)
    {
        var enc = Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage);
        // Voller Pfad: verhindert, dass eine fremde certutil.exe aus dem Programm- oder Arbeitsordner gestartet wird
        var exe = System.IO.Path.Combine(Environment.SystemDirectory, "certutil.exe");
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = enc,
            StandardErrorEncoding = enc,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var p = Process.Start(psi) ?? throw new InvalidOperationException(L.T("certutil.exe konnte nicht gestartet werden", "certutil.exe could not be started"));
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit((int)timeout.TotalMilliseconds))
        {
            try { p.Kill(true); } catch { }
            return new Output(-1, L.T("Zeitüberschreitung bei certutil", "certutil timed out"));
        }
        Task.WaitAll(stdout, stderr);
        return new Output(p.ExitCode, stdout.Result + stderr.Result);
    }
}

internal static class Net
{
    public static bool TcpPortOpen(string host, int port, int timeoutMs)
    {
        try
        {
            using var client = new TcpClient();
            var task = client.ConnectAsync(host, port);
            return task.Wait(timeoutMs) && client.Connected;
        }
        catch
        {
            return false;
        }
    }
}

internal static class Csv
{
    /// <summary>Zerlegt eine CSV-Zeile mit Anführungszeichen (Trenner Komma).</summary>
    public static List<string> ParseLine(string line, char sep = ',')
    {
        var result = new List<string>();
        var sb = new StringBuilder();
        var inQuotes = false;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                    else inQuotes = false;
                }
                else sb.Append(c);
            }
            else if (c == '"') inQuotes = true;
            else if (c == sep) { result.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(c);
        }
        result.Add(sb.ToString());
        return result;
    }

    public static string Escape(string? value, char sep = ';')
    {
        var v = value ?? "";
        // Schutz vor CSV-/Formel-Injection: Werte aus Zertifikaten könnten mit = + - @ beginnen
        // (ein einzelnes „-“ als Platzhalter ist harmlos und bleibt unverändert)
        if (v.Length > 0 && "=+-@\t\r".Contains(v[0]) && v != "-") v = "'" + v;
        return v.IndexOfAny(new[] { sep, '"', '\n', '\r' }) >= 0 ? "\"" + v.Replace("\"", "\"\"") + "\"" : v;
    }
}

/// <summary>Prüft Eingaben aus Profilen und Parametern.</summary>
internal static class InputGuard
{
    private static readonly Regex Host = new(@"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*$",
        RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>DNS-Name oder IPv4-Adresse, keine Pfade, keine Sonderzeichen.</summary>
    public static bool IsHostName(string? value) => !string.IsNullOrWhiteSpace(value) && Host.IsMatch(value.Trim());
}
