namespace MVC.PqcCheck.Core.Checks;

internal sealed record DcInfo(string Name, string Dns, string Os);

internal sealed record KerberosInventory(List<Finding> Findings, ReportTable Table, List<DcInfo> Dcs);

internal static class KerberosInspector
{
    private const string B = Bereich.Kerberos;

    public static string EncTypes(long? value)
    {
        if (value is null) return "nicht gesetzt";
        if ((value.Value & 0x1F) == 0) return $"kein Verfahren gesetzt (0x{value.Value:X}) – Windows-Standard";
        var v = value.Value;
        var names = new List<string>();
        if ((v & 0x1) != 0) names.Add("DES-CRC");
        if ((v & 0x2) != 0) names.Add("DES-MD5");
        if ((v & 0x4) != 0) names.Add("RC4");
        if ((v & 0x8) != 0) names.Add("AES128");
        if ((v & 0x10) != 0) names.Add("AES256");
        if ((v & 0x20) != 0) names.Add("AES256-SK");
        return names.Count == 0 ? $"0x{v:X}" : string.Join(", ", names);
    }

    /// <summary>
    /// Kein Verschlüsselungsverfahren ausdrücklich gesetzt: Attribut fehlt, ist 0 oder enthält nur Zusatzbits (z. B. AES256-SK).
    /// Dann gelten die Standardwerte von Windows – für Konten mit SPN einschließlich RC4.
    /// </summary>
    public static bool OhneVerfahren(long? value) => value is null || (value.Value & 0x1F) == 0;

    public static Rating EncRating(long? value)
    {
        if (OhneVerfahren(value)) return Rating.Hinweis;
        var v = value!.Value;
        if ((v & 0x3) != 0) return Rating.Kritisch;
        var rc4 = (v & 0x4) != 0;
        var aes = (v & 0x18) != 0;
        if (rc4 && !aes) return Rating.Kritisch;
        if (rc4) return Rating.Handeln;
        return Rating.OK;
    }

    public static KerberosInventory Run(AdContext ctx, Action<string> log, bool ohneNamen = false)
    {
        var pseudo = new Pseudonyme(ohneNamen);
        var findings = new List<Finding>();
        var table = new ReportTable("Kerberos", "Typ", "Konto", "Verschlüsselung", "Kennwort gesetzt", "Bewertung");
        var dcs = new List<DcInfo>();
        var now = DateTime.Now;

        log("Lese Domain Controller ...");
        foreach (var r in ctx.Search(ctx.DefaultNc, "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))",
                     ["name", "dNSHostName", "operatingSystem", "msDS-SupportedEncryptionTypes"]))
        {
            var name = AdContext.Str(r, "name");
            var os = AdContext.Str(r, "operatingSystem");
            dcs.Add(new DcInfo(name, AdContext.Str(r, "dNSHostName"), os));
            long? enc = AdContext.Prop(r, "msDS-SupportedEncryptionTypes") is null ? null : AdContext.Long(r, "msDS-SupportedEncryptionTypes");
            var rate = EncRating(enc);
            var tip = rate switch
            {
                Rating.OK => "",
                Rating.Hinweis => "Per GPO „Netzwerksicherheit: Für Kerberos zulässige Verschlüsselungstypen konfigurieren“ nur AES128/AES256 festlegen.",
                _ => "RC4/DES abschalten, nur AES zulassen (vorher alte Geräte und Dienstkonten prüfen).",
            };
            findings.Add(new Finding(B, $"DC {name}", "Erlaubte Kerberos-Verschlüsselung", EncTypes(enc), rate,
                rate == Rating.OK ? QuantumSafe.Ja : QuantumSafe.Nein, tip, os));
            table.Add("Domain Controller", name, EncTypes(enc), "", rate.Text());
        }

        log("Lese Dienstkonten mit SPN ...");
        var rc4Count = 0;
        foreach (var r in ctx.Search(ctx.DefaultNc,
                     "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*)(!(sAMAccountName=krbtgt))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
                     ["sAMAccountName", "msDS-SupportedEncryptionTypes", "pwdLastSet"]))
        {
            var sam = pseudo.Name(AdContext.Str(r, "sAMAccountName"));
            long? enc = AdContext.Prop(r, "msDS-SupportedEncryptionTypes") is null ? null : AdContext.Long(r, "msDS-SupportedEncryptionTypes");
            var pls = AdContext.Long(r, "pwdLastSet");
            DateTime? pwd = pls > 0 ? DateTime.FromFileTime(pls) : null;

            var rate = OhneVerfahren(enc) ? Rating.Handeln : EncRating(enc);   // ohne Angabe (auch 0) kann das Konto RC4
            var tips = new List<string>();
            var ratings = new List<Rating> { rate };
            if (rate != Rating.OK)
            {
                rc4Count++;
                tips.Add("Für das Konto „Dieses Konto unterstützt Kerberos AES 256“ setzen und das Kennwort danach neu vergeben.");
            }
            if (pwd is { } p && (now - p).TotalDays > 365)
            {
                ratings.Add(Rating.Hinweis);
                tips.Add("Kennwort ist älter als 1 Jahr – lang und zufällig neu setzen oder gMSA verwenden.");
            }
            var final = ratings.MaxRating();
            findings.Add(new Finding(B, $"Dienstkonto {sam}", "Kerberos-Verschlüsselung / Kennwortalter",
                $"{EncTypes(enc)} · Kennwort gesetzt {Fmt.Date(pwd)}", final, Empfehlung: string.Join(" ", tips),
                Details: "Dienstkonten mit RC4 sind besonders leicht per „Kerberoasting“ angreifbar."));
            table.Add("Dienstkonto (SPN)", sam, EncTypes(enc), Fmt.Date(pwd), final.Text());
        }

        (int Flag, string Text, string Tip)[] uacChecks =
        [
            (2097152, "Nur DES-Verschlüsselung", "Option „Nur DES-Verschlüsselungstypen für dieses Konto verwenden“ entfernen."),
            (4194304, "Keine Kerberos-Vorauthentifizierung (AS-REP-Roasting)", "Option „Keine Kerberos-Vorauthentifizierung erforderlich“ entfernen."),
        ];
        foreach (var ck in uacChecks)
        {
            var filter = $"(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:={ck.Flag})(!(userAccountControl:1.2.840.113556.1.4.803:=2)))";
            foreach (var r in ctx.Search(ctx.DefaultNc, filter, ["sAMAccountName"]))
            {
                findings.Add(new Finding(B, $"Konto {pseudo.Name(AdContext.Str(r, "sAMAccountName"))}", ck.Text, "gesetzt", Rating.Kritisch, Empfehlung: ck.Tip));
            }
        }

        foreach (var r in ctx.Search(ctx.DefaultNc, "(sAMAccountName=krbtgt)", ["pwdLastSet"]))
        {
            var pls = AdContext.Long(r, "pwdLastSet");
            if (pls <= 0) continue;
            var d = DateTime.FromFileTime(pls);
            var age = (int)(now - d).TotalDays;
            findings.Add(new Finding(B, "krbtgt", "Kennwortalter des Kerberos-Hauptkontos", $"zuletzt geändert {Fmt.Date(d)} ({age} Tage)",
                age > 180 ? Rating.Hinweis : Rating.OK,
                Empfehlung: age > 180 ? "krbtgt-Kennwort geplant zweimal (mit Abstand) zurücksetzen – mit dem offiziellen Microsoft-Verfahren." : ""));
        }

        if (rc4Count == 0)
        {
            findings.Add(new Finding(B, "Dienstkonten", "RC4-fähige Dienstkonten", "keine gefunden", Rating.OK, QuantumSafe.Ja));
        }
        return new KerberosInventory(findings, table, dcs);
    }
}

/// <summary>Ersetzt Kontonamen auf Wunsch durch laufende Nummern (gleiches Konto = gleiche Nummer).</summary>
internal sealed class Pseudonyme(bool aktiv)
{
    private readonly Dictionary<string, string> _map = new(StringComparer.OrdinalIgnoreCase);

    public string Name(string echt)
    {
        if (!aktiv) return echt;
        if (!_map.TryGetValue(echt, out var p)) _map[echt] = p = $"#{_map.Count + 1}";
        return p;
    }
}
