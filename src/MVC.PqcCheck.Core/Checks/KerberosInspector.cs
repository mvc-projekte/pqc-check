namespace MVC.PqcCheck.Core.Checks;

internal sealed record DcInfo(string Name, string Dns, string Os);

internal sealed record KerberosInventory(List<Finding> Findings, ReportTable Table, List<DcInfo> Dcs);

internal static class KerberosInspector
{
    private static string B => Bereich.Kerberos;

    public static string EncTypes(long? value)
    {
        if (value is null) return L.T("nicht gesetzt", "not set");
        if ((value.Value & 0x1F) == 0) return L.T($"kein Verfahren gesetzt (0x{value.Value:X}) – Windows-Standard", $"no algorithm set (0x{value.Value:X}) – Windows default");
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
        var table = new ReportTable("Kerberos", L.T("Typ", "Type"), L.T("Konto", "Account"), L.T("Verschlüsselung", "Encryption"),
            L.T("Kennwort gesetzt", "Password set"), L.T("Bewertung", "Rating"));
        var dcs = new List<DcInfo>();
        var now = DateTime.Now;

        log(L.T("Lese Domain Controller ...", "Reading domain controllers ..."));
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
                Rating.Hinweis => L.T("Per GPO „Netzwerksicherheit: Für Kerberos zulässige Verschlüsselungstypen konfigurieren“ nur AES128/AES256 festlegen.",
                    "Use the GPO setting “Network security: Configure encryption types allowed for Kerberos” to allow only AES128/AES256."),
                _ => L.T("RC4/DES abschalten, nur AES zulassen (vorher alte Geräte und Dienstkonten prüfen).",
                    "Disable RC4/DES and allow only AES (check old devices and service accounts first)."),
            };
            findings.Add(new Finding(B, $"DC {name}", L.T("Erlaubte Kerberos-Verschlüsselung", "Allowed Kerberos encryption"), EncTypes(enc), rate,
                rate == Rating.OK ? QuantumSafe.Ja : QuantumSafe.Nein, tip, os));
            table.Add(L.T("Domain Controller", "Domain controller"), name, EncTypes(enc), "", rate.Text());
        }

        log(L.T("Lese Dienstkonten mit SPN ...", "Reading service accounts with SPN ..."));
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
                tips.Add(L.T("Für das Konto „Dieses Konto unterstützt Kerberos AES 256“ setzen und das Kennwort danach neu vergeben.",
                    "Set “This account supports Kerberos AES 256 bit encryption” for the account and then reset the password."));
            }
            if (pwd is { } p && (now - p).TotalDays > 365)
            {
                ratings.Add(Rating.Hinweis);
                tips.Add(L.T("Kennwort ist älter als 1 Jahr – lang und zufällig neu setzen oder gMSA verwenden.",
                    "Password is older than 1 year – reset it to a long random value or use a gMSA."));
            }
            var final = ratings.MaxRating();
            findings.Add(new Finding(B, L.T($"Dienstkonto {sam}", $"Service account {sam}"), L.T("Kerberos-Verschlüsselung / Kennwortalter", "Kerberos encryption / password age"),
                L.T($"{EncTypes(enc)} · Kennwort gesetzt {Fmt.Date(pwd)}", $"{EncTypes(enc)} · password set {Fmt.Date(pwd)}"), final, Empfehlung: string.Join(" ", tips),
                Details: L.T("Dienstkonten mit RC4 sind besonders leicht per „Kerberoasting“ angreifbar.",
                    "Service accounts with RC4 are particularly easy to attack via “Kerberoasting”.")));
            table.Add(L.T("Dienstkonto (SPN)", "Service account (SPN)"), sam, EncTypes(enc), Fmt.Date(pwd), final.Text());
        }

        (int Flag, string Text, string Tip)[] uacChecks =
        [
            (2097152, L.T("Nur DES-Verschlüsselung", "DES encryption only"),
                L.T("Option „Nur DES-Verschlüsselungstypen für dieses Konto verwenden“ entfernen.", "Clear the option “Use only Kerberos DES encryption types for this account”.")),
            (4194304, L.T("Keine Kerberos-Vorauthentifizierung (AS-REP-Roasting)", "No Kerberos pre-authentication (AS-REP roasting)"),
                L.T("Option „Keine Kerberos-Vorauthentifizierung erforderlich“ entfernen.", "Clear the option “Do not require Kerberos preauthentication”.")),
        ];
        foreach (var ck in uacChecks)
        {
            var filter = $"(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:={ck.Flag})(!(userAccountControl:1.2.840.113556.1.4.803:=2)))";
            foreach (var r in ctx.Search(ctx.DefaultNc, filter, ["sAMAccountName"]))
            {
                var konto = pseudo.Name(AdContext.Str(r, "sAMAccountName"));
                findings.Add(new Finding(B, L.T($"Konto {konto}", $"Account {konto}"), ck.Text, L.T("gesetzt", "set"), Rating.Kritisch, Empfehlung: ck.Tip));
            }
        }

        foreach (var r in ctx.Search(ctx.DefaultNc, "(sAMAccountName=krbtgt)", ["pwdLastSet"]))
        {
            var pls = AdContext.Long(r, "pwdLastSet");
            if (pls <= 0) continue;
            var d = DateTime.FromFileTime(pls);
            var age = (int)(now - d).TotalDays;
            findings.Add(new Finding(B, "krbtgt", L.T("Kennwortalter des Kerberos-Hauptkontos", "Password age of the Kerberos main account"),
                L.T($"zuletzt geändert {Fmt.Date(d)} ({age} Tage)", $"last changed {Fmt.Date(d)} ({age} days)"),
                age > 180 ? Rating.Hinweis : Rating.OK,
                Empfehlung: age > 180 ? L.T("krbtgt-Kennwort geplant zweimal (mit Abstand) zurücksetzen – mit dem offiziellen Microsoft-Verfahren.",
                    "Reset the krbtgt password twice in a planned way (with an interval between) – using the official Microsoft procedure.") : ""));
        }

        if (rc4Count == 0)
        {
            findings.Add(new Finding(B, L.T("Dienstkonten", "Service accounts"), L.T("RC4-fähige Dienstkonten", "RC4-capable service accounts"),
                L.T("keine gefunden", "none found"), Rating.OK, QuantumSafe.Ja));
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
