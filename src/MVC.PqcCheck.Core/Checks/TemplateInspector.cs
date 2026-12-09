using System.DirectoryServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace MVC.PqcCheck.Core.Checks;

internal sealed record TemplateInventory(List<Finding> Findings, ReportTable Table, Dictionary<string, string> OidMap, List<CryptoAsset> Assets);

/// <summary>Einordnung eines Kontos oder einer Gruppe in einer Zugriffsliste.</summary>
internal enum PrincipalKind
{
    /// <summary>Administratoren, Domain Controller, SYSTEM – Rechte sind erwartet.</summary>
    Privilegiert,
    /// <summary>Praktisch jeder Benutzer oder Computer (Jeder, Domänen-Benutzer …) oder im Profil als große Gruppe benannt.</summary>
    Niedrig,
    /// <summary>Andere Gruppe oder anderes Konto – Größe unbekannt, muss geprüft werden.</summary>
    Unbekannt,
}

/// <summary>
/// Ergebnis der Rechteprüfung einer Vorlage.
/// Enroll/Write: Gruppen für praktisch jeden Benutzer. EnrollPruefen/WritePruefen: andere, nicht privilegierte Gruppen.
/// </summary>
internal sealed record TemplateAcl(
    List<string> Enroll,
    List<string> Write,
    List<string> EnrollPruefen,
    List<string> WritePruefen,
    string Owner = "",
    PrincipalKind OwnerKind = PrincipalKind.Privilegiert,
    bool Lesbar = true,
    bool OwnerLesbar = true)
{
    public static TemplateAcl NichtLesbar() => new([], [], [], [], Lesbar: false);
}

internal static class TemplateInspector
{
    private const string B = Bereich.Vorlagen;

    private static readonly Guid GuidEnroll = new("0e10c968-78fb-11d2-90d4-00c04f79dc55");
    private static readonly Guid GuidAutoEnroll = new("a05b8cc2-17bc-4802-a710-e7c15ab866a2");

    private const string EkuClientAuth = "1.3.6.1.5.5.7.3.2";
    private const string EkuSmartcard = "1.3.6.1.4.1.311.20.2.2";
    private const string EkuPkinit = "1.3.6.1.5.2.3.4";
    private const string EkuAny = "2.5.29.37.0";
    private const string EkuAgent = "1.3.6.1.4.1.311.20.2.1";

    /// <summary>
    /// Relative IDs privilegierter Gruppen und Konten (Administrator, Domänen-/Organisations-/Schema-Admins, DCs, Zertifikatherausgeber,
    /// Schlüssel-Admins). Gelten nur für die eigene Domäne und die Stammdomäne des Forests; schreibgeschützte DCs (RODC) zählen nicht.
    /// </summary>
    private static readonly int[] PrivilegedRids = [500, 512, 516, 517, 518, 519, 526, 527];

    /// <summary>Feste privilegierte SIDs: SYSTEM, Administratoren, Organisations-DCs, Ersteller-Besitzer (nur Vererbung), SELF.</summary>
    private static readonly string[] PrivilegedSids = ["S-1-5-18", "S-1-5-32-544", "S-1-5-9", "S-1-3-0", "S-1-5-10"];

    internal static PrincipalKind Classify(string sid, IReadOnlyCollection<string> lowSids, IReadOnlyCollection<string>? eigeneDomaenen = null)
    {
        if (lowSids.Contains(sid, StringComparer.OrdinalIgnoreCase)) return PrincipalKind.Niedrig;
        if (PrivilegedSids.Contains(sid, StringComparer.OrdinalIgnoreCase)) return PrincipalKind.Privilegiert;
        if (sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
        {
            var i = sid.LastIndexOf('-');
            // Domänenteil muss passen: -512 einer fremden Domäne oder eines lokalen Rechners ist hier nicht „erwartet“
            if (int.TryParse(sid[(i + 1)..], out var rid) && PrivilegedRids.Contains(rid)
                && eigeneDomaenen is not null && eigeneDomaenen.Contains(sid[..i], StringComparer.OrdinalIgnoreCase))
                return PrincipalKind.Privilegiert;
        }
        return PrincipalKind.Unbekannt;
    }

    /// <summary>Im Profil benannte große Gruppen (SID oder DOMÄNE\Gruppe) in SIDs übersetzen.</summary>
    internal static List<string> ResolveGroups(IEnumerable<string> entries, Action<string> log) => ResolveGroups(entries, log, []);

    internal static List<string> ResolveGroups(IEnumerable<string> entries, Action<string> log, List<string> nichtGefunden)
    {
        var list = new List<string>();
        foreach (var e in entries.Where(e => !string.IsNullOrWhiteSpace(e)).Select(e => e.Trim()))
        {
            if (e.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)) { list.Add(e); continue; }
            try { list.Add(((SecurityIdentifier)new NTAccount(e).Translate(typeof(SecurityIdentifier))).Value); }
            catch
            {
                log($"WARNUNG: Gruppe „{e}“ aus dem Profil nicht gefunden – wird nicht berücksichtigt");
                nichtGefunden.Add(e);
            }
        }
        return list;
    }

    public static TemplateInventory Run(AdContext ctx, IReadOnlyList<CaInfo> cas, IReadOnlyCollection<string> grosseGruppen, Action<string> log)
    {
        var findings = new List<Finding>();
        var table = new ReportTable("Vorlagen", "Vorlage", "Anzeigename", "Veröffentlicht", "Auf CA", "Version", "Verfahren", "Min. Bit", "Hash",
            "Zweck", "Name durch Antragsteller", "Genehmigung", "Registrieren dürfen (normale Benutzer)", "Bewertung");
        var oidMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var assets = new List<CryptoAsset>();

        var published = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var ca in cas)
        {
            foreach (var t in ca.Templates)
            {
                if (!published.TryGetValue(t, out var l)) published[t] = l = [];
                l.Add(ca.Name);
            }
        }

        log("Lese Zertifikatvorlagen inkl. Berechtigungen ...");
        var res = ctx.Search($"CN=Certificate Templates,{ctx.PkiBase}", "(objectClass=pKICertificateTemplate)",
        [
            "cn", "displayName", "msPKI-Template-Schema-Version", "msPKI-Minimal-Key-Size", "msPKI-RA-Application-Policies",
            "pKIExtendedKeyUsage", "msPKI-Certificate-Application-Policy", "msPKI-Certificate-Name-Flag",
            "msPKI-Enrollment-Flag", "msPKI-RA-Signature", "msPKI-Cert-Template-OID",
        ], SearchScope.OneLevel, withAcl: true);

        var nichtGefunden = new List<string>();
        var lowSids = ctx.LowPrivSids.Concat(ResolveGroups(grosseGruppen, log, nichtGefunden)).ToList();
        if (nichtGefunden.Count > 0)
        {
            // Eine benannte große Gruppe, die nicht aufgelöst wird, würde ihre Befunde nur als „Gruppe prüfen“ statt als kritisch zeigen
            findings.Add(new Finding(B, string.Join(", ", nichtGefunden), "Große Gruppen aus dem Profil auflösen", "nicht gefunden – diese Gruppen werden nicht wie Domänen-Benutzer bewertet",
                Rating.NichtGeprueft, Empfehlung: @"Schreibweise (DOMÄNE\Gruppe) prüfen oder die SID eintragen."));
        }
        var agentTemplates = new List<string>();
        var onBehalfTargets = new List<(string Obj, List<string> Enroll)>();
        foreach (var r in res)
        {
            var cn = AdContext.Str(r, "cn");
            var display = AdContext.Str(r, "displayName");
            if (display.Length == 0) display = cn;
            var schema = (int)AdContext.Long(r, "msPKI-Template-Schema-Version");
            var minKey = (int)AdContext.Long(r, "msPKI-Minimal-Key-Size");
            var raPol = AdContext.Str(r, "msPKI-RA-Application-Policies");
            var nameFlag = AdContext.Long(r, "msPKI-Certificate-Name-Flag");
            var enrollFlag = AdContext.Long(r, "msPKI-Enrollment-Flag");
            var raSig = AdContext.Long(r, "msPKI-RA-Signature");
            var tOid = AdContext.Str(r, "msPKI-Cert-Template-OID");
            if (tOid.Length > 0) oidMap[tOid] = cn;

            var ekus = AdContext.Props(r, "pKIExtendedKeyUsage")
                .Concat(AdContext.Props(r, "msPKI-Certificate-Application-Policy"))
                .Select(o => o.ToString() ?? "").Where(s => s.Length > 0).Distinct().ToList();
            var ekuText = ekus.Count == 0 ? "(kein Verwendungszweck = beliebig)" : string.Join(", ", ekus.Select(OidName));

            var keyAlg = "RSA";
            var mAlg = Regex.Match(raPol, "msPKI-Asymmetric-Algorithm`PZPWSTR`([^`]+)");
            if (mAlg.Success) keyAlg = mAlg.Groups[1].Value;
            var mHash = Regex.Match(raPol, "msPKI-Hash-Algorithm`PZPWSTR`([^`]+)");
            var hashAlg = mHash.Success ? mHash.Groups[1].Value : "";
            var keyShort = Regex.IsMatch(keyAlg, "ML-?DSA", RegexOptions.IgnoreCase) ? keyAlg.ToUpperInvariant()
                : keyAlg.StartsWith("EC", StringComparison.OrdinalIgnoreCase) ? "ECC" : "RSA";

            var isPub = published.TryGetValue(cn, out var pubOn);
            var acl = ReadAcl(AdContext.Prop(r, "ntsecuritydescriptor") as byte[], lowSids, ctx.AttributeName, ctx.EigeneDomaenen);

            var suppliesSubject = (nameFlag & 1) != 0;
            var needsApproval = (enrollFlag & 2) != 0;
            var hasClientEku = ekus.Count == 0 || ekus.Any(e => e is EkuClientAuth or EkuSmartcard or EkuPkinit or EkuAny);
            var anyPurpose = ekus.Count == 0 || ekus.Contains(EkuAny);
            var isAgent = ekus.Contains(EkuAgent);
            var lowEnroll = acl.Enroll.Count > 0;
            var otherEnroll = acl.EnrollPruefen.Count > 0;
            var noGate = !needsApproval && raSig == 0;
            // ESC3 Bedingung 2: Antrag „im Namen von“ mit Registrierungs-Agent-Zertifikat (Vorlage Version 1 oder Agent-Signatur verlangt)
            var onBehalf = !needsApproval && (schema == 1 || (raSig == 1 && raPol.Contains(EkuAgent)));

            var ratings = new List<Rating> { Rating.Info };
            var obj = $"{display} ({cn})";

            if (!acl.Lesbar)
            {
                ratings.Add(Rating.NichtGeprueft);
                findings.Add(new Finding(B, obj, "Berechtigungen der Vorlage lesen", "nicht lesbar – ESC1 bis ESC4 für diese Vorlage nicht geprüft", Rating.NichtGeprueft,
                    Empfehlung: "Mit einem Konto mit Leserechten auf die Berechtigungen (Sicherheitsbeschreibung) der Vorlage erneut prüfen."));
            }

            if (isPub)
            {
                var rt = KeyRater.Evaluate(keyShort, minKey, hashAlg, null, skipExpiry: true);
                assets.Add(new CryptoAsset("algorithm", $"Vorlage {cn}", "AD CS Zertifikatvorlage", keyShort, minKey, hashAlg.Length > 0 ? hashAlg : null));
                ratings.Add(rt.Bewertung);
                findings.Add(new Finding(B, obj, "Schlüssel der ausgestellten Zertifikate",
                    $"{keyShort}, mindestens {minKey} Bit{(hashAlg.Length > 0 ? $", Hash {hashAlg}" : "")}",
                    rt.Bewertung, rt.Quantensicher, rt.Empfehlung, rt.Begruendung));

                if (schema < 3)
                {
                    ratings.Add(Rating.Hinweis);
                    findings.Add(new Finding(B, obj, "Vorlage für ML-DSA vorbereitet?", $"Vorlagen-Version {schema} (alter Kryptografie-Anbieter)",
                        Rating.Hinweis, QuantumSafe.Nein,
                        "Für ML-DSA wird eine Kopie mit Kompatibilität ab Windows Server 2008 und Schlüsselspeicheranbieter (KSP) gebraucht."));
                }

                if (suppliesSubject && hasClientEku && noGate && lowEnroll)
                {
                    ratings.Add(Rating.Kritisch);
                    findings.Add(new Finding(B, obj, "Antragsteller wählt Namen selbst + Anmeldung möglich (ESC1)",
                        $"registrieren dürfen: {string.Join(", ", acl.Enroll)}", Rating.Kritisch,
                        Empfehlung: "„Antragsteller liefert Namen“ abschalten, Genehmigung durch Zertifikatverwalter einschalten oder Registrierungsrecht auf eine kleine Gruppe beschränken.",
                        Details: "Jeder dieser Benutzer kann sich ein Zertifikat für ein fremdes Konto (z. B. Domänen-Admin) ausstellen und sich damit anmelden."));
                }
                else if (suppliesSubject && hasClientEku && noGate && otherEnroll)
                {
                    ratings.Add(Rating.Handeln);
                    findings.Add(new Finding(B, obj, "Antragsteller wählt Namen selbst + Anmeldung möglich (ESC1) – Gruppe prüfen",
                        $"registrieren dürfen: {string.Join(", ", acl.EnrollPruefen)}", Rating.Handeln,
                        Empfehlung: "Prüfen, wer Mitglied dieser Gruppen ist. Ist eine davon groß (z. B. alle Mitarbeiter), gilt der Befund als kritisch – dann im Profil unter „GrosseGruppen“ eintragen.",
                        Details: "Wer registrieren darf, kann sich ein Zertifikat für ein fremdes Konto ausstellen und sich damit anmelden."));
                }
                else if (anyPurpose && noGate && (lowEnroll || otherEnroll))
                {
                    var rate = lowEnroll ? Rating.Handeln : Rating.Hinweis;
                    ratings.Add(rate);
                    findings.Add(new Finding(B, obj, lowEnroll ? "Beliebiger Verwendungszweck (ESC2)" : "Beliebiger Verwendungszweck (ESC2) – Gruppe prüfen",
                        $"registrieren dürfen: {string.Join(", ", lowEnroll ? acl.Enroll : acl.EnrollPruefen)}", rate,
                        Empfehlung: "Verwendungszweck auf das Nötige beschränken oder Registrierungsrecht einschränken."));
                }

                if (isAgent && noGate && (lowEnroll || otherEnroll))
                {
                    var rate = lowEnroll ? Rating.Handeln : Rating.Hinweis;
                    ratings.Add(rate);
                    if (lowEnroll) agentTemplates.Add(obj);
                    findings.Add(new Finding(B, obj, lowEnroll ? "Registrierungs-Agent für jeden (ESC3)" : "Registrierungs-Agent (ESC3) – Gruppe prüfen",
                        $"registrieren dürfen: {string.Join(", ", lowEnroll ? acl.Enroll : acl.EnrollPruefen)}", rate,
                        Empfehlung: "Registrierungs-Agent-Vorlagen nur für eine kleine, benannte Gruppe freigeben und Genehmigung einschalten."));
                }

                // Vorlagen mit beliebigem Zweck taugen ebenfalls als Agent-Zertifikat
                if (anyPurpose && noGate && lowEnroll && !agentTemplates.Contains(obj)) agentTemplates.Add(obj);
                if (onBehalf && hasClientEku && lowEnroll) onBehalfTargets.Add((obj, acl.Enroll));
            }

            if (acl.Write.Count > 0)
            {
                ratings.Add(Rating.Kritisch);
                findings.Add(new Finding(B, obj, "Vorlage durch normale Benutzer änderbar (ESC4)",
                    $"Schreibrechte: {string.Join(", ", acl.Write)}", Rating.Kritisch,
                    Empfehlung: "Schreib- und Vollzugriffsrechte für diese Gruppen auf der Vorlage entfernen."));
            }
            if (acl.WritePruefen.Count > 0)
            {
                ratings.Add(Rating.Handeln);
                findings.Add(new Finding(B, obj, "Vorlage durch weitere Gruppen änderbar (ESC4) – Gruppe prüfen",
                    $"Schreibrechte: {string.Join(", ", acl.WritePruefen)}", Rating.Handeln,
                    Empfehlung: "Prüfen, ob diese Gruppen die Vorlage ändern müssen. Schreibrechte nur für PKI-Administratoren.",
                    Details: "Wer eine Vorlage ändern darf, kann sie so umstellen, dass sie ESC1 ermöglicht."));
            }
            if (acl.Lesbar && !acl.OwnerLesbar)
            {
                ratings.Add(Rating.NichtGeprueft);
                findings.Add(new Finding(B, obj, "Besitzer der Vorlage lesen", "nicht lesbar – Besitzer nicht geprüft", Rating.NichtGeprueft));
            }
            else if (acl.OwnerKind != PrincipalKind.Privilegiert)
            {
                // Gruppe für jeden = kritisch; sonstiges Konto oder eigene Gruppe = Handeln (gleich wie ein Schreibrecht dieses Kontos)
                var rate = acl.OwnerKind == PrincipalKind.Niedrig ? Rating.Kritisch : Rating.Handeln;
                ratings.Add(rate);
                findings.Add(new Finding(B, obj, acl.OwnerKind == PrincipalKind.Niedrig ? "Besitzer der Vorlage ist eine Gruppe für jeden (ESC4)" : "Besitzer der Vorlage ist keine bekannte Administratorgruppe (ESC4) – prüfen",
                    $"Besitzer: {acl.Owner}", rate,
                    Empfehlung: "Besitz der Vorlage an Domänen- oder Organisations-Admins übertragen.",
                    Details: "Der Besitzer darf die Berechtigungen der Vorlage immer ändern – unabhängig von der Zugriffsliste."));
            }

            table.Add(cn, display, isPub ? "Ja" : "Nein", isPub ? string.Join(", ", pubOn!) : "", schema, keyShort, minKey, hashAlg,
                ekuText, suppliesSubject ? "Ja" : "Nein", needsApproval ? "Ja" : "Nein",
                string.Join(", ", acl.Enroll) + (acl.EnrollPruefen.Count > 0 ? $"{(acl.Enroll.Count > 0 ? " · " : "")}prüfen: {string.Join(", ", acl.EnrollPruefen)}" : ""),
                ratings.MaxRating().Text());
        }

        // ESC3 Bedingung 2 ist nur zusammen mit einer für jeden freigegebenen Agent-Vorlage (Bedingung 1) ausnutzbar
        if (agentTemplates.Count > 0)
        {
            foreach (var (o, enroll) in onBehalfTargets)
            {
                // Vollständige Kette (Agent-Vorlage und Zielvorlage für jeden) wirkt wie ESC1
                findings.Add(new Finding(B, o, "Antrag im Namen anderer möglich (ESC3, Bedingung 2)",
                    $"registrieren dürfen: {string.Join(", ", enroll)} · Agent-Vorlage: {string.Join(", ", agentTemplates)}", Rating.Kritisch,
                    Empfehlung: "Agent-Vorlage einschränken (siehe ESC3) oder an der CA Einschränkungen für Registrierungs-Agenten festlegen.",
                    Details: "Mit einem Agent-Zertifikat aus der offenen Agent-Vorlage kann jeder über diese Vorlage Zertifikate im Namen anderer Benutzer beantragen. Einschränkungen für Registrierungs-Agenten an der CA werden nicht geprüft."));
            }
        }

        log($"{table.Rows.Count} Vorlagen gelesen, davon {published.Count} veröffentlicht");
        return new TemplateInventory(findings, table, oidMap, assets);
    }

    /// <summary>
    /// Wertet die Sicherheitsbeschreibung einer Vorlage aus: Registrierungs- und Schreibrechte nicht privilegierter Gruppen und den Besitzer.
    /// Schreibrechte auf einzelne Attribute zählen mit (ein Recht auf z. B. msPKI-Certificate-Name-Flag genügt für ESC1).
    /// </summary>
    internal static TemplateAcl ReadAcl(byte[]? securityDescriptor, IReadOnlyCollection<string> lowSids, Func<Guid, string>? attributeName = null,
        IReadOnlyCollection<string>? eigeneDomaenen = null)
    {
        if (securityDescriptor is null || securityDescriptor.Length == 0) return TemplateAcl.NichtLesbar();

        RawSecurityDescriptor raw;
        try { raw = new RawSecurityDescriptor(securityDescriptor, 0); }
        catch { return TemplateAcl.NichtLesbar(); }
        // Zugriffsliste nicht mitgeliefert (fehlende Leserechte) – nicht als „keine Rechte“ werten
        if ((raw.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0) return TemplateAcl.NichtLesbar();

        var enroll = new List<string>();
        var write = new List<string>();
        var enrollCheck = new List<string>();
        var writeCheck = new List<string>();

        var ownerSid = raw.Owner?.Value ?? "";
        var ownerLesbar = ownerSid.Length > 0;
        var ownerKind = ownerLesbar ? Classify(ownerSid, lowSids, eigeneDomaenen) : PrincipalKind.Unbekannt;
        var owner = ownerSid.Length == 0 ? "" : AdContext.SidName(ownerSid);

        if (raw.DiscretionaryAcl is null)
        {
            // Vorhandene, aber leere (NULL-)Zugriffsliste: jeder hat Vollzugriff
            write.Add("Jeder (keine Zugriffsliste = Vollzugriff)");
            enroll.Add("Jeder (keine Zugriffsliste = Vollzugriff)");
            return new TemplateAcl(enroll, write, enrollCheck, writeCheck, owner, ownerKind, OwnerLesbar: ownerLesbar);
        }

        var sd = new ActiveDirectorySecurity();
        sd.SetSecurityDescriptorBinaryForm(securityDescriptor);
        foreach (ActiveDirectoryAccessRule rule in sd.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow) continue;
            // Nur auf Unterobjekte vererbte Einträge wirken nicht auf die Vorlage selbst
            if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
            var sid = rule.IdentityReference.Value;
            var kind = Classify(sid, lowSids, eigeneDomaenen);
            if (kind == PrincipalKind.Privilegiert) continue;

            var rights = rule.ActiveDirectoryRights;
            var name = AdContext.SidName(sid);
            // Auch nicht abgebildete generische Bits (GENERIC_ALL 0x10000000, GENERIC_WRITE 0x40000000) zählen
            var genericAll = (rights & ActiveDirectoryRights.GenericAll) == ActiveDirectoryRights.GenericAll || ((int)rights & 0x10000000) != 0;
            var genericWrite = (rights & ActiveDirectoryRights.GenericWrite) == ActiveDirectoryRights.GenericWrite || ((int)rights & 0x40000000) != 0;
            var writeProp = (rights & ActiveDirectoryRights.WriteProperty) != 0;
            var canWrite = genericAll || genericWrite
                || (rights & ActiveDirectoryRights.WriteDacl) != 0
                || (rights & ActiveDirectoryRights.WriteOwner) != 0
                || writeProp;
            var canEnroll = genericAll
                || ((rights & ActiveDirectoryRights.ExtendedRight) != 0
                    && (rule.ObjectType == GuidEnroll || rule.ObjectType == GuidAutoEnroll || rule.ObjectType == Guid.Empty));

            // Schreibrecht nur auf ein Attribut: Attribut im Befund nennen
            var label = name;
            if (canWrite && !genericAll && !genericWrite && writeProp && rule.ObjectType != Guid.Empty
                && (rights & (ActiveDirectoryRights.WriteDacl | ActiveDirectoryRights.WriteOwner)) == 0)
            {
                var attr = attributeName?.Invoke(rule.ObjectType) ?? rule.ObjectType.ToString();
                label = $"{name} (nur {attr})";
            }

            var w = kind == PrincipalKind.Niedrig ? write : writeCheck;
            var e = kind == PrincipalKind.Niedrig ? enroll : enrollCheck;
            if (canWrite && !w.Contains(label)) w.Add(label);
            if (canEnroll && !e.Contains(name)) e.Add(name);
        }
        return new TemplateAcl(enroll, write, enrollCheck, writeCheck, owner, ownerKind, OwnerLesbar: ownerLesbar);
    }

    private static string OidName(string oid)
    {
        try
        {
            var n = new Oid(oid).FriendlyName;
            return string.IsNullOrEmpty(n) ? oid : n;
        }
        catch
        {
            return oid;
        }
    }
}
