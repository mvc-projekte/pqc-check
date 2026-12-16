using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using MVC.PqcCheck.Core;
using MVC.PqcCheck.Core.Checks;
using MVC.PqcCheck.Core.Export;

namespace MVC.PqcCheck.Tests;

/// <summary>
/// Tests zu den Korrekturen „nicht geprüft statt Schweigen“, Rechteprüfung der Vorlagen und Schutz des Berichts.
/// Nur synthetische Daten: Sicherheitsbeschreibungen aus SDDL mit erfundenen SIDs, TLS-Gegenstelle nur auf 127.0.0.1.
/// </summary>
public class NichtGeprueftTests
{
    [Fact]
    public void Gesamturteil_ist_nie_in_Ordnung_wenn_etwas_fehlt()
    {
        var r = new CheckResult { Findings = [new Finding(Bereich.Kerberos, "-", "Verbindung", "nicht möglich", Rating.NichtGeprueft)] };
        Assert.False(r.Vollstaendig);
        Assert.StartsWith("Nicht vollständig geprüft", r.Gesamturteil);

        var ok = new CheckResult { Findings = [new Finding(Bereich.Kerberos, "x", "y", "z", Rating.OK)] };
        Assert.True(ok.Vollstaendig);
        Assert.Equal("Keine kritischen Befunde in den geprüften Bereichen", ok.Gesamturteil);
    }

    [Fact]
    public void Ungeklaerte_Gruppen_stehen_im_Gesamturteil()
    {
        var r = new CheckResult { Findings = [new Finding(Bereich.Vorlagen, "a", "Antragsteller wählt Namen selbst + Anmeldung möglich (ESC1) – Gruppe prüfen", "x", Rating.Handeln)] };
        Assert.Contains("1 Befunde mit ungeklärter Gruppe", r.Gesamturteil);
    }

    [Fact]
    public void Tabellenwertung_Kritisch_geht_vor_nicht_geprueft()
    {
        Assert.Equal(Rating.Kritisch, new[] { Rating.NichtGeprueft, Rating.Kritisch }.MaxRating());
        Assert.Equal(Rating.NichtGeprueft, new[] { Rating.Handeln, Rating.NichtGeprueft, Rating.OK }.MaxRating());
        Assert.Equal(Rating.Handeln, new[] { Rating.Info, Rating.Handeln }.MaxRating());
    }

    [Fact]
    public void Rueckgabewert_kritisch_vor_unvollstaendig_vor_null()
    {
        Assert.Equal(1, new CheckResult { Findings = [new Finding("a", "b", "c", "d", Rating.Kritisch), new Finding("a", "b", "c", "d", Rating.NichtGeprueft)] }.ExitCode);
        Assert.Equal(4, new CheckResult { Findings = [new Finding("a", "b", "c", "d", Rating.Handeln), new Finding("a", "b", "c", "d", Rating.NichtGeprueft)] }.ExitCode);
        Assert.Equal(0, new CheckResult { Findings = [new Finding("a", "b", "c", "d", Rating.Handeln)] }.ExitCode);
    }

    [Fact]
    public void Bericht_nennt_was_nicht_geprueft_wird()
    {
        var html = HtmlExporter.Render(DemoData.Create());
        Assert.Contains("Nicht Teil der Prüfung", html);
        Assert.Contains("ESC7", html);
    }

    [Fact]
    public void Kritisch_geht_vor_unvollstaendig()
    {
        var r = new CheckResult
        {
            Findings =
            [
                new Finding(Bereich.Vorlagen, "a", "ESC1", "x", Rating.Kritisch),
                new Finding(Bereich.Tls, "b", "TLS", "x", Rating.NichtGeprueft),
            ],
        };
        Assert.StartsWith("Kritische Befunde", r.Gesamturteil);
        Assert.Contains("nicht vollständig geprüft", r.Gesamturteil);
    }

    [Fact]
    public void Nicht_geprueft_steht_ganz_oben_und_hat_eigenen_Text()
    {
        var sorted = PqcChecker.Sort(
        [
            new Finding(Bereich.Vorlagen, "a", "x", "x", Rating.Kritisch),
            new Finding(Bereich.Tls, "b", "x", "x", Rating.NichtGeprueft),
        ]);
        Assert.Equal(Rating.NichtGeprueft, sorted[0].Bewertung);
        Assert.Equal("Nicht geprüft", Rating.NichtGeprueft.Text());
    }

    [Fact]
    public void Ohne_AD_wird_jeder_gewaehlte_AD_Bereich_als_nicht_geprueft_gemeldet()
    {
        // Ungültiger DC-Name: Auf einem Rechner ohne Domäne scheitert schon die Abfrage der eigenen Domäne (kein Netzverkehr);
        // in einer Domäne werden nur deren DCs aufgezählt, und die Verbindung wird abgelehnt, weil der Name keiner davon ist.
        var profile = new CheckProfile { DomainController = "dc-gibt-es-nicht.invalid" };
        var r = PqcChecker.Run(profile, CheckAreas.CA | CheckAreas.Vorlagen | CheckAreas.Zertifikate | CheckAreas.Kerberos);

        foreach (var b in new[] { Bereich.Zertifizierungsstelle, Bereich.Vorlagen, Bereich.Zertifikate, Bereich.Kerberos })
        {
            Assert.Contains(r.Findings, f => f.Bereich == b && f.Bewertung == Rating.NichtGeprueft);
        }
        Assert.False(r.Vollstaendig);
        Assert.Contains(r.Tables.Single(t => t.Name == Roadmap.TableName).Rows, row => (string?)row[0] == "Zuerst");
    }

    [Fact]
    public void Nicht_erreichbare_CA_wird_bei_den_Zertifikaten_gemeldet()
    {
        var ca = new CaInfo { Name = "Beispiel-CA", Host = "ca01.example.local", Reachable = false };
        var inv = IssuedInspector.Run([ca], new Dictionary<string, string>(), 100, _ => { });
        Assert.Contains(inv.Findings, f => f.Objekt == "Beispiel-CA" && f.Bewertung == Rating.NichtGeprueft);
    }

    [Fact]
    public void Nicht_erreichbarer_TLS_Endpunkt_ist_nicht_geprueft()
    {
        // Freien Port auf 127.0.0.1 ermitteln und wieder schließen: Verbindung wird abgewiesen
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();

        var inv = TlsInspector.Run([$"127.0.0.1:{port}"], 1000, _ => { });
        var f = Assert.Single(inv.Findings);
        Assert.Equal(Rating.NichtGeprueft, f.Bewertung);
    }

    [Fact]
    public void CA_Server_2025_ist_ohne_Patchstand_nicht_quantensicher_aber_im_Fahrplan()
    {
        var findings = new List<Finding>
        {
            new(Bereich.Zertifizierungsstelle, "CA01 (ca01.example.local)", "Betriebssystem des CA-Servers", "Windows Server 2025 Datacenter 10.0 (26100)",
                Rating.Hinweis, QuantumSafe.None),
        };
        var t = Roadmap.Build(findings);
        Assert.DoesNotContain(t.Rows, r => ((string?)r[1] ?? "").StartsWith("Test-CA mit ML-DSA"));
    }

    [Fact]
    public void Excel_und_HTML_zeigen_nicht_geprueft_und_Gesamturteil()
    {
        var r = DemoData.Create();
        r.Findings.Insert(0, new Finding(Bereich.Tls, "web01.example.local:443", "TLS-Verbindung", "Zeitüberschreitung", Rating.NichtGeprueft));

        var html = HtmlExporter.Render(r);
        Assert.Contains("Gesamturteil", html);
        Assert.Contains("Nicht geprüft", html);

        var path = Path.Combine(Path.GetTempPath(), $"pqc-test-{Guid.NewGuid():N}.xlsx");
        try
        {
            ExcelExporter.Write(r, path);
            using var zip = ZipFile.OpenRead(path);
            using var reader = new StreamReader(zip.GetEntry("xl/worksheets/sheet1.xml")!.Open());
            var dashboard = reader.ReadToEnd();
            System.Xml.Linq.XDocument.Parse(dashboard);
            Assert.Contains("Nicht geprüft", dashboard);
            Assert.Contains("Gesamturteil", dashboard);
            using var sr = new StreamReader(zip.GetEntry("xl/styles.xml")!.Open());
            System.Xml.Linq.XDocument.Parse(sr.ReadToEnd());
        }
        finally
        {
            File.Delete(path);
        }
    }
}

public class VorlagenRechteTests
{
    private const string Dom = "S-1-5-21-1000-2000-3000";
    private const string DomainUsers = Dom + "-513";
    private const string DomainAdmins = Dom + "-512";
    private const string Mitarbeiter = Dom + "-1105";
    private const string Enroll = "0e10c968-78fb-11d2-90d4-00c04f79dc55";
    // Beliebige Attribut-GUID (nur als Muster für ein Schreibrecht auf ein einzelnes Attribut)
    private const string Attribut = "11111111-2222-3333-4444-555555555555";

    private static readonly string[] Low = ["S-1-1-0", "S-1-5-11", DomainUsers];
    private static readonly string[] Doms = [Dom];

    private static byte[] Sd(string sddl)
    {
        var raw = new RawSecurityDescriptor(sddl);
        var bytes = new byte[raw.BinaryLength];
        raw.GetBinaryForm(bytes, 0);
        return bytes;
    }

    [Theory]
    [InlineData(DomainAdmins, "Privilegiert")]
    [InlineData(Dom + "-519", "Privilegiert")]
    [InlineData("S-1-5-18", "Privilegiert")]
    [InlineData("S-1-5-32-544", "Privilegiert")]
    [InlineData(DomainUsers, "Niedrig")]
    [InlineData("S-1-5-11", "Niedrig")]
    [InlineData(Mitarbeiter, "Unbekannt")]
    [InlineData("S-1-5-21-9-9-9-512", "Unbekannt")]   // Domänen-Admins einer fremden Domäne
    [InlineData(Dom + "-498", "Unbekannt")]           // schreibgeschützte DCs zählen nicht
    public void Konten_werden_eingeordnet(string sid, string expected) =>
        Assert.Equal(expected, TemplateInspector.Classify(sid, Low, Doms).ToString());

    [Fact]
    public void Nicht_aufloesbare_grosse_Gruppe_wird_gemeldet()
    {
        var fehlend = new List<string>();
        var sids = TemplateInspector.ResolveGroups(["S-1-5-21-1-2-3-1105", @"GIBT-ES-NICHT-PQC\Gruppe ohne Namen"], _ => { }, fehlend);
        Assert.Single(sids);
        Assert.Single(fehlend);
    }

    [Fact]
    public void Eigene_Gruppe_mit_Registrierungsrecht_wird_zur_Pruefung_gemeldet()
    {
        var acl = TemplateInspector.ReadAcl(Sd($"O:{DomainAdmins}D:(OA;;CR;{Enroll};;{Mitarbeiter})(A;;GA;;;{DomainAdmins})"), Low, eigeneDomaenen: Doms);
        Assert.Empty(acl.Enroll);
        Assert.Single(acl.EnrollPruefen);
        Assert.Empty(acl.Write);
        Assert.Empty(acl.WritePruefen);
        Assert.Equal(PrincipalKind.Privilegiert, acl.OwnerKind);
    }

    [Fact]
    public void Im_Profil_benannte_grosse_Gruppe_zaehlt_wie_Domaenen_Benutzer()
    {
        var acl = TemplateInspector.ReadAcl(Sd($"O:{DomainAdmins}D:(OA;;CR;{Enroll};;{Mitarbeiter})"), [.. Low, Mitarbeiter], eigeneDomaenen: Doms);
        Assert.Single(acl.Enroll);
        Assert.Empty(acl.EnrollPruefen);
    }

    [Fact]
    public void Schreibrecht_auf_ein_einzelnes_Attribut_wird_erkannt()
    {
        var acl = TemplateInspector.ReadAcl(Sd($"O:{DomainAdmins}D:(OA;;WP;{Attribut};;{DomainUsers})"), Low, g => g.ToString() == Attribut ? "msPKI-Certificate-Name-Flag" : "?", Doms);
        var w = Assert.Single(acl.Write);
        Assert.Contains("nur msPKI-Certificate-Name-Flag", w);
    }

    [Fact]
    public void Besitzer_Domaenen_Benutzer_ist_wie_ESC4()
    {
        var acl = TemplateInspector.ReadAcl(Sd($"O:{DomainUsers}D:(A;;GA;;;{DomainAdmins})"), Low, eigeneDomaenen: Doms);
        Assert.Equal(PrincipalKind.Niedrig, acl.OwnerKind);

        var other = TemplateInspector.ReadAcl(Sd($"O:{Mitarbeiter}D:(A;;GA;;;{DomainAdmins})"), Low, eigeneDomaenen: Doms);
        Assert.Equal(PrincipalKind.Unbekannt, other.OwnerKind);
    }

    [Fact]
    public void Verbote_und_nur_vererbbare_Eintraege_zaehlen_nicht()
    {
        var acl = TemplateInspector.ReadAcl(Sd($"O:{DomainAdmins}D:(D;;WPWD;;;{DomainUsers})(A;CIIO;WPWD;;;{DomainUsers})"), Low, eigeneDomaenen: Doms);
        Assert.Empty(acl.Write);
        Assert.Empty(acl.Enroll);
    }

    [Fact]
    public void Fehlende_Zugriffsliste_ist_nicht_geprueft_statt_keine_Rechte()
    {
        Assert.False(TemplateInspector.ReadAcl(null, Low).Lesbar);
        // Nur Besitzer geliefert, keine DACL (z. B. fehlende Leserechte)
        Assert.False(TemplateInspector.ReadAcl(Sd($"O:{DomainAdmins}"), Low).Lesbar);
    }

    [Fact]
    public void Fehlender_Besitzer_ist_nicht_geprueft_statt_in_Ordnung()
    {
        var acl = TemplateInspector.ReadAcl(Sd($"D:(A;;GA;;;{DomainAdmins})"), Low, eigeneDomaenen: Doms);
        Assert.True(acl.Lesbar);
        Assert.False(acl.OwnerLesbar);
    }

    [Fact]
    public void Admins_einer_fremden_Domaene_werden_zur_Pruefung_gemeldet()
    {
        var acl = TemplateInspector.ReadAcl(Sd($"O:{DomainAdmins}D:(A;;WPWD;;;S-1-5-21-9-9-9-512)"), Low, eigeneDomaenen: Doms);
        Assert.NotEmpty(acl.WritePruefen);
    }

    [Fact]
    public void Nicht_abgebildetes_GENERIC_ALL_zaehlt_als_Schreib_und_Registrierungsrecht()
    {
        var acl = TemplateInspector.ReadAcl(Sd($"O:{DomainAdmins}D:(A;;GA;;;{DomainUsers})"), Low, eigeneDomaenen: Doms);
        Assert.NotEmpty(acl.Write);
        Assert.NotEmpty(acl.Enroll);
    }

    [Fact]
    public void NULL_Zugriffsliste_heisst_Vollzugriff_fuer_jeden()
    {
        var acl = TemplateInspector.ReadAcl(Sd($"O:{DomainAdmins}D:NO_ACCESS_CONTROL"), Low, eigeneDomaenen: Doms);
        Assert.True(acl.Lesbar);
        Assert.NotEmpty(acl.Write);
        Assert.NotEmpty(acl.Enroll);
    }
}

public class LegacyTlsTests
{
    [Fact]
    public void ClientHello_ist_wohlgeformt_und_traegt_SNI()
    {
        var hello = LegacyTlsProbe.BuildClientHello("web01.example.local", LegacyTlsProbe.Tls10);
        Assert.Equal(new byte[] { 0x16, 0x03, 0x01 }, hello[..3]);
        Assert.Equal(hello.Length - 5, (hello[3] << 8) | hello[4]);
        Assert.Equal(0x01, hello[5]);                                   // ClientHello
        Assert.Equal(hello.Length - 9, (hello[6] << 16) | (hello[7] << 8) | hello[8]);
        Assert.Equal(new byte[] { 0x03, 0x01 }, hello[9..11]);          // TLS 1.0
        Assert.Contains("web01.example.local", System.Text.Encoding.ASCII.GetString(hello));

        var ip = LegacyTlsProbe.BuildClientHello("192.0.2.10", LegacyTlsProbe.Tls11);
        Assert.Equal(new byte[] { 0x03, 0x02 }, ip[9..11]);
        Assert.DoesNotContain("192.0.2.10", System.Text.Encoding.ASCII.GetString(ip));
    }

    public static TheoryData<byte[], string> Antworten => new()
    {
        { [], "Unklar" },
        { [0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 70], "Abgelehnt" },
        { [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40], "Unklar" },
        { [0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 112], "Unklar" },
        { [0x16, 0x03, 0x01, 0x00, 0x30, 0x02, 0x00, 0x00, 0x2C, 0x03, 0x01], "Angeboten" },
        { [0x16, 0x03, 0x00, 0x00, 0x30, 0x02, 0x00, 0x00, 0x2C, 0x03, 0x00], "Aelter" },
        { [0x16, 0x03, 0x03, 0x00, 0x30, 0x02, 0x00, 0x00, 0x2C, 0x03, 0x03], "Unklar" },
        { [0x16, 0x03, 0x01, 0x00], "Unklar" },
        { "HTTP/1.1 400"u8.ToArray(), "Unklar" },
    };

    [Theory]
    [MemberData(nameof(Antworten))]
    public void Antwort_wird_eindeutig_eingeordnet(byte[] response, string expected) =>
        Assert.Equal(expected, LegacyTlsProbe.Evaluate(response, LegacyTlsProbe.Tls10).Ergebnis.ToString());

    /// <summary>Synthetische Gegenstelle auf 127.0.0.1: liest den ClientHello und antwortet mit festen Bytes.</summary>
    private static LegacyTlsProbeResult GegenFakeServer(byte[]? antwort, bool schweigen = false, byte[]? gegenprobe = null)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        // Eigener Thread statt Thread-Pool: auf ausgelasteten Build-Rechnern startet ein Pool-Task sonst zu spät
        var server = new Thread(() =>
        {
            try
            {
                foreach (var a in gegenprobe is null ? [antwort] : new[] { antwort, gegenprobe })
                {
                    using var c = listener.AcceptTcpClient();
                    c.ReceiveTimeout = 10000;
                    var s = c.GetStream();
                    LeseClientHello(s);
                    if (schweigen) { Thread.Sleep(4500); return; }
                    if (a is not null) s.Write(a, 0, a.Length);
                    // Erst schließen, wenn die Gegenseite fertig ist – sonst kann ein RST die Antwort überholen
                    c.Client.Shutdown(SocketShutdown.Send);
                    try { while (s.Read(new byte[256], 0, 256) > 0) { } } catch (IOException) { }
                }
            }
            catch (Exception) { }
        }) { IsBackground = true };
        server.Start();
        try
        {
            return LegacyTlsProbe.Probe("127.0.0.1", port, LegacyTlsProbe.Tls10, 3000);
        }
        finally
        {
            server.Join(12000);
            listener.Stop();
        }
    }

    /// <summary>Liest einen vollständigen TLS-Datensatz (5 Byte Kopf plus Länge), damit keine ungelesenen Daten ein RST auslösen.</summary>
    private static void LeseClientHello(NetworkStream s)
    {
        var head = new byte[5];
        var got = 0;
        while (got < 5) { var n = s.Read(head, got, 5 - got); if (n == 0) return; got += n; }
        var len = (head[3] << 8) | head[4];
        var body = new byte[len];
        got = 0;
        while (got < len) { var n = s.Read(body, got, len - got); if (n == 0) return; got += n; }
    }

    [Fact]
    public void Server_der_TLS10_annimmt_wird_erkannt() =>
        Assert.Equal(LegacyTlsResult.Angeboten,
            GegenFakeServer([0x16, 0x03, 0x01, 0x00, 0x30, 0x02, 0x00, 0x00, 0x2C, 0x03, 0x01, 0, 0, 0, 0, 0]).Ergebnis);

    [Fact]
    public void Server_der_ablehnt_wird_erkannt() =>
        Assert.Equal(LegacyTlsResult.Abgelehnt, GegenFakeServer([0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 70]).Ergebnis);

    [Fact]
    public void Alert_40_mit_angenommener_Gegenprobe_ist_versionsbedingt_abgelehnt() =>
        Assert.Equal(LegacyTlsResult.Abgelehnt,
            GegenFakeServer([0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 40],
                gegenprobe: [0x16, 0x03, 0x03, 0x00, 0x30, 0x02, 0x00, 0x00, 0x2C, 0x03, 0x03, 0, 0, 0, 0, 0]).Ergebnis);

    [Fact]
    public void Alert_40_ohne_Gegenprobe_ist_nicht_geprueft() =>
        Assert.Equal(LegacyTlsResult.Unklar,
            GegenFakeServer([0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 40], gegenprobe: [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40]).Ergebnis);

    [Fact]
    public void TLS10_als_Antwort_auf_TLS11_ist_kein_SSL3_Befund()
    {
        var r = LegacyTlsProbe.Evaluate([0x16, 0x03, 0x01, 0x00, 0x30, 0x02, 0x00, 0x00, 0x2C, 0x03, 0x01], LegacyTlsProbe.Tls11);
        Assert.Equal(LegacyTlsResult.Abgelehnt, r.Ergebnis);
        var ssl3 = LegacyTlsProbe.Evaluate([0x16, 0x03, 0x00, 0x00, 0x30, 0x02, 0x00, 0x00, 0x2C, 0x03, 0x00], LegacyTlsProbe.Tls11);
        Assert.Equal(LegacyTlsResult.Aelter, ssl3.Ergebnis);
    }

    [Fact]
    public void Gegenprobe_bietet_GCM_und_Signaturverfahren_an()
    {
        var normal = LegacyTlsProbe.BuildClientHello("web01.example.local", LegacyTlsProbe.Tls12);
        var gegen = LegacyTlsProbe.BuildClientHello("web01.example.local", LegacyTlsProbe.Tls12, gegenprobe: true);
        Assert.True(gegen.Length > normal.Length);
        Assert.Equal(gegen.Length - 5, (gegen[3] << 8) | gegen[4]);
    }

    [Fact]
    public void Server_der_schliesst_und_TLS12_annimmt_lehnt_versionsbedingt_ab() =>
        Assert.Equal(LegacyTlsResult.Abgelehnt,
            GegenFakeServer(null, gegenprobe: [0x16, 0x03, 0x03, 0x00, 0x30, 0x02, 0x00, 0x00, 0x2C, 0x03, 0x03, 0, 0, 0, 0, 0]).Ergebnis);

    [Fact]
    public void Server_der_immer_schliesst_ist_nicht_geprueft() =>
        Assert.Equal(LegacyTlsResult.Unklar, GegenFakeServer(null, gegenprobe: []).Ergebnis);

    [Fact]
    public void Schweigender_Server_ist_nicht_geprueft() =>
        Assert.Equal(LegacyTlsResult.Unklar, GegenFakeServer(null, schweigen: true).Ergebnis);
}

public class BerichtSchutzTests
{
    [Fact]
    public void Berichtsordner_hat_eigene_enge_Rechte()
    {
        var root = Path.Combine(Path.GetTempPath(), $"pqc-test-{Guid.NewGuid():N}");
        var dir = Path.Combine(root, "Bericht");
        try
        {
            Assert.Equal("", ReportWriter.CreateProtectedDirectory(dir));
            var sec = new DirectoryInfo(dir).GetAccessControl();
            Assert.True(sec.AreAccessRulesProtected);
            var allowed = new HashSet<string>
            {
                WindowsIdentity.GetCurrent().User!.Value,
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value,
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value,
            };
            foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                Assert.Contains(rule.IdentityReference.Value, allowed);
            }
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, true);
        }
    }

    [Fact]
    public void Alle_Berichte_landen_im_geschuetzten_Ordner()
    {
        var root = Path.Combine(Path.GetTempPath(), $"pqc-test-{Guid.NewGuid():N}");
        try
        {
            var files = ReportWriter.WriteAll(DemoData.Create(), root);
            Assert.Equal("", files.Warnung);
            Assert.True(new DirectoryInfo(files.Ordner).GetAccessControl().AreAccessRulesProtected);
            Assert.True(File.Exists(files.Html));
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, true);
        }
    }

    [Fact]
    public void Ordner_mit_geerbten_Rechten_gilt_nicht_als_geschuetzt()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"pqc-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            Assert.False(ReportWriter.IsProtected(dir, new HashSet<string> { WindowsIdentity.GetCurrent().User!.Value }));
        }
        finally
        {
            Directory.Delete(dir);
        }
    }

    [Fact]
    public void Pseudonyme_sind_stabil_und_ersetzen_Namen()
    {
        var p = new Pseudonyme(true);
        Assert.Equal("#1", p.Name("svc_backup"));
        Assert.Equal("#2", p.Name("svc_web"));
        Assert.Equal("#1", p.Name("SVC_BACKUP"));
        Assert.Equal("svc_web", new Pseudonyme(false).Name("svc_web"));
    }
}

public class OhneNachladenTests
{
    [Fact]
    public void Kettenpruefung_laedt_nichts_nach()
    {
        var p = TlsInspector.OfflineChainPolicy();
        Assert.True(p.DisableCertificateDownloads);
        Assert.Equal(System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck, p.RevocationMode);

        var o = TlsInspector.ClientOptions("web01.example.local", System.Security.Authentication.SslProtocols.None, (_, _, _, _) => true);
        Assert.NotNull(o.CertificateChainPolicy);
        Assert.True(o.CertificateChainPolicy!.DisableCertificateDownloads);
    }
}

public class ChangeHinweisTests
{
    // Die Texte sind seit 0.5.0 zweisprachige Eigenschaften (keine Konstanten mehr), daher über einen Schlüssel.
    private static string Empfehlung(string key) => key switch
    {
        "Esc6" => CaInspector.EmpfehlungEsc6,
        "Esc11" => CaInspector.EmpfehlungEsc11,
        _ => CaInspector.EmpfehlungHash,
    };

    private static string Befehl(string key) => key switch
    {
        "Esc6" => CaInspector.BefehlEsc6,
        "Esc11" => CaInspector.BefehlEsc11,
        _ => CaInspector.BefehlHash,
    };

    [Theory]
    [InlineData("Esc6")]
    [InlineData("Esc11")]
    [InlineData("Hash")]
    public void CA_Empfehlungen_sind_Change_ohne_Sofortbefehl(string key)
    {
        var empfehlung = Empfehlung(key);
        Assert.Contains(CaInspector.ChangeCa, empfehlung);
        Assert.DoesNotContain("certutil", empfehlung);
    }

    [Theory]
    [InlineData("Esc6")]
    [InlineData("Esc11")]
    [InlineData("Hash")]
    public void Befehle_stehen_nur_in_den_Details_mit_Freigabe(string key)
    {
        var befehl = Befehl(key);
        Assert.StartsWith("Befehl (nach Freigabe des Change): certutil -setreg ", befehl);
        Assert.Contains("CA-Dienst neu starten", befehl);
    }

    [Theory]
    [InlineData("Esc6")]
    [InlineData("Esc11")]
    [InlineData("Hash")]
    public void Englisch_Empfehlungen_und_Befehle(string key)
    {
        using var _ = L.Use(Language.En);
        var empfehlung = Empfehlung(key);
        Assert.Contains(CaInspector.ChangeCa, empfehlung);
        Assert.DoesNotContain("certutil", empfehlung);
        Assert.DoesNotContain("Change planen", empfehlung);
        Assert.Contains("certutil -setreg ", Befehl(key));
        Assert.DoesNotContain("Befehl", Befehl(key));
    }
}

public class KerberosNullwertTests
{
    [Theory]
    [InlineData(0L)]
    [InlineData(0x20L)]           // nur AES256-SK, kein Verfahren
    [InlineData(0x80000000L)]     // nur Zusatzbit
    public void Kein_gesetztes_Verfahren_ist_nicht_OK(long value)
    {
        Assert.True(KerberosInspector.OhneVerfahren(value));
        Assert.Equal(Rating.Hinweis, KerberosInspector.EncRating(value));
        Assert.Contains("Windows-Standard", KerberosInspector.EncTypes(value));
    }

    [Fact]
    public void AES_mit_Zusatzbit_bleibt_OK() =>
        Assert.Equal(Rating.OK, KerberosInspector.EncRating(0x38));
}

public class WebRegistrierungTests
{
    [Fact]
    public void Abgewiesene_Verbindung_heisst_kein_Dienst()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        // Windows wiederholt den Verbindungsaufbau zu einem geschlossenen Port rund 2 s lang
        var p = CaInspector.ProbeHttp($"http://127.0.0.1:{port}/certsrv/", 8000);
        Assert.True(p.KeinDienst, p.Fehler);
    }

    [Fact]
    public void Zeitueberschreitung_ist_unklar_nicht_kein_Dienst()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        var server = Task.Run(() =>
        {
            using var c = l.AcceptTcpClient();
            Thread.Sleep(1500);   // nimmt an, antwortet nicht
        });
        var p = CaInspector.ProbeHttp($"http://127.0.0.1:{port}/certsrv/", 500);
        Assert.False(p.KeinDienst);
        Assert.Null(p.Status);
        Assert.Contains("Zeitüberschreitung", p.Fehler);
        server.Wait(3000);
    }
}
