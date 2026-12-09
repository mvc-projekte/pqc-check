using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml.Linq;
using MVC.PqcCheck.Core;
using MVC.PqcCheck.Core.Checks;
using MVC.PqcCheck.Core.Export;

namespace MVC.PqcCheck.Tests;

public class KeyRaterTests
{
    private static readonly DateTime Now = new(2026, 12, 3);

    [Theory]
    [InlineData("RSA", 1024, "sha256RSA", Rating.Kritisch)]
    [InlineData("RSA", 2048, "sha256RSA", Rating.Hinweis)]
    [InlineData("RSA", 3072, "sha256RSA", Rating.OK)]
    [InlineData("RSA", 4096, "sha1RSA", Rating.Kritisch)]
    [InlineData("ECC", 256, "sha256ECDSA", Rating.OK)]
    [InlineData("ECC", 192, "sha256ECDSA", Rating.Kritisch)]
    [InlineData("ML-DSA-65", null, "ML-DSA-87", Rating.OK)]
    public void Bewertung_nach_Schluessel(string alg, int? size, string sig, Rating expected)
    {
        var r = KeyRater.Evaluate(alg, size, sig, Now.AddYears(3), now: Now);
        Assert.Equal(expected, r.Bewertung);
    }

    [Fact]
    public void Nur_MLDSA_ist_quantensicher()
    {
        Assert.Equal(QuantumSafe.Nein, KeyRater.Evaluate("RSA", 4096, "sha256RSA", null, now: Now).Quantensicher);
        Assert.Equal(QuantumSafe.Ja, KeyRater.Evaluate("ML-DSA-44", null, "ML-DSA-44", null, now: Now).Quantensicher);
    }

    [Fact]
    public void Abgelaufen_ist_kritisch() =>
        Assert.Equal(Rating.Kritisch, KeyRater.Evaluate("RSA", 3072, "sha256RSA", Now.AddDays(-1), now: Now).Bewertung);

    [Fact]
    public void CA_warnt_ein_Jahr_vorher() =>
        Assert.Equal(Rating.Handeln, KeyRater.Evaluate("RSA", 4096, "sha256RSA", Now.AddDays(200), isCa: true, now: Now).Bewertung);

    [Fact]
    public void Root_mit_SHA1_ist_nur_Hinweis() =>
        Assert.Equal(Rating.Hinweis, KeyRater.Evaluate("RSA", 4096, "sha1RSA", Now.AddYears(5), isRoot: true, isCa: true, now: Now).Bewertung);
}

public class CertAnalyzerTests
{
    [Fact]
    public void Erkennt_RSA_3072()
    {
        using var rsa = RSA.Create(3072);
        var req = new CertificateRequest("CN=test.example.local", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddYears(1));
        var info = CertAnalyzer.Analyze(cert.RawData);
        Assert.Equal("RSA", info.KeyAlg);
        Assert.Equal(3072, info.KeySize);
        Assert.Equal("sha256RSA", info.SigAlg);
        Assert.True(info.SelfSigned);
        Assert.Equal(QuantumSafe.Nein, info.Quantensicher);
    }

    [Fact]
    public void Erkennt_ECC_P384()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var req = new CertificateRequest("CN=ec.example.local", ec, HashAlgorithmName.SHA384);
        using var cert = req.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddYears(1));
        var info = CertAnalyzer.Analyze(cert.RawData);
        Assert.Equal("ECC", info.KeyAlg);
        Assert.Equal(384, info.KeySize);
        Assert.Equal("sha384ECDSA", info.SigAlg);
    }

    [Theory]
    [InlineData("2.16.840.1.101.3.4.3.17", "ML-DSA-44")]
    [InlineData("2.16.840.1.101.3.4.3.18", "ML-DSA-65")]
    [InlineData("2.16.840.1.101.3.4.3.19", "ML-DSA-87")]
    public void Kennt_MLDSA_OIDs(string oid, string name) => Assert.Equal(name, CertAnalyzer.KeyAlgFromOid(oid));
}

public class KerberosTests
{
    [Theory]
    [InlineData(null, "nicht gesetzt", Rating.Hinweis)]
    [InlineData(0x18L, "AES128, AES256", Rating.OK)]
    [InlineData(0x1CL, "RC4, AES128, AES256", Rating.Handeln)]
    [InlineData(0x4L, "RC4", Rating.Kritisch)]
    [InlineData(0x3L, "DES-CRC, DES-MD5", Rating.Kritisch)]
    public void Verschluesselungstypen(long? value, string text, Rating rating)
    {
        Assert.Equal(text, KerberosInspector.EncTypes(value));
        Assert.Equal(rating, KerberosInspector.EncRating(value));
    }
}

public class CertutilParserTests
{
    private const string Sample = """
        Schema:
          Spaltenname                   Lokalisierter Name            Typ    MaxLänge
        "Anforderungs-ID","Name des Antragstellers","Allgemeiner Name","Zertifikatvorlage","Ablaufdatum des Zertifikats","Öffentlicher Schlüssel-Algorithmus","Länge des öffentlichen Schlüssels"
        "17","EXAMPLE\SRV01$","srv01.example.local","1.3.6.1.4.1.311.21.8.1.2.3 Webserver-Demo","28.11.2027 09:13","1.2.840.113549.1.1.1 RSA","2048"
        "18","EXAMPLE\PC02$","pc02.example.local","Machine","05.01.2027 10:00","1.2.840.113549.1.1.1","1024"
        "19","EXAMPLE\neu$","neu.example.local","1.3.6.1.4.1.311.21.8.9.9","01.06.2028 12:00","2.16.840.1.101.3.4.3.18","0"
        CertUtil: -view-Befehl wurde erfolgreich ausgeführt.
        """;

    [Fact]
    public void Liest_certutil_CSV()
    {
        var map = new Dictionary<string, string> { ["1.3.6.1.4.1.311.21.8.9.9"] = "PQC-Test" };
        var list = IssuedInspector.Parse("CA01", Sample, map);
        Assert.Equal(3, list.Count);
        Assert.Equal("Webserver-Demo", list[0].Vorlage);
        Assert.Equal("RSA", list[0].KeyAlg);
        Assert.Equal(2048, list[0].Bits);
        Assert.Equal("Machine", list[1].Vorlage);
        Assert.Equal(1024, list[1].Bits);
        Assert.Equal("PQC-Test", list[2].Vorlage);
        Assert.Equal("ML-DSA-65", list[2].KeyAlg);
    }

    [Fact]
    public void Csv_mit_Anfuehrungszeichen()
    {
        var f = MVC.PqcCheck.Core.Csv.ParseLine("\"a\",\"b,c\",\"d \"\"x\"\"\"");
        Assert.Equal(new[] { "a", "b,c", "d \"x\"" }, f);
    }
}

public class TlsTests
{
    [Theory]
    [InlineData("srv01.example.local:636", "srv01.example.local", 636)]
    [InlineData("srv01", "srv01", 443)]
    public void Endpunkt_lesen(string text, string host, int port)
    {
        var (h, p) = TlsInspector.ParseEndpoint(text);
        Assert.Equal(host, h);
        Assert.Equal(port, p);
    }
}

public class ExportTests
{
    [Fact]
    public void Excel_ist_gueltig_und_hat_rechnende_Uebersicht()
    {
        var dir = Directory.CreateTempSubdirectory("pqc").FullName;
        var path = Path.Combine(dir, "t.xlsx");
        ExcelExporter.Write(DemoData.Create(), path);

        using var zip = ZipFile.OpenRead(path);
        var names = zip.Entries.Select(e => e.FullName).ToList();
        Assert.Contains("[Content_Types].xml", names);
        Assert.Contains("xl/workbook.xml", names);
        Assert.Contains("xl/styles.xml", names);
        foreach (var e in zip.Entries)
        {
            using var s = e.Open();
            XDocument.Load(s); // wirft bei ungültigem XML
        }

        using var wbStream = zip.GetEntry("xl/workbook.xml")!.Open();
        var wb = XDocument.Load(wbStream);
        var sheetNames = wb.Descendants().Where(x => x.Name.LocalName == "sheet").Select(x => (string?)x.Attribute("name")).ToList();
        Assert.Equal("Übersicht", sheetNames[0]);
        Assert.Equal("Befunde", sheetNames[1]);

        using var dash = zip.GetEntry("xl/worksheets/sheet1.xml")!.Open();
        var formulas = XDocument.Load(dash).Descendants().Where(x => x.Name.LocalName == "f").Select(x => x.Value).ToList();
        Assert.Contains(formulas, f => f.StartsWith("COUNTIFS(Befunde!$A:$A"));
    }

    [Fact]
    public void Alle_Berichte_werden_geschrieben()
    {
        var dir = Directory.CreateTempSubdirectory("pqc").FullName;
        var files = ReportWriter.WriteAll(DemoData.Create(), dir);
        Assert.True(File.Exists(files.Excel));
        Assert.True(File.Exists(files.Html));
        Assert.True(File.Exists(files.Json));
        Assert.True(File.Exists(files.Csv));
        Assert.True(File.Exists(files.Cbom));
        var html = File.ReadAllText(files.Html);
        Assert.Contains("Demo GmbH", html);
        Assert.Contains("data:image/png;base64", html);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Html_maskiert_Inhalte()
    {
        var r = new CheckResult { Meta = new CheckMeta { Kunde = "<b>X</b>" } };
        r.Findings.Add(new Finding(Bereich.Tls, "<script>alert(1)</script>", "p", "w", Rating.Info));
        var html = HtmlExporter.Render(r);
        Assert.DoesNotContain("<script>alert", html);
        Assert.Contains("&lt;script&gt;", html);
    }

    [Fact]
    public void Demo_nutzt_nur_Beispielnamen()
    {
        var r = DemoData.Create();
        Assert.All(r.Findings, f => Assert.DoesNotMatch(@"\.(de|com)\b", f.Objekt + f.Wert));
        Assert.Equal(Rating.Kritisch, r.Findings[0].Bewertung);
    }
}

public class ProfileTests
{
    [Fact]
    public void Profil_speichern_und_laden()
    {
        var dir = Directory.CreateTempSubdirectory("pqcprof").FullName;
        var p = new CheckProfile { Kunde = "Beispiel GmbH", CaNamen = ["CA01"], ZusaetzlicheTlsEndpunkte = ["web.example.local:443"] };
        var path = ProfileStore.Save(p, dir);
        var q = ProfileStore.Load(path);
        Assert.Equal("Beispiel GmbH", q.Kunde);
        Assert.Equal(new[] { "CA01" }, q.CaNamen);
        Assert.Equal(new[] { "web.example.local:443" }, q.ZusaetzlicheTlsEndpunkte);
        Assert.Contains("Beispiel GmbH", File.ReadAllText(path));
    }

    [Fact]
    public void Liste_aus_Text()
    {
        Assert.Equal(new[] { "a", "b", "c" }, ProfileStore.SplitList("a, b;\r\nc\n a"));
    }
}

public class SecurityTests
{
    [Theory]
    [InlineData("=HYPERLINK(\"http://x\")", "\"'=HYPERLINK(\"\"http://x\"\")\"")]
    [InlineData("+cmd|' /C calc'!A0", "'+cmd|' /C calc'!A0")]
    [InlineData("@SUM(1+1)", "'@SUM(1+1)")]
    [InlineData("normal", "normal")]
    [InlineData("-", "-")]
    [InlineData("-2+3", "'-2+3")]
    public void Csv_verhindert_Formel_Injection(string input, string expected) =>
        Assert.Equal(expected, MVC.PqcCheck.Core.Csv.Escape(input));

    [Theory]
    [InlineData("dc01.example.local", true)]
    [InlineData("10.0.0.5", true)]
    [InlineData("srv-01", true)]
    [InlineData("evil.example.local/../x", false)]
    [InlineData("\\\\attacker\\share", false)]
    [InlineData("host name", false)]
    [InlineData("", false)]
    [InlineData("a;calc", false)]
    public void Hostnamen_werden_geprueft(string value, bool ok) =>
        Assert.Equal(ok, MVC.PqcCheck.Core.InputGuard.IsHostName(value));

    [Fact]
    public void Ungueltiger_TLS_Endpunkt_wird_uebersprungen()
    {
        var inv = TlsInspector.Run(new[] { "\\\\attacker\\share:443" }, 500, _ => { });
        Assert.Single(inv.Findings);
        Assert.Equal("Eingabe", inv.Findings[0].Pruefung);
        Assert.Empty(inv.Table.Rows);
    }

    [Fact]
    public void Html_Bericht_hat_strenge_CSP_ohne_Skripte()
    {
        var html = HtmlExporter.Render(DemoData.Create());
        Assert.Contains("Content-Security-Policy", html);
        Assert.Contains("default-src 'none'", html);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CSV_Datei_maskiert_gefaehrliche_Werte()
    {
        var r = new CheckResult();
        r.Findings.Add(new Finding(Bereich.Tls, "=cmd|'/C calc'!A0", "p", "w", Rating.Info));
        var path = Path.Combine(Directory.CreateTempSubdirectory("pqccsv").FullName, "b.csv");
        CsvExporter.Write(r, path);
        Assert.Contains(";'=cmd", File.ReadAllText(path));
    }
}


public class Version03Tests
{
    [Theory]
    [InlineData(true, 26100, 33158, true)]
    [InlineData(true, 26100, 32000, false)]
    [InlineData(true, 20348, 9999, false)]
    [InlineData(false, 26100, 8524, true)]
    [InlineData(false, 26100, 8514, false)]   // Insider-Build, nicht allgemein verteilt
    [InlineData(false, 26200, 8000, false)]
    [InlineData(false, 28000, 2340, true)]
    [InlineData(false, 28000, 2173, false)]   // Insider-Build, nicht allgemein verteilt
    [InlineData(false, 22631, 5000, false)]
    public void Patchstand_fuer_MLKEM_in_Schannel(bool server, int build, int ubr, bool expected) =>
        Assert.Equal(expected, WindowsCryptoInspector.SchannelMlKemExpected(new WindowsInfo("Windows", "", build, ubr, server)));

    [Theory]
    [InlineData("TLS_AES_256_GCM_SHA384", Rating.OK)]
    [InlineData("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", Rating.OK)]
    [InlineData("TLS_RSA_WITH_AES_256_GCM_SHA384", Rating.Handeln)]
    [InlineData("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", Rating.Hinweis)]
    [InlineData("TLS_RSA_WITH_3DES_EDE_CBC_SHA", Rating.Kritisch)]
    [InlineData("TLS_RSA_WITH_RC4_128_SHA", Rating.Kritisch)]
    public void Cipher_Suites_bewerten(string suite, Rating expected) =>
        Assert.Equal(expected, WindowsCryptoInspector.CipherRating(suite));

    [Fact]
    public void IIS_Bindungen_lesen()
    {
        const string xml = """
            <configuration><system.applicationHost><sites>
              <site name="Default Web Site" id="1"><bindings>
                <binding protocol="http" bindingInformation="*:80:" />
                <binding protocol="https" bindingInformation="*:443:" sslFlags="0" />
              </bindings></site>
              <site name="App" id="2"><bindings>
                <binding protocol="https" bindingInformation="*:8443:app.example.local" sslFlags="1" />
              </bindings></site>
            </sites></system.applicationHost></configuration>
            """;
        var b = IisInspector.ParseBindings(xml);
        Assert.Equal(2, b.Count);
        Assert.Equal(("Default Web Site", "", 443, false), (b[0].Site, b[0].Host, b[0].Port, b[0].Sni));
        Assert.Equal(("App", "app.example.local", 8443, true), (b[1].Site, b[1].Host, b[1].Port, b[1].Sni));
    }

    [Fact]
    public void Fahrplan_ordnet_Befunde_zeitlich()
    {
        var r = DemoData.Create();
        var plan = r.Tables.First(t => t.Name == Roadmap.TableName);
        var zeiten = plan.Rows.Select(x => (string)x[0]!).ToList();
        Assert.Equal("Sofort", zeiten[0]);
        Assert.Contains("2027", zeiten);
        Assert.Contains("Bis 2030", zeiten);
        Assert.Equal("Bis 2035", zeiten[^1]);
        Assert.Contains(plan.Rows, x => ((string)x[1]!).Contains("ML-KEM"));
        Assert.Contains(plan.Rows, x => ((string)x[1]!).Contains("Test-CA"));
    }

    [Fact]
    public void CBOM_ist_CycloneDX_16()
    {
        var json = CbomExporter.Render(DemoData.Create());
        using var doc = System.Text.Json.JsonDocument.Parse(json);
        var root = doc.RootElement;
        Assert.Equal("CycloneDX", root.GetProperty("bomFormat").GetString());
        Assert.Equal("1.6", root.GetProperty("specVersion").GetString());
        var comps = root.GetProperty("components").EnumerateArray().ToList();
        var types = comps.Select(c => c.GetProperty("cryptoProperties").GetProperty("assetType").GetString()).ToHashSet();
        Assert.Contains("certificate", types);
        Assert.Contains("algorithm", types);
        Assert.Contains("protocol", types);
        Assert.Contains("related-crypto-material", types);

        // Jeder Verweis zeigt auf eine vorhandene Komponente
        var refs = comps.Select(c => c.GetProperty("bom-ref").GetString()).ToHashSet();
        Assert.Equal(comps.Count, refs.Count);
        foreach (var c in comps.Where(c => c.GetProperty("cryptoProperties").GetProperty("assetType").GetString() == "certificate"))
        {
            var cp = c.GetProperty("cryptoProperties").GetProperty("certificateProperties");
            Assert.Contains(cp.GetProperty("signatureAlgorithmRef").GetString(), refs);
            Assert.Contains(cp.GetProperty("subjectPublicKeyRef").GetString(), refs);
        }
        var mlkem = comps.First(c => c.GetProperty("name").GetString() == "ML-KEM");
        Assert.Equal(3, mlkem.GetProperty("cryptoProperties").GetProperty("algorithmProperties").GetProperty("nistQuantumSecurityLevel").GetInt32());
        var rsa = comps.First(c => c.GetProperty("name").GetString() == "RSA-2048");
        Assert.Equal(0, rsa.GetProperty("cryptoProperties").GetProperty("algorithmProperties").GetProperty("nistQuantumSecurityLevel").GetInt32());
    }

    [Fact]
    public void Windows_Pruefung_laeuft_auf_diesem_Rechner()
    {
        var (findings, table, assets) = WindowsCryptoInspector.Run(_ => { });
        Assert.Contains(findings, f => f.Pruefung == "Windows kann ML-KEM und ML-DSA (CNG)");
        Assert.Contains(findings, f => f.Pruefung == "Hybrider TLS-Schlüsselaustausch (ML-KEM) aktiviert");
        Assert.True(table.Rows.Count > 3);
        Assert.True(WindowsCryptoInspector.CngHas("RSA"));
        Assert.True(WindowsCryptoInspector.CngHas("SHA256"));
        Assert.False(WindowsCryptoInspector.CngHas("GIBT-ES-NICHT"));
    }

    [Fact]
    public void IIS_Pruefung_wirft_keinen_Fehler()
    {
        var (findings, _, _) = IisInspector.Run(1000, _ => { });
        Assert.NotEmpty(findings);
    }
}
