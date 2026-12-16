using System.Globalization;
using System.Text.RegularExpressions;
using MVC.PqcCheck.Core;
using MVC.PqcCheck.Core.Export;

namespace MVC.PqcCheck.Tests;

/// <summary>Zweisprachigkeit ab 0.5.0: Englisch nach Systemsprache oder --sprache, Deutsch bleibt Standard.</summary>
public class EnglischTests
{
    private static readonly Regex DeutscheReste = new(
        @"[äöüÄÖÜß]|\b(und|nicht|oder|mit|für|ist|Prüfung|Vorlage|Bericht|Stück|Befund|Empfehlung|Bewertung|Kennwort|gültig|Schlüssel|ja|nein|Ja|Nein)\b",
        RegexOptions.CultureInvariant);

    [Theory]
    [InlineData("en", Language.En)]
    [InlineData("EN", Language.En)]
    [InlineData("english", Language.En)]
    [InlineData("de", Language.De)]
    [InlineData("deutsch", Language.De)]
    public void Sprache_wird_gelesen(string text, Language erwartet) => Assert.Equal(erwartet, L.Parse(text));

    [Theory]
    [InlineData("")]
    [InlineData("fr")]
    [InlineData("xx")]
    public void Unbekannte_Sprache_ist_null(string text) => Assert.Null(L.Parse(text));

    [Theory]
    [InlineData("en-US", Language.En)]
    [InlineData("en-GB", Language.En)]
    [InlineData("de-AT", Language.De)]
    [InlineData("de-DE", Language.De)]
    [InlineData("fr-FR", Language.De)]
    [InlineData("hr-HR", Language.De)]
    public void Systemsprache_Englisch_nur_bei_englischem_System(string kultur, Language erwartet) =>
        Assert.Equal(erwartet, L.FromCulture(CultureInfo.GetCultureInfo(kultur)));

    [Fact]
    public void Bewertungen_und_Bereiche_auf_Englisch()
    {
        using var _ = L.Use(Language.En);
        Assert.Equal("Critical", Rating.Kritisch.Text());
        Assert.Equal("Action", Rating.Handeln.Text());
        Assert.Equal("Note", Rating.Hinweis.Text());
        Assert.Equal("Not checked", Rating.NichtGeprueft.Text());
        Assert.Equal("Yes", QuantumSafe.Ja.Text());
        Assert.Equal("No", QuantumSafe.Nein.Text());
        Assert.Equal("Certification authority", Bereich.Zertifizierungsstelle);
        Assert.Equal("Issued certificates", Bereich.Zertifikate);
        Assert.All(Grenzen.NichtTeilDerPruefung, s => Assert.DoesNotMatch(DeutscheReste, s));
    }

    [Fact]
    public void Deutsch_bleibt_unveraendert()
    {
        Assert.Equal(Language.De, L.Current);
        Assert.Equal("Kritisch", Rating.Kritisch.Text());
        Assert.Equal("Nicht geprüft", Rating.NichtGeprueft.Text());
        Assert.Equal("Zertifizierungsstelle", Bereich.Zertifizierungsstelle);
    }

    [Fact]
    public void Use_gilt_nur_im_Block()
    {
        using (L.Use(Language.En)) Assert.True(L.En);
        Assert.False(L.En);
    }

    [Fact]
    public void Demodaten_vollstaendig_auf_Englisch()
    {
        using var _ = L.Use(Language.En);
        var r = DemoData.Create();
        Assert.Equal(Language.En, r.Meta.Sprache);
        Assert.StartsWith("Critical findings", r.Gesamturteil);
        foreach (var f in r.Findings)
        {
            Assert.Contains(f.Bereich, Bereich.Reihenfolge);
            Assert.DoesNotMatch(DeutscheReste, $"{f.Pruefung} | {f.Wert} | {f.Empfehlung} | {f.Details}");
        }
    }

    [Fact]
    public void Fahrplan_erkennt_Befunde_in_beiden_Sprachen_gleich()
    {
        int Zeilen(Language l)
        {
            using var _ = L.Use(l);
            return Roadmap.Build(DemoData.Create().Findings).Rows.Count;
        }
        var de = Zeilen(Language.De);
        Assert.True(de > 0);
        Assert.Equal(de, Zeilen(Language.En));
    }

    [Fact]
    public void Gruppe_pruefen_wird_in_beiden_Sprachen_erkannt()
    {
        Assert.True(Texte.IstGruppePruefen("Beliebiger Verwendungszweck (ESC2) – Gruppe prüfen"));
        Assert.True(Texte.IstGruppePruefen("Any purpose (ESC2) – review group"));
        Assert.False(Texte.IstGruppePruefen("Any purpose (ESC2)"));
    }

    [Fact]
    public void Unbekannte_Pruefung_meldet_auf_Englisch()
    {
        using var _ = L.Use(Language.En);
        var ex = Assert.Throws<ArgumentException>(() => Pruefbereiche.Parse("CA,xyz"));
        Assert.StartsWith("Unknown check: xyz", ex.Message);
    }

    [Fact]
    public void Bericht_in_der_Sprache_der_Pruefung_mit_gleichen_Dateinamen()
    {
        CheckResult en;
        using (L.Use(Language.En)) en = DemoData.Create();
        var de = DemoData.Create();
        // Programmeinstellung ist Deutsch (Tests); der englische Bericht bleibt trotzdem englisch.
        var html = HtmlExporter.Render(en);
        Assert.Contains("lang=\"en\"", html);
        Assert.Contains("Critical", html);
        Assert.DoesNotContain(">Kritisch<", html);
        Assert.Contains("lang=\"de\"", HtmlExporter.Render(de));

        var ordner = Path.Combine(Path.GetTempPath(), "pqc-en-" + Guid.NewGuid().ToString("N"));
        try
        {
            var dateien = ReportWriter.WriteAll(en, ordner);
            Assert.EndsWith("_Befunde.csv", dateien.Csv);
            Assert.EndsWith("_CBOM.cdx.json", dateien.Cbom);
            Assert.True(File.Exists(dateien.Excel));
            var json = File.ReadAllText(dateien.Json);
            Assert.Contains("\"Bewertung\": \"Kritisch\"", json); // maschinenlesbar: Enum-Werte bleiben
            Assert.Contains("\"Sprache\": \"En\"", json);
            var csv = File.ReadAllText(dateien.Csv);
            Assert.Contains("Critical", csv);
        }
        finally
        {
            if (Directory.Exists(ordner)) Directory.Delete(ordner, true);
        }
    }
}
