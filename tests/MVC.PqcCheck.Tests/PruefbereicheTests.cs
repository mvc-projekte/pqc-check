using MVC.PqcCheck.Core;

namespace MVC.PqcCheck.Tests;

/// <summary>
/// „Ausgestellte Zertifikate“ liest die ganze CA-Datenbank und ist deshalb standardmäßig aus (ab 0.4.0).
/// </summary>
public class PruefbereicheTests
{
    [Fact]
    public void Standard_enthaelt_alles_ausser_ausgestellten_Zertifikaten()
    {
        Assert.False(CheckAreas.Standard.HasFlag(CheckAreas.Zertifikate));
        foreach (var a in new[] { CheckAreas.CA, CheckAreas.Vorlagen, CheckAreas.Kerberos, CheckAreas.Tls, CheckAreas.Lokal, CheckAreas.Iis })
            Assert.True(CheckAreas.Standard.HasFlag(a), a.ToString());
        Assert.Equal(CheckAreas.Alle, CheckAreas.Standard | CheckAreas.Zertifikate);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" , ; ")]
    public void Leere_Auswahl_ist_Standard_ohne_Zertifikate(string? text)
    {
        var areas = Pruefbereiche.Parse(text);
        Assert.Equal(CheckAreas.Standard, areas);
        Assert.False(areas.HasFlag(CheckAreas.Zertifikate));
    }

    [Fact]
    public void Zertifikate_nur_wenn_ausdruecklich_genannt()
    {
        Assert.Equal(CheckAreas.CA | CheckAreas.Vorlagen | CheckAreas.Zertifikate, Pruefbereiche.Parse("CA,Vorlagen,Zertifikate"));
        Assert.Equal(CheckAreas.Alle, Pruefbereiche.Parse("alle"));
        Assert.Equal(CheckAreas.Standard, Pruefbereiche.Parse("Standard"));
        Assert.Equal(CheckAreas.Alle, Pruefbereiche.Parse("Standard;Zertifikate"));
        Assert.Equal(CheckAreas.Tls, Pruefbereiche.Parse(" tls "));
    }

    [Theory]
    [InlineData("Zertifikat")]
    [InlineData("4")]
    [InlineData("None")]
    [InlineData("CA,xyz")]
    public void Unbekannte_Pruefung_wird_abgelehnt(string text)
    {
        var ex = Assert.Throws<ArgumentException>(() => Pruefbereiche.Parse(text));
        Assert.Contains("Unbekannte Prüfung", ex.Message);
    }

    [Fact]
    public void Bericht_nennt_die_einzelnen_Bereiche()
    {
        Assert.Equal("CA, Vorlagen, Kerberos, Tls, Lokal, Iis", Pruefbereiche.Text(CheckAreas.Standard));
        Assert.Equal("CA, Vorlagen, Zertifikate, Kerberos, Tls, Lokal, Iis", Pruefbereiche.Text(CheckAreas.Alle));
        Assert.Equal("", Pruefbereiche.Text(CheckAreas.None));
    }
}
