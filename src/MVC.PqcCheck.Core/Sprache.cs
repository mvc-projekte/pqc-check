using System.Globalization;

namespace MVC.PqcCheck.Core;

/// <summary>Sprache der Oberfläche, der Meldungen und der Berichte.</summary>
public enum Language
{
    De = 0,
    En = 1,
}

/// <summary>
/// Zweisprachige Texte (Deutsch/Englisch). Standard ist die Sprache des Systems: Englisch nur bei einer englischen
/// Windows-Anzeigesprache, sonst Deutsch. Umschalten über <c>--sprache de|en</c> bzw. in der Oberfläche.
/// Maschinenlesbare Teile (JSON-Feldnamen, Enum-Werte, CBOM, Profilfelder, Parameter) bleiben unverändert.
/// </summary>
public static class L
{
    private static Language _standard = FromCulture(CultureInfo.CurrentUICulture);
    private static readonly AsyncLocal<Language?> Scope = new();

    /// <summary>Aktuelle Sprache: eine mit <see cref="Use"/> gesetzte Sprache, sonst die Programmeinstellung.</summary>
    public static Language Current => Scope.Value ?? _standard;

    public static bool En => Current == Language.En;

    /// <summary>Text in der aktuellen Sprache.</summary>
    public static string T(string de, string en) => En ? en : de;

    /// <summary>Sprache für das ganze Programm festlegen (Start, Parameter, Umschalter der Oberfläche).</summary>
    public static void SetDefault(Language language) => _standard = language;

    /// <summary>Sprache nur für den aktuellen Ablauf festlegen (z. B. in Tests); mit <c>using</c> wieder aufheben.</summary>
    public static IDisposable Use(Language language)
    {
        var vorher = Scope.Value;
        Scope.Value = language;
        return new Zuruecksetzen(vorher);
    }

    /// <summary>Englisch nur bei englischer Anzeigesprache, sonst Deutsch.</summary>
    public static Language FromCulture(CultureInfo culture) =>
        culture.TwoLetterISOLanguageName.Equals("en", StringComparison.OrdinalIgnoreCase) ? Language.En : Language.De;

    /// <summary>„de“, „deutsch“, „german“ bzw. „en“, „englisch“, „english“; sonst null.</summary>
    public static Language? Parse(string? text) => (text ?? "").Trim().ToLowerInvariant() switch
    {
        "de" or "deu" or "deutsch" or "german" => Language.De,
        "en" or "eng" or "englisch" or "english" => Language.En,
        _ => null,
    };

    /// <summary>Kultur für Zahlen und Datumsangaben in Berichten.</summary>
    public static CultureInfo Culture => En ? CultureInfo.GetCultureInfo("en-GB") : CultureInfo.GetCultureInfo("de-DE");

    private sealed class Zuruecksetzen(Language? vorher) : IDisposable
    {
        public void Dispose() => Scope.Value = vorher;
    }
}
