using System.IO.Compression;
using System.Security;
using System.Text;
using System.Text.RegularExpressions;

namespace MVC.PqcCheck.Core.Export;

/// <summary>
/// Schreibt eine .xlsx-Datei ohne Excel und ohne Fremdbibliothek.
/// Blatt „Übersicht“ rechnet per Formel aus dem Blatt „Befunde“.
/// </summary>
public static class ExcelExporter
{
    /// <summary>Spaltennamen des Blatts „Befunde“ und der CSV-Kopfzeile in der aktuellen Sprache.</summary>
    public static string[] FindingColumns => L.En
        ? ["Area", "Object", "Check", "Value", "Rating", "Quantum-safe", "Recommendation", "Details"]
        : ["Bereich", "Objekt", "Prüfung", "Wert", "Bewertung", "Quantensicher", "Empfehlung", "Details"];

    /// <summary>Blattname der Befunde (wird in den Formeln der Übersicht verwendet).</summary>
    private static string BefundeBlatt => L.T("Befunde", "Findings");

    // Farbe nach Text der Bewertung bzw. „Quantensicher“ – beide Sprachen, weil die Tabellen in der Sprache der Befunde stehen
    private static readonly Dictionary<string, int> StyleByText = new()
    {
        ["Kritisch"] = 2,
        ["Handeln"] = 3,
        ["Hinweis"] = 4,
        ["OK"] = 5,
        ["Info"] = 6,
        ["Nicht geprüft"] = 9,
        ["Ja"] = 5,
        ["Nein"] = 4,
        ["Critical"] = 2,
        ["Action"] = 3,
        ["Note"] = 4,
        ["Not checked"] = 9,
        ["Yes"] = 5,
        ["No"] = 4,
    };

    /// <summary>Spalten, deren Zellen nach <see cref="StyleByText"/> eingefärbt werden (beide Sprachen).</summary>
    private static readonly HashSet<string> StyledColumns = new(StringComparer.OrdinalIgnoreCase)
    {
        "Bewertung", "Quantensicher", "Rating", "Quantum-safe", "Quantum safe",
    };

    private static readonly Dictionary<string, double> Widths = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Bereich"] = 22, ["Objekt"] = 36, ["Prüfung"] = 40, ["Wert"] = 48, ["Bewertung"] = 12, ["Quantensicher"] = 14,
        ["Empfehlung"] = 70, ["Details"] = 60, ["Name"] = 30, ["Aussteller"] = 40, ["Zweck"] = 45, ["Vorlage"] = 28,
        ["Anzeigename"] = 30, ["Registrieren dürfen (normale Benutzer)"] = 36, ["Endpunkt"] = 32, ["Antragsteller"] = 28, ["Cipher Suite"] = 36,
        ["Area"] = 22, ["Object"] = 36, ["Check"] = 40, ["Value"] = 48, ["Rating"] = 12, ["Quantum-safe"] = 14,
        ["Recommendation"] = 70, ["Issuer"] = 40, ["Purpose"] = 45, ["Template"] = 28,
        ["Display name"] = 30, ["Endpoint"] = 32, ["Enrollee"] = 28, ["Requester"] = 28,
    };

    private const string Header = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>";

    public static void Write(CheckResult result, string path)
    {
        // Bericht in der Sprache, in der die Befunde erzeugt wurden
        using var _ = L.Use(result.Meta.Sprache);
        var sheets = new List<(string Name, string Xml)>
        {
            (L.T("Übersicht", "Overview"), Dashboard(result)),
            (BefundeBlatt, Sheet(FindingColumns, result.Findings.Select(f => new object?[]
                { f.Bereich, f.Objekt, f.Pruefung, f.Wert, f.Bewertung.Text(), f.Quantensicher.Text(), f.Empfehlung, f.Details }))),
        };
        foreach (var t in result.Tables)
        {
            var name = SheetName(t.Name, sheets.Select(s => s.Name));
            sheets.Add((name, Sheet(t.Columns, t.Rows)));
        }

        var ct = new StringBuilder(Header);
        ct.Append("<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">")
          .Append("<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>")
          .Append("<Default Extension=\"xml\" ContentType=\"application/xml\"/>")
          .Append("<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>")
          .Append("<Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/>");
        var wb = new StringBuilder(Header);
        wb.Append("<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets>");
        var rels = new StringBuilder(Header);
        rels.Append("<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">");
        for (var i = 0; i < sheets.Count; i++)
        {
            var n = i + 1;
            ct.Append($"<Override PartName=\"/xl/worksheets/sheet{n}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>");
            wb.Append($"<sheet name=\"{X(sheets[i].Name)}\" sheetId=\"{n}\" r:id=\"rId{n}\"/>");
            rels.Append($"<Relationship Id=\"rId{n}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{n}.xml\"/>");
        }
        ct.Append("</Types>");
        wb.Append("</sheets><calcPr calcId=\"191029\" fullCalcOnLoad=\"1\"/></workbook>");
        rels.Append($"<Relationship Id=\"rId{sheets.Count + 1}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/></Relationships>");

        var rootRels = Header + "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">" +
                       "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>";

        var parts = new List<(string, string)>
        {
            ("[Content_Types].xml", ct.ToString()),
            ("_rels/.rels", rootRels),
            ("xl/workbook.xml", wb.ToString()),
            ("xl/_rels/workbook.xml.rels", rels.ToString()),
            ("xl/styles.xml", Styles),
        };
        for (var i = 0; i < sheets.Count; i++) parts.Add(($"xl/worksheets/sheet{i + 1}.xml", sheets[i].Xml));

        if (File.Exists(path)) File.Delete(path);
        using var fs = new FileStream(path, FileMode.CreateNew);
        using var zip = new ZipArchive(fs, ZipArchiveMode.Create);
        var utf8 = new UTF8Encoding(false);
        foreach (var (name, xml) in parts)
        {
            var entry = zip.CreateEntry(name, CompressionLevel.Optimal);
            using var w = new StreamWriter(entry.Open(), utf8);
            w.Write(xml);
        }
    }

    internal static string Col(int index)
    {
        var s = "";
        var n = index + 1;
        while (n > 0)
        {
            var m = (n - 1) % 26;
            s = (char)('A' + m) + s;
            n = (n - 1) / 26;
        }
        return s;
    }

    private static string X(object? value)
    {
        var s = value?.ToString() ?? "";
        s = Regex.Replace(s, @"[\x00-\x08\x0B\x0C\x0E-\x1F]", "");
        return SecurityElement.Escape(s) ?? "";
    }

    private static string SheetName(string wanted, IEnumerable<string> existing)
    {
        var clean = Regex.Replace(wanted, @"[\[\]\*\?/\\:]", "-");
        if (clean.Length > 31) clean = clean[..31];
        var name = clean;
        var i = 2;
        var taken = existing.ToHashSet(StringComparer.OrdinalIgnoreCase);
        while (taken.Contains(name)) name = $"{clean[..Math.Min(clean.Length, 28)]} {i++}";
        return name;
    }

    private static string Cell(string reference, object? value, int style)
    {
        return value switch
        {
            int or long or double or decimal => $"<c r=\"{reference}\" s=\"{style}\"><v>{Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture)}</v></c>",
            _ => $"<c r=\"{reference}\" t=\"inlineStr\" s=\"{style}\"><is><t xml:space=\"preserve\">{X(value)}</t></is></c>",
        };
    }

    private static string Sheet(string[] columns, IEnumerable<object?[]> rows)
    {
        var sb = new StringBuilder(Header);
        sb.Append("<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">");
        sb.Append("<sheetViews><sheetView workbookViewId=\"0\"><pane ySplit=\"1\" topLeftCell=\"A2\" activePane=\"bottomLeft\" state=\"frozen\"/></sheetView></sheetViews><cols>");
        for (var i = 0; i < columns.Length; i++)
        {
            var w = Widths.TryGetValue(columns[i], out var x) ? x : 18;
            sb.Append($"<col min=\"{i + 1}\" max=\"{i + 1}\" width=\"{w.ToString(System.Globalization.CultureInfo.InvariantCulture)}\" customWidth=\"1\"/>");
        }
        sb.Append("</cols><sheetData><row r=\"1\">");
        for (var i = 0; i < columns.Length; i++) sb.Append(Cell($"{Col(i)}1", columns[i], 1));
        sb.Append("</row>");

        var styled = columns.Select(c => StyledColumns.Contains(c)).ToArray();
        var r = 2;
        foreach (var row in rows)
        {
            sb.Append($"<row r=\"{r}\">");
            for (var i = 0; i < columns.Length && i < row.Length; i++)
            {
                var v = row[i];
                if (v is null || (v is string s && s.Length == 0)) continue;
                var style = styled[i] && StyleByText.TryGetValue(v.ToString() ?? "", out var st) ? st : 0;
                sb.Append(Cell($"{Col(i)}{r}", v, style));
            }
            sb.Append("</row>");
            r++;
        }
        sb.Append("</sheetData>");
        sb.Append($"<autoFilter ref=\"A1:{Col(columns.Length - 1)}{Math.Max(1, r - 1)}\"/>");
        sb.Append("</worksheet>");
        return sb.ToString();
    }

    private static string Dashboard(CheckResult result)
    {
        string[] cats = [Rating.NichtGeprueft.Text(), Rating.Kritisch.Text(), Rating.Handeln.Text(), Rating.Hinweis.Text(), Rating.OK.Text(), Rating.Info.Text()];
        var blatt = BefundeBlatt;
        var colTotal = Col(cats.Length + 1);
        var colNotQs = Col(cats.Length + 2);
        var m = result.Meta;
        var sb = new StringBuilder(Header);
        sb.Append("<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">");
        sb.Append($"<cols><col min=\"1\" max=\"1\" width=\"30\" customWidth=\"1\"/><col min=\"2\" max=\"{cats.Length + 2}\" width=\"13\" customWidth=\"1\"/><col min=\"{cats.Length + 3}\" max=\"{cats.Length + 3}\" width=\"20\" customWidth=\"1\"/></cols><sheetData>");
        sb.Append($"<row r=\"1\">{Cell("A1", L.T("MVC PQC-Check – Kryptografie-Inventur", "MVC PQC-Check – Cryptography inventory"), 7)}</row>");
        sb.Append($"<row r=\"2\">{Cell("A2", L.T($"Kunde: {m.Kunde}   ·   Stand: {m.Datum:dd.MM.yyyy HH:mm}   ·   Geprüft von {m.Benutzer} auf {m.Rechner}   ·   Version {m.Version}",
                                                         $"Customer: {m.Kunde}   ·   As of: {Fmt.Date(m.Datum)} {m.Datum:HH:mm}   ·   Checked by {m.Benutzer} on {m.Rechner}   ·   Version {m.Version}"), 0)}</row>");
        sb.Append($"<row r=\"3\">{Cell("A3", L.T($"Gesamturteil: {result.Gesamturteil}", $"Overall result: {result.Gesamturteil}"), result.Vollstaendig ? 8 : 9)}</row>");

        string[] hdr = [L.T("Bereich", "Area"), .. cats, L.T("Gesamt", "Total"), L.T("Nicht quantensicher", "Not quantum-safe")];
        sb.Append("<row r=\"4\">");
        for (var i = 0; i < hdr.Length; i++) sb.Append(Cell($"{Col(i)}4", hdr[i], 1));
        sb.Append("</row>");

        var row = 5;
        foreach (var b in Bereich.Reihenfolge)
        {
            sb.Append($"<row r=\"{row}\">{Cell($"A{row}", b, 8)}");
            for (var i = 0; i < cats.Length; i++)
            {
                var col = Col(i + 1);
                sb.Append($"<c r=\"{col}{row}\" s=\"{StyleByText[cats[i]]}\"><f>{X($"COUNTIFS({blatt}!$A:$A,$A{row},{blatt}!$E:$E,{col}$4)")}</f></c>");
            }
            sb.Append($"<c r=\"{colTotal}{row}\" s=\"8\"><f>{X($"COUNTIF({blatt}!$A:$A,$A{row})")}</f></c>");
            sb.Append($"<c r=\"{colNotQs}{row}\"><f>{X($"COUNTIFS({blatt}!$A:$A,$A{row},{blatt}!$F:$F,\"{QuantumSafe.Nein.Text()}\")")}</f></c>");
            sb.Append("</row>");
            row++;
        }
        var end = row - 1;
        sb.Append($"<row r=\"{row}\">{Cell($"A{row}", L.T("Summe", "Sum"), 1)}");
        for (var i = 1; i <= cats.Length + 2; i++)
        {
            var col = Col(i);
            sb.Append($"<c r=\"{col}{row}\" s=\"1\"><f>SUM({col}5:{col}{end})</f></c>");
        }
        sb.Append("</row>");

        row += 2;
        (string Name, string Text, int Style)[] legend =
        [
            (Rating.Kritisch.Text(), L.T("Sofort beheben – echte Angriffsmöglichkeit heute.", "Fix immediately – real attack possible today."), 2),
            (Rating.Handeln.Text(), L.T("In den nächsten Wochen beheben.", "Fix within the next few weeks."), 3),
            (Rating.Hinweis.Text(), L.T("Heute sicher, aber verbessern (z. B. längere Schlüssel).", "Secure today, but improve (e.g. longer keys)."), 4),
            (Rating.OK.Text(), L.T("In Ordnung.", "OK."), 5),
            (Rating.Info.Text(), L.T("Nur zur Information.", "For information only."), 6),
            (Rating.NichtGeprueft.Text(), L.T("Prüfung ist ausgefallen (keine Verbindung, keine Rechte, Fehler) – kein „in Ordnung“, nachholen.",
                                              "Check failed (no connection, no permissions, error) – not “OK”, repeat it."), 9),
            (L.T("Nicht quantensicher", "Not quantum-safe"), L.T("Heute sicher, muss bis 2030 (spätestens 2035) auf neue Verfahren umgestellt werden.",
                                                                 "Secure today, must be migrated to new algorithms by 2030 (2035 at the latest)."), 4),
        ];
        sb.Append($"<row r=\"{row}\">{Cell($"A{row}", L.T("Was bedeuten die Farben?", "What do the colours mean?"), 8)}</row>");
        row++;
        foreach (var (name, text, style) in legend)
        {
            sb.Append($"<row r=\"{row}\">{Cell($"A{row}", name, style)}{Cell($"B{row}", text, 0)}</row>");
            row++;
        }
        row++;
        sb.Append($"<row r=\"{row}\">{Cell($"A{row}", L.T("Nicht Teil der Prüfung", "Not part of the check"), 8)}</row>");
        row++;
        foreach (var g in Grenzen.NichtTeilDerPruefung)
        {
            sb.Append($"<row r=\"{row}\">{Cell($"A{row}", "–", 0)}{Cell($"B{row}", g, 0)}</row>");
            row++;
        }
        sb.Append("</sheetData></worksheet>");
        return sb.ToString();
    }

    private const string Styles = Header +
        "<styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">" +
        "<fonts count=\"4\"><font><sz val=\"10\"/><name val=\"Segoe UI\"/></font><font><b/><sz val=\"10\"/><color rgb=\"FFFFFFFF\"/><name val=\"Segoe UI\"/></font>" +
        "<font><b/><sz val=\"10\"/><name val=\"Segoe UI\"/></font><font><b/><sz val=\"16\"/><color rgb=\"FF1F497D\"/><name val=\"Segoe UI\"/></font></fonts>" +
        "<fills count=\"9\"><fill><patternFill patternType=\"none\"/></fill><fill><patternFill patternType=\"gray125\"/></fill>" +
        "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FF1F497D\"/><bgColor indexed=\"64\"/></patternFill></fill>" +
        "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFFFC7CE\"/><bgColor indexed=\"64\"/></patternFill></fill>" +
        "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFFCD5B4\"/><bgColor indexed=\"64\"/></patternFill></fill>" +
        "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFFFF2CC\"/><bgColor indexed=\"64\"/></patternFill></fill>" +
        "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFC6EFCE\"/><bgColor indexed=\"64\"/></patternFill></fill>" +
        "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFEDEDED\"/><bgColor indexed=\"64\"/></patternFill></fill>" +
        "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFE4DFEC\"/><bgColor indexed=\"64\"/></patternFill></fill></fills>" +
        "<borders count=\"1\"><border><left/><right/><top/><bottom/><diagonal/></border></borders>" +
        "<cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>" +
        "<cellXfs count=\"10\">" +
        "<xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\" xfId=\"0\"/>" +
        "<xf numFmtId=\"0\" fontId=\"1\" fillId=\"2\" borderId=\"0\" xfId=\"0\" applyFont=\"1\" applyFill=\"1\"/>" +
        "<xf numFmtId=\"0\" fontId=\"0\" fillId=\"3\" borderId=\"0\" xfId=\"0\" applyFill=\"1\"/>" +
        "<xf numFmtId=\"0\" fontId=\"0\" fillId=\"4\" borderId=\"0\" xfId=\"0\" applyFill=\"1\"/>" +
        "<xf numFmtId=\"0\" fontId=\"0\" fillId=\"5\" borderId=\"0\" xfId=\"0\" applyFill=\"1\"/>" +
        "<xf numFmtId=\"0\" fontId=\"0\" fillId=\"6\" borderId=\"0\" xfId=\"0\" applyFill=\"1\"/>" +
        "<xf numFmtId=\"0\" fontId=\"0\" fillId=\"7\" borderId=\"0\" xfId=\"0\" applyFill=\"1\"/>" +
        "<xf numFmtId=\"0\" fontId=\"3\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyFont=\"1\"/>" +
        "<xf numFmtId=\"0\" fontId=\"2\" fillId=\"0\" borderId=\"0\" xfId=\"0\" applyFont=\"1\"/>" +
        "<xf numFmtId=\"0\" fontId=\"0\" fillId=\"8\" borderId=\"0\" xfId=\"0\" applyFill=\"1\"/>" +
        "</cellXfs><cellStyles count=\"1\"><cellStyle name=\"Standard\" xfId=\"0\" builtinId=\"0\"/></cellStyles></styleSheet>";
}
