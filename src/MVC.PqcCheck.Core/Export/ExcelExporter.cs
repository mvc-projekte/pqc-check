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
    public static readonly string[] FindingColumns = ["Bereich", "Objekt", "Prüfung", "Wert", "Bewertung", "Quantensicher", "Empfehlung", "Details"];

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
    };

    private static readonly Dictionary<string, double> Widths = new()
    {
        ["Bereich"] = 22, ["Objekt"] = 36, ["Prüfung"] = 40, ["Wert"] = 48, ["Bewertung"] = 12, ["Quantensicher"] = 14,
        ["Empfehlung"] = 70, ["Details"] = 60, ["Name"] = 30, ["Aussteller"] = 40, ["Zweck"] = 45, ["Vorlage"] = 28,
        ["Anzeigename"] = 30, ["Registrieren dürfen (normale Benutzer)"] = 36, ["Endpunkt"] = 32, ["Antragsteller"] = 28, ["Cipher Suite"] = 36,
    };

    private const string Header = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>";

    public static void Write(CheckResult result, string path)
    {
        var sheets = new List<(string Name, string Xml)>
        {
            ("Übersicht", Dashboard(result)),
            ("Befunde", Sheet(FindingColumns, result.Findings.Select(f => new object?[]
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

        var styled = columns.Select(c => c is "Bewertung" or "Quantensicher").ToArray();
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
        string[] cats = ["Nicht geprüft", "Kritisch", "Handeln", "Hinweis", "OK", "Info"];
        var colTotal = Col(cats.Length + 1);
        var colNotQs = Col(cats.Length + 2);
        var m = result.Meta;
        var sb = new StringBuilder(Header);
        sb.Append("<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">");
        sb.Append($"<cols><col min=\"1\" max=\"1\" width=\"30\" customWidth=\"1\"/><col min=\"2\" max=\"{cats.Length + 2}\" width=\"13\" customWidth=\"1\"/><col min=\"{cats.Length + 3}\" max=\"{cats.Length + 3}\" width=\"20\" customWidth=\"1\"/></cols><sheetData>");
        sb.Append($"<row r=\"1\">{Cell("A1", "MVC PQC-Check – Kryptografie-Inventur", 7)}</row>");
        sb.Append($"<row r=\"2\">{Cell("A2", $"Kunde: {m.Kunde}   ·   Stand: {m.Datum:dd.MM.yyyy HH:mm}   ·   Geprüft von {m.Benutzer} auf {m.Rechner}   ·   Version {m.Version}", 0)}</row>");
        sb.Append($"<row r=\"3\">{Cell("A3", $"Gesamturteil: {result.Gesamturteil}", result.Vollstaendig ? 8 : 9)}</row>");

        string[] hdr = ["Bereich", .. cats, "Gesamt", "Nicht quantensicher"];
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
                sb.Append($"<c r=\"{col}{row}\" s=\"{StyleByText[cats[i]]}\"><f>{X($"COUNTIFS(Befunde!$A:$A,$A{row},Befunde!$E:$E,{col}$4)")}</f></c>");
            }
            sb.Append($"<c r=\"{colTotal}{row}\" s=\"8\"><f>{X($"COUNTIF(Befunde!$A:$A,$A{row})")}</f></c>");
            sb.Append($"<c r=\"{colNotQs}{row}\"><f>{X($"COUNTIFS(Befunde!$A:$A,$A{row},Befunde!$F:$F,\"Nein\")")}</f></c>");
            sb.Append("</row>");
            row++;
        }
        var end = row - 1;
        sb.Append($"<row r=\"{row}\">{Cell($"A{row}", "Summe", 1)}");
        for (var i = 1; i <= cats.Length + 2; i++)
        {
            var col = Col(i);
            sb.Append($"<c r=\"{col}{row}\" s=\"1\"><f>SUM({col}5:{col}{end})</f></c>");
        }
        sb.Append("</row>");

        row += 2;
        (string Name, string Text, int Style)[] legend =
        [
            ("Kritisch", "Sofort beheben – echte Angriffsmöglichkeit heute.", 2),
            ("Handeln", "In den nächsten Wochen beheben.", 3),
            ("Hinweis", "Heute sicher, aber verbessern (z. B. längere Schlüssel).", 4),
            ("OK", "In Ordnung.", 5),
            ("Info", "Nur zur Information.", 6),
            ("Nicht geprüft", "Prüfung ist ausgefallen (keine Verbindung, keine Rechte, Fehler) – kein „in Ordnung“, nachholen.", 9),
            ("Nicht quantensicher", "Heute sicher, muss bis 2030 (spätestens 2035) auf neue Verfahren umgestellt werden.", 4),
        ];
        sb.Append($"<row r=\"{row}\">{Cell($"A{row}", "Was bedeuten die Farben?", 8)}</row>");
        row++;
        foreach (var (name, text, style) in legend)
        {
            sb.Append($"<row r=\"{row}\">{Cell($"A{row}", name, style)}{Cell($"B{row}", text, 0)}</row>");
            row++;
        }
        row++;
        sb.Append($"<row r=\"{row}\">{Cell($"A{row}", "Nicht Teil der Prüfung", 8)}</row>");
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
