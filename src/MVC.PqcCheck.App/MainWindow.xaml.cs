using System.Data;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using MVC.PqcCheck.Core;
using MVC.PqcCheck.Core.Export;
// Window hat selbst eine Eigenschaft „Language“ (XmlLanguage); deshalb der Typ unter eigenem Namen
using Sprachwahl = MVC.PqcCheck.Core.Language;

namespace MVC.PqcCheck.App;

public partial class MainWindow : Window
{
    private ReportFiles? _files;
    private DataView? _view;
    private CancellationTokenSource? _cts;
    private bool _loadingProfile;
    private bool _applyingTexts;
    private readonly StartupGuard.Result _guard;

    /// <summary>Sprache des angezeigten Ergebnisses; Spaltenüberschriften und Detailtext folgen ihr, nicht der Oberfläche.</summary>
    private Sprachwahl _resultSprache = L.Current;

    /// <summary>Filter der Bewertung: null = alle.</summary>
    private static readonly Rating?[] FilterRatings = [null, Rating.NichtGeprueft, Rating.Kritisch, Rating.Handeln, Rating.Hinweis, Rating.OK, Rating.Info];

    internal MainWindow(StartupGuard.Result guard)
    {
        InitializeComponent();
        _guard = guard;
        TxtOut.Text = Headless.DefaultOutput;

        foreach (var r in FilterRatings) CmbBewertung.Items.Add(new ComboBoxItem { Tag = r });
        CmbBewertung.SelectedIndex = 0;

        _applyingTexts = true;
        CmbSprache.Items.Add(new ComboBoxItem { Content = "Deutsch", Tag = Sprachwahl.De });
        CmbSprache.Items.Add(new ComboBoxItem { Content = "English", Tag = Sprachwahl.En });
        CmbSprache.SelectedIndex = L.Current == Sprachwahl.En ? 1 : 0;
        _applyingTexts = false;

        ApplyTexts();
        TxtStatus.Text = ReadyText;
        LoadProfiles(null);
    }

    // ---------------- Sprache ----------------

    private static string ReadyText => L.T("Bereit. Das Programm liest nur – es ändert nichts.", "Ready. The program only reads – it changes nothing.");

    private void CmbSprache_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_applyingTexts || CmbSprache.SelectedItem is not ComboBoxItem { Tag: Sprachwahl sprache } || sprache == L.Current) return;
        L.SetDefault(sprache);
        ApplyTexts();
        // Ein angezeigtes Ergebnis bleibt in seiner Sprache stehen
        TxtStatus.Text = _view is not null
            ? L.T("Die neue Sprache gilt ab der nächsten Prüfung bzw. beim erneuten Anzeigen der Demodaten.",
                  "The new language applies from the next check or when the demo data is shown again.")
            : ReadyText;
    }

    /// <summary>Setzt alle sichtbaren Texte des Fensters in der aktuellen Sprache (beim Start und nach dem Umschalten).</summary>
    private void ApplyTexts()
    {
        _applyingTexts = true;
        try
        {
            Title = L.T("MVC PQC-Check – Kryptografie-Inventur", "MVC PQC-Check – cryptography inventory");
            TxtUntertitel.Text = L.T("PKI & Post-Quantum Readiness Analyzer für Windows und Active Directory",
                                     "PKI & Post-Quantum Readiness Analyzer for Windows and Active Directory");
            TxtVersion.Text = $"Version {AppInfo.Version} · {_guard.SignatureText}";
            UpdateWarnBanner();

            // Fußzeile
            BtnOpenExcel.Content = L.T("Excel öffnen", "Open Excel");
            BtnOpenHtml.Content = L.T("Bericht (HTML) öffnen", "Open report (HTML)");
            BtnOpenFolder.Content = L.T("Ordner öffnen", "Open folder");

            // Linke Spalte
            LblProfil.Text = L.T("Kundenprofil", "Customer profile");
            BtnNew.Content = L.T("Neu", "New");
            LblKunde.Text = L.T("Kunde", "Customer");
            LblCa.Text = L.T("Zertifizierungsstellen (leer = alle im AD)", "Certification authorities (empty = all in AD)");
            TxtCa.ToolTip = L.T("z. B. CA01 – mehrere durch Komma trennen", "e.g. CA01 – separate several with commas");
            LblDc.Text = L.T("Domain Controller (leer = automatisch)", "Domain controller (empty = automatic)");
            LblTls.Text = L.T("Weitere TLS-Endpunkte (Server:Port, je Zeile)", "Additional TLS endpoints (server:port, one per line)");
            TxtTls.ToolTip = L.T("Domain Controller (636) und CA-Server (443) werden automatisch geprüft.",
                                 "Domain controllers (636) and CA servers (443) are checked automatically.");
            BtnSave.Content = L.T("Profil speichern", "Save profile");

            LblPruefungen.Text = L.T("Prüfungen", "Checks");
            ChkCa.Content = L.T("Zertifizierungsstelle (CA)", "Certification authority (CA)");
            ChkVorlagen.Content = L.T("Zertifikatvorlagen inkl. ESC1–ESC4", "Certificate templates incl. ESC1–ESC4");
            ChkZertifikate.Content = L.T("Ausgestellte Zertifikate (liest die CA-Datenbank)", "Issued certificates (reads the CA database)");
            ChkZertifikate.ToolTip = L.T(
                "Standardmäßig aus: liest die ganze CA-Datenbank (Last auf der CA) und schreibt die Namen aller Zertifikatinhaber in den Bericht.",
                "Off by default: reads the entire CA database (load on the CA) and writes the names of all certificate holders to the report.");
            ChkKerberos.Content = L.T("Kerberos / Anmeldung", "Kerberos / sign-in");
            ChkTls.Content = L.T("TLS-Endpunkte (LDAPS, Webserver)", "TLS endpoints (LDAPS, web servers)");
            ChkLokal.Content = L.T("Dieser Rechner (Schannel, CNG, BitLocker)", "This computer (Schannel, CNG, BitLocker)");
            ChkIis.Content = L.T("IIS-Websites auf diesem Server", "IIS websites on this server");
            ChkOhneNamen.Content = L.T("Bericht ohne Konto- und Antragstellernamen", "Report without account and requester names");
            ChkOhneNamen.ToolTip = L.T("Dienstkonten und Zertifikatinhaber erscheinen im Bericht nur als Nummern – für die Weitergabe.",
                                       "Service accounts and certificate holders appear in the report only as numbers – for sharing.");

            LblAusgabe.Text = L.T("Ausgabeordner", "Output folder");
            BtnStart.Content = L.T("Prüfung starten", "Start check");
            BtnCancel.Content = L.T("Abbrechen", "Cancel");
            BtnDemo.Content = L.T("Demodaten anzeigen", "Show demo data");

            RunNurLesend.Text = L.T("Nur lesend.", "Read-only.");
            RunInfoLesend.Text = L.T("Das Programm liest AD, CA und Registry und schreibt nur den Bericht in den Ausgabeordner.",
                                     "The program reads AD, CA and registry and only writes the report to the output folder.");
            RunInfoRechte.Text = L.T(
                "Für „Ausgestellte Zertifikate“ wird das Recht „Zertifikate ausstellen und verwalten“ auf der CA gebraucht, für BitLocker „Als Administrator ausführen“.",
                "“Issued certificates” requires the “Issue and Manage Certificates” permission on the CA, BitLocker requires “Run as administrator”.");

            // Rechte Spalte
            TabUebersicht.Header = L.T("Übersicht", "Overview");
            TabBefunde.Header = L.T("Befunde", "Findings");
            TabProtokoll.Header = L.T("Protokoll", "Log");

            LblKritisch.Text = L.T("Kritisch – sofort", "Critical – immediately");
            LblHandeln.Text = L.T("Handeln – bald", "Action – soon");
            LblHinweis.Text = L.T("Hinweis – verbessern", "Note – improve");
            LblOk.Text = "OK";
            LblQuantum.Text = L.T("nicht quantensicher", "not quantum-safe");
            LblBefundeJeBereich.Text = L.T("Befunde je Bereich", "Findings per area");
            TxtQuantumHinweis.Text = L.T(
                "„Nicht quantensicher“ heißt: heute sicher, aber künftige Quantencomputer könnten das Verfahren knacken. Die EU empfiehlt die Umstellung bis 2030, spätestens 2035.",
                "“Not quantum-safe” means: secure today, but future quantum computers could break the algorithm. The EU recommends migrating by 2030, by 2035 at the latest.");

            LblSuche.Text = L.T("Suche:", "Search:");
            LblBewertung.Text = L.T("Bewertung:", "Rating:");
            foreach (var item in CmbBewertung.Items.OfType<ComboBoxItem>())
            {
                item.Content = item.Tag is Rating r ? r.Text() : L.T("Alle", "All");
            }
            // Auswahlfeld zeigt den geänderten Text erst nach erneuter Auswahl
            var idx = CmbBewertung.SelectedIndex;
            CmbBewertung.SelectedIndex = -1;
            CmbBewertung.SelectedIndex = idx;
        }
        finally
        {
            _applyingTexts = false;
        }
    }

    // ---------------- Profile ----------------

    private void LoadProfiles(string? select)
    {
        _loadingProfile = true;
        CmbProfile.Items.Clear();
        foreach (var p in ProfileStore.List()) CmbProfile.Items.Add(p);
        _loadingProfile = false;

        if (CmbProfile.Items.Count == 0) return;
        var idx = 0;
        if (select is not null)
        {
            for (var i = 0; i < CmbProfile.Items.Count; i++)
            {
                if (CmbProfile.Items[i] is ProfileStore.Entry e && string.Equals(e.Path, select, StringComparison.OrdinalIgnoreCase)) idx = i;
            }
        }
        CmbProfile.SelectedIndex = idx;
    }

    private void CmbProfile_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loadingProfile || CmbProfile.SelectedItem is not ProfileStore.Entry entry) return;
        try
        {
            ShowProfile(ProfileStore.Load(entry.Path));
        }
        catch (Exception ex)
        {
            MessageBox.Show(L.T($"Profil konnte nicht gelesen werden:\n{ex.Message}", $"The profile could not be read:\n{ex.Message}"),
                "MVC PQC-Check", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void ShowProfile(CheckProfile p)
    {
        TxtKunde.Text = p.Kunde;
        TxtCa.Text = string.Join(", ", p.CaNamen);
        TxtDc.Text = p.DomainController;
        TxtTls.Text = string.Join(Environment.NewLine, p.ZusaetzlicheTlsEndpunkte);
        ChkOhneNamen.IsChecked = p.OhneNamen;
        _shownProfile = p;
    }

    /// <summary>Zuletzt angezeigtes Profil – trägt Werte ohne eigenes Eingabefeld (große Gruppen, Zeitgrenzen) weiter.</summary>
    private CheckProfile _shownProfile = new();

    private CheckProfile ReadProfile() => new()
    {
        Kunde = TxtKunde.Text.Trim(),
        CaNamen = ProfileStore.SplitList(TxtCa.Text),
        DomainController = TxtDc.Text.Trim(),
        ZusaetzlicheTlsEndpunkte = ProfileStore.SplitList(TxtTls.Text),
        GrosseGruppen = [.. _shownProfile.GrosseGruppen],
        TlsTimeoutMs = _shownProfile.TlsTimeoutMs,
        ZertifikateMaxAnzahl = _shownProfile.ZertifikateMaxAnzahl,
        OhneNamen = ChkOhneNamen.IsChecked == true,
    };

    private void BtnNew_Click(object sender, RoutedEventArgs e)
    {
        CmbProfile.SelectedIndex = -1;
        ShowProfile(new CheckProfile());
        TxtKunde.Focus();
    }

    private void BtnSave_Click(object sender, RoutedEventArgs e)
    {
        var p = ReadProfile();
        if (p.Kunde.Length == 0)
        {
            MessageBox.Show(L.T("Bitte zuerst den Kundennamen eintragen.", "Please enter the customer name first."),
                "MVC PQC-Check", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var path = ProfileStore.Save(p);
        LoadProfiles(path);
        TxtStatus.Text = L.T($"Profil gespeichert: {path}", $"Profile saved: {path}");
    }

    // ---------------- Prüfung ----------------

    private CheckAreas SelectedAreas()
    {
        var a = CheckAreas.None;
        if (ChkCa.IsChecked == true) a |= CheckAreas.CA;
        if (ChkVorlagen.IsChecked == true) a |= CheckAreas.Vorlagen;
        if (ChkZertifikate.IsChecked == true) a |= CheckAreas.Zertifikate;
        if (ChkKerberos.IsChecked == true) a |= CheckAreas.Kerberos;
        if (ChkTls.IsChecked == true) a |= CheckAreas.Tls;
        if (ChkLokal.IsChecked == true) a |= CheckAreas.Lokal;
        if (ChkIis.IsChecked == true) a |= CheckAreas.Iis;
        return a;
    }

    private void SetBusy(bool busy)
    {
        BtnStart.IsEnabled = !busy;
        BtnDemo.IsEnabled = !busy;
        BtnCancel.IsEnabled = busy;
        CmbProfile.IsEnabled = !busy;
        // Während der Prüfung nicht umschalten: die Befunde entstehen in der Sprache beim Start
        CmbSprache.IsEnabled = !busy;
        PrgRun.Visibility = busy ? Visibility.Visible : Visibility.Hidden;
    }

    private async void BtnStart_Click(object sender, RoutedEventArgs e)
    {
        var areas = SelectedAreas();
        if (areas == CheckAreas.None)
        {
            MessageBox.Show(L.T("Bitte mindestens eine Prüfung auswählen.", "Please select at least one check."),
                "MVC PQC-Check", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var profile = ReadProfile();
        var outDir = TxtOut.Text.Trim();

        TxtLog.Clear();
        SetBusy(true);
        TabMain.SelectedIndex = 2;
        _cts = new CancellationTokenSource();
        var progress = new Progress<string>(AddLog);
        try
        {
            var token = _cts.Token;
            var (result, files) = await Task.Run(() =>
            {
                var r = PqcChecker.Run(profile, areas, progress, token);
                Directory.CreateDirectory(outDir);
                return (r, ReportWriter.WriteAll(r, outDir));
            }, token);
            _files = files;
            ShowResult(result);
            ShowRunWarnings(result, files);
            TxtStatus.Text = L.T($"Fertig. Bericht gespeichert in {files.Ordner}", $"Done. Report saved in {files.Ordner}");
        }
        catch (OperationCanceledException)
        {
            AddLog(L.T("Abgebrochen.", "Cancelled."));
            TxtStatus.Text = L.T("Prüfung abgebrochen.", "Check cancelled.");
        }
        catch (Exception ex)
        {
            AddLog(L.T($"FEHLER: {ex.Message}", $"ERROR: {ex.Message}"));
            MessageBox.Show(L.T($"Die Prüfung wurde mit einem Fehler beendet:\n\n{ex.Message}", $"The check ended with an error:\n\n{ex.Message}"),
                "MVC PQC-Check", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _cts.Dispose();
            _cts = null;
            SetBusy(false);
            SetFileButtons();
        }
    }

    /// <summary>Ergebnis, dessen Warnungen im Hinweisbalken stehen (unvollständige Prüfung), und Warnung zum Berichtsordner.</summary>
    private CheckResult? _warnResult;
    private string _warnFiles = "";

    /// <summary>Unvollständige Prüfung und ungeschützter Berichtsordner gut sichtbar melden.</summary>
    private void ShowRunWarnings(CheckResult result, ReportFiles files)
    {
        if (result.Vollstaendig && files.Warnung.Length == 0) return;
        _warnResult = result;
        _warnFiles = files.Warnung;
        UpdateWarnBanner();
    }

    /// <summary>Hinweisbalken aus den Warnungen der Startprüfung und der letzten Prüfung, in der aktuellen Sprache.</summary>
    private void UpdateWarnBanner()
    {
        // Warnungen der Startprüfung (z. B. Signatur) bleiben stehen
        var parts = new List<string>(_guard.Warnings);
        if (_warnResult is { Vollstaendig: false } r)
        {
            parts.Add(L.T($"{r.Gesamturteil}. Fehlende Befunde bedeuten in diesen Bereichen nicht „in Ordnung“.",
                          $"{r.Gesamturteil}. Missing findings in these areas do not mean “in order”."));
        }
        // Text aus dem Berichtsschreiber, in der Sprache des Berichts
        if (_warnFiles.Length > 0) parts.Add(_warnFiles);
        if (parts.Count == 0) return;
        TxtWarn.Text = string.Join("  ", parts);
        WarnBanner.Visibility = Visibility.Visible;
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        _cts?.Cancel();
        TxtStatus.Text = L.T("Breche nach dem aktuellen Schritt ab ...", "Cancelling after the current step ...");
    }

    private void BtnDemo_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var r = DemoData.Create();
            var dir = Path.Combine(TxtOut.Text.Trim(), "Demo");
            Directory.CreateDirectory(dir);
            _files = ReportWriter.WriteAll(r, dir);
            ShowResult(r);
            SetFileButtons();
            AddLog(L.T($"Demodaten angezeigt, Bericht: {_files.Ordner}", $"Demo data shown, report: {_files.Ordner}"));
            TxtStatus.Text = L.T("Demodaten (erfundene Beispielwerte) angezeigt.", "Demo data (fictitious sample values) shown.");
        }
        catch (Exception ex)
        {
            MessageBox.Show(L.T($"Demo fehlgeschlagen:\n{ex.Message}", $"Demo failed:\n{ex.Message}"),
                "MVC PQC-Check", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void AddLog(string line)
    {
        TxtLog.AppendText(line + Environment.NewLine);
        TxtLog.ScrollToEnd();
        TxtStatus.Text = line;
    }

    // ---------------- Ergebnis ----------------

    /// <summary>Text in der Sprache des angezeigten Ergebnisses.</summary>
    private string R(string de, string en) => _resultSprache == Sprachwahl.En ? en : de;

    private void ShowResult(CheckResult result)
    {
        // Spaltennamen der Tabellen sind interne Schlüssel (Filter, Farben, Detailtext); angezeigt werden die Überschriften
        // aus den AutoGeneratingColumn-Ereignissen in der Sprache des Ergebnisses.
        _resultSprache = result.Meta.Sprache;
        var dt = new DataTable();
        var sum = new DataTable();
        using (L.Use(result.Meta.Sprache))
        {
            foreach (var c in new[] { "Bewertung", "Bereich", "Objekt", "Prüfung", "Wert", "Quantensicher", "Empfehlung", "Details" }) dt.Columns.Add(c, typeof(string));
            dt.Columns.Add("Rang", typeof(int));
            dt.Columns.Add("Reihe", typeof(int));
            var n = 0;
            foreach (var f in result.Findings)
            {
                dt.Rows.Add(f.Bewertung.Text(), f.Bereich, f.Objekt, f.Pruefung, f.Wert, f.Quantensicher.Text(), f.Empfehlung, f.Details, (int)f.Bewertung, n++);
            }

            sum.Columns.Add("Bereich", typeof(string));
            foreach (var c in new[] { "Nicht geprüft", "Kritisch", "Handeln", "Hinweis", "OK", "Info", "Gesamt", "Nicht quantensicher" }) sum.Columns.Add(c, typeof(int));
            // Bereichsnamen in der Sprache, in der die Befunde entstanden sind (Textvergleich mit f.Bereich)
            foreach (var b in Bereich.Reihenfolge)
            {
                var g = result.Findings.Where(f => f.Bereich == b).ToList();
                if (g.Count == 0) continue;
                sum.Rows.Add(b, g.Count(f => f.Bewertung == Rating.NichtGeprueft),
                    g.Count(f => f.Bewertung == Rating.Kritisch), g.Count(f => f.Bewertung == Rating.Handeln), g.Count(f => f.Bewertung == Rating.Hinweis),
                    g.Count(f => f.Bewertung == Rating.OK), g.Count(f => f.Bewertung == Rating.Info), g.Count, g.Count(f => f.Quantensicher == QuantumSafe.Nein));
            }
        }

        _view = new DataView(dt) { Sort = "Rang DESC, Reihe ASC" };
        DgFindings.ItemsSource = _view;
        ApplyFilter();

        TKritisch.Text = result.Count(Rating.Kritisch).ToString();
        THandeln.Text = result.Count(Rating.Handeln).ToString();
        THinweis.Text = result.Count(Rating.Hinweis).ToString();
        TOk.Text = result.Count(Rating.OK).ToString();
        TQuantum.Text = result.CountNotQuantumSafe().ToString();

        DgSummary.ItemsSource = sum.DefaultView;
        TabMain.SelectedIndex = 0;
    }

    private void Filter_Changed(object sender, RoutedEventArgs e)
    {
        if (_applyingTexts) return;
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        if (_view is null || CmbBewertung is null || TxtFilter is null) return;
        var parts = new List<string>();
        var t = TxtFilter.Text.Trim();
        if (t.Length > 0)
        {
            var esc = EscapeLike(t);
            parts.Add($"(Bereich LIKE '%{esc}%' OR Objekt LIKE '%{esc}%' OR [Prüfung] LIKE '%{esc}%' OR Wert LIKE '%{esc}%' OR Empfehlung LIKE '%{esc}%')");
        }
        // nach dem Zahlenwert der Bewertung filtern, damit der Filter unabhängig von der Sprache greift
        if (CmbBewertung.SelectedItem is ComboBoxItem { Tag: Rating sel }) parts.Add($"Rang = {(int)sel}");
        _view.RowFilter = string.Join(" AND ", parts);
        var gesamt = _view.Table?.Rows.Count ?? 0;
        TxtStatus.Text = L.T($"{_view.Count} von {gesamt} Befunden angezeigt", $"{_view.Count} of {gesamt} findings shown");
    }

    internal static string EscapeLike(string s)
    {
        var sb = new System.Text.StringBuilder();
        foreach (var c in s)
        {
            switch (c)
            {
                case '\'': sb.Append("''"); break;
                case '[': case ']': case '*': case '%': sb.Append('[').Append(c).Append(']'); break;
                default: sb.Append(c); break;
            }
        }
        return sb.ToString();
    }

    private void DgFindings_AutoGeneratingColumn(object? sender, DataGridAutoGeneratingColumnEventArgs e)
    {
        switch (e.PropertyName)
        {
            case "Rang" or "Reihe" or "Details":
                e.Cancel = true;
                return;
            case "Wert" or "Empfehlung":
                e.Column.Width = new DataGridLength(320);
                break;
            case "Objekt" or "Prüfung":
                e.Column.Width = new DataGridLength(220);
                break;
        }
        e.Column.Header = ColumnHeader(e.PropertyName);
    }

    private void DgSummary_AutoGeneratingColumn(object? sender, DataGridAutoGeneratingColumnEventArgs e)
    {
        e.Column.Header = ColumnHeader(e.PropertyName);
    }

    /// <summary>Überschrift zu einem internen Spaltennamen, in der Sprache des Ergebnisses.</summary>
    private string ColumnHeader(string name) => name switch
    {
        "Bewertung" => R("Bewertung", "Rating"),
        "Bereich" => R("Bereich", "Area"),
        "Objekt" => R("Objekt", "Object"),
        "Prüfung" => R("Prüfung", "Check"),
        "Wert" => R("Wert", "Value"),
        "Quantensicher" => R("Quantensicher", "Quantum-safe"),
        "Empfehlung" => R("Empfehlung", "Recommendation"),
        "Nicht geprüft" => R("Nicht geprüft", "Not checked"),
        "Kritisch" => R("Kritisch", "Critical"),
        "Handeln" => R("Handeln", "Action"),
        "Hinweis" => R("Hinweis", "Note"),
        "Gesamt" => R("Gesamt", "Total"),
        "Nicht quantensicher" => R("Nicht quantensicher", "Not quantum-safe"),
        _ => name,
    };

    private void DgFindings_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DgFindings.SelectedItem is DataRowView r)
        {
            TxtDetail.Text = $"{r["Objekt"]} – {r["Prüfung"]}\n{R("Wert", "Value")}: {r["Wert"]}\n{R("Empfehlung", "Recommendation")}: {r["Empfehlung"]}\n{r["Details"]}";
        }
    }

    // ---------------- Dateien ----------------

    private void SetFileButtons()
    {
        var has = _files is not null;
        BtnOpenExcel.IsEnabled = has;
        BtnOpenHtml.IsEnabled = has;
        BtnOpenFolder.IsEnabled = has;
    }

    private static void Open(string path)
    {
        try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); }
        catch (Exception ex) { MessageBox.Show(L.T($"Konnte nicht geöffnet werden:\n{ex.Message}", $"Could not be opened:\n{ex.Message}"), "MVC PQC-Check"); }
    }

    private void BtnOpenExcel_Click(object sender, RoutedEventArgs e) { if (_files is not null) Open(_files.Excel); }
    private void BtnOpenHtml_Click(object sender, RoutedEventArgs e) { if (_files is not null) Open(_files.Html); }
    private void BtnOpenFolder_Click(object sender, RoutedEventArgs e) { if (_files is not null) Open(_files.Ordner); }

    private void BtnBrowse_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = L.T("Ausgabeordner für den Bericht wählen", "Choose the output folder for the report"), InitialDirectory = TxtOut.Text };
        if (dlg.ShowDialog(this) == true) TxtOut.Text = dlg.FolderName;
    }

    protected override void OnClosed(EventArgs e)
    {
        _cts?.Cancel();
        base.OnClosed(e);
    }
}
