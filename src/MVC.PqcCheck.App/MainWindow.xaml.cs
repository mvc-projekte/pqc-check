using System.Data;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using MVC.PqcCheck.Core;
using MVC.PqcCheck.Core.Export;

namespace MVC.PqcCheck.App;

public partial class MainWindow : Window
{
    private ReportFiles? _files;
    private DataView? _view;
    private CancellationTokenSource? _cts;
    private bool _loadingProfile;

    internal MainWindow(StartupGuard.Result guard)
    {
        InitializeComponent();
        TxtVersion.Text = $"Version {AppInfo.Version} · {guard.SignatureText}";
        if (guard.Warnings.Count > 0)
        {
            _startWarnings = string.Join("  ", guard.Warnings);
            TxtWarn.Text = _startWarnings;
            WarnBanner.Visibility = Visibility.Visible;
        }
        TxtOut.Text = Headless.DefaultOutput;
        foreach (var b in new[] { "Alle", "Nicht geprüft", "Kritisch", "Handeln", "Hinweis", "OK", "Info" }) CmbBewertung.Items.Add(b);
        CmbBewertung.SelectedIndex = 0;
        LoadProfiles(null);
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
            MessageBox.Show($"Profil konnte nicht gelesen werden:\n{ex.Message}", "MVC PQC-Check", MessageBoxButton.OK, MessageBoxImage.Warning);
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

    private readonly string _startWarnings = "";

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
            MessageBox.Show("Bitte zuerst den Kundennamen eintragen.", "MVC PQC-Check", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var path = ProfileStore.Save(p);
        LoadProfiles(path);
        TxtStatus.Text = $"Profil gespeichert: {path}";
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
        PrgRun.Visibility = busy ? Visibility.Visible : Visibility.Hidden;
    }

    private async void BtnStart_Click(object sender, RoutedEventArgs e)
    {
        var areas = SelectedAreas();
        if (areas == CheckAreas.None)
        {
            MessageBox.Show("Bitte mindestens eine Prüfung auswählen.", "MVC PQC-Check", MessageBoxButton.OK, MessageBoxImage.Information);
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
            TxtStatus.Text = $"Fertig. Bericht gespeichert in {files.Ordner}";
        }
        catch (OperationCanceledException)
        {
            AddLog("Abgebrochen.");
            TxtStatus.Text = "Prüfung abgebrochen.";
        }
        catch (Exception ex)
        {
            AddLog($"FEHLER: {ex.Message}");
            MessageBox.Show($"Die Prüfung wurde mit einem Fehler beendet:\n\n{ex.Message}", "MVC PQC-Check", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _cts.Dispose();
            _cts = null;
            SetBusy(false);
            SetFileButtons();
        }
    }

    /// <summary>Unvollständige Prüfung und ungeschützter Berichtsordner gut sichtbar melden.</summary>
    private void ShowRunWarnings(CheckResult result, ReportFiles files)
    {
        var parts = new List<string>();
        if (!result.Vollstaendig) parts.Add($"{result.Gesamturteil}. Fehlende Befunde bedeuten in diesen Bereichen nicht „in Ordnung“.");
        if (files.Warnung.Length > 0) parts.Add(files.Warnung);
        if (parts.Count == 0) return;
        // Warnungen der Startprüfung (z. B. Signatur) bleiben stehen
        if (_startWarnings.Length > 0) parts.Insert(0, _startWarnings);
        TxtWarn.Text = string.Join("  ", parts);
        WarnBanner.Visibility = Visibility.Visible;
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        _cts?.Cancel();
        TxtStatus.Text = "Breche nach dem aktuellen Schritt ab ...";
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
            AddLog($"Demodaten angezeigt, Bericht: {_files.Ordner}");
            TxtStatus.Text = "Demodaten (erfundene Beispielwerte) angezeigt.";
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Demo fehlgeschlagen:\n{ex.Message}", "MVC PQC-Check", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void AddLog(string line)
    {
        TxtLog.AppendText(line + Environment.NewLine);
        TxtLog.ScrollToEnd();
        TxtStatus.Text = line;
    }

    // ---------------- Ergebnis ----------------

    private void ShowResult(CheckResult result)
    {
        var dt = new DataTable();
        foreach (var c in new[] { "Bewertung", "Bereich", "Objekt", "Prüfung", "Wert", "Quantensicher", "Empfehlung", "Details" }) dt.Columns.Add(c, typeof(string));
        dt.Columns.Add("Rang", typeof(int));
        dt.Columns.Add("Reihe", typeof(int));
        var n = 0;
        foreach (var f in result.Findings)
        {
            dt.Rows.Add(f.Bewertung.Text(), f.Bereich, f.Objekt, f.Pruefung, f.Wert, f.Quantensicher.Text(), f.Empfehlung, f.Details, (int)f.Bewertung, n++);
        }
        _view = new DataView(dt) { Sort = "Rang DESC, Reihe ASC" };
        DgFindings.ItemsSource = _view;
        ApplyFilter();

        TKritisch.Text = result.Count(Rating.Kritisch).ToString();
        THandeln.Text = result.Count(Rating.Handeln).ToString();
        THinweis.Text = result.Count(Rating.Hinweis).ToString();
        TOk.Text = result.Count(Rating.OK).ToString();
        TQuantum.Text = result.CountNotQuantumSafe().ToString();

        var sum = new DataTable();
        sum.Columns.Add("Bereich", typeof(string));
        foreach (var c in new[] { "Nicht geprüft", "Kritisch", "Handeln", "Hinweis", "OK", "Info", "Gesamt", "Nicht quantensicher" }) sum.Columns.Add(c, typeof(int));
        foreach (var b in Bereich.Reihenfolge)
        {
            var g = result.Findings.Where(f => f.Bereich == b).ToList();
            if (g.Count == 0) continue;
            sum.Rows.Add(b, g.Count(f => f.Bewertung == Rating.NichtGeprueft),
                g.Count(f => f.Bewertung == Rating.Kritisch), g.Count(f => f.Bewertung == Rating.Handeln), g.Count(f => f.Bewertung == Rating.Hinweis),
                g.Count(f => f.Bewertung == Rating.OK), g.Count(f => f.Bewertung == Rating.Info), g.Count, g.Count(f => f.Quantensicher == QuantumSafe.Nein));
        }
        DgSummary.ItemsSource = sum.DefaultView;
        TabMain.SelectedIndex = 0;
    }

    private void Filter_Changed(object sender, RoutedEventArgs e) => ApplyFilter();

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
        if (CmbBewertung.SelectedItem is string sel && sel != "Alle") parts.Add($"Bewertung = '{sel}'");
        _view.RowFilter = string.Join(" AND ", parts);
        TxtStatus.Text = $"{_view.Count} von {_view.Table?.Rows.Count ?? 0} Befunden angezeigt";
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
                break;
            case "Wert" or "Empfehlung":
                e.Column.Width = new DataGridLength(320);
                break;
            case "Objekt" or "Prüfung":
                e.Column.Width = new DataGridLength(220);
                break;
        }
    }

    private void DgFindings_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DgFindings.SelectedItem is DataRowView r)
        {
            TxtDetail.Text = $"{r["Objekt"]} – {r["Prüfung"]}\nWert: {r["Wert"]}\nEmpfehlung: {r["Empfehlung"]}\n{r["Details"]}";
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
        catch (Exception ex) { MessageBox.Show($"Konnte nicht geöffnet werden:\n{ex.Message}", "MVC PQC-Check"); }
    }

    private void BtnOpenExcel_Click(object sender, RoutedEventArgs e) { if (_files is not null) Open(_files.Excel); }
    private void BtnOpenHtml_Click(object sender, RoutedEventArgs e) { if (_files is not null) Open(_files.Html); }
    private void BtnOpenFolder_Click(object sender, RoutedEventArgs e) { if (_files is not null) Open(_files.Ordner); }

    private void BtnBrowse_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "Ausgabeordner für den Bericht wählen", InitialDirectory = TxtOut.Text };
        if (dlg.ShowDialog(this) == true) TxtOut.Text = dlg.FolderName;
    }

    protected override void OnClosed(EventArgs e)
    {
        _cts?.Cancel();
        base.OnClosed(e);
    }
}
