using System.Windows;
using MVC.PqcCheck.Core;

namespace MVC.PqcCheck.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Sprache vor der Startprüfung festlegen, damit schon deren Meldungen und die Hilfe passen
        var nurSprache = ApplyLanguageArgument(e.Args);
        var guard = StartupGuard.Check();

        // Mit Parametern: ohne Oberfläche (für Server ohne Desktop); nur --sprache allein startet die Oberfläche in dieser Sprache
        if (e.Args.Length > 0 && !nurSprache)
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            var code = Headless.Run(e.Args, guard);
            Shutdown(code);
            return;
        }

        if (guard.Block)
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            MessageBox.Show(L.T("MVC PQC-Check startet aus Sicherheitsgründen nicht:", "MVC PQC-Check does not start for security reasons:")
                            + "\n\n" + string.Join("\n\n", guard.Problems),
                L.T("MVC PQC-Check – Sicherheitsprüfung", "MVC PQC-Check – security check"), MessageBoxButton.OK, MessageBoxImage.Stop);
            Shutdown(2);
            return;
        }

        DispatcherUnhandledException += (_, ex) =>
        {
            MessageBox.Show(L.T($"Unerwarteter Fehler:\n\n{ex.Exception.Message}", $"Unexpected error:\n\n{ex.Exception.Message}"),
                "MVC PQC-Check", MessageBoxButton.OK, MessageBoxImage.Error);
            ex.Handled = true;
        };

        var win = new MainWindow(guard);
        MainWindow = win;
        win.Show();
    }

    /// <summary>
    /// Sucht <c>--sprache &lt;de|en&gt;</c> bzw. <c>--language &lt;de|en&gt;</c> (auch mit „/“ oder „-“, Groß/klein egal)
    /// und setzt bei gültigem Wert die Programmsprache. Ohne Parameter gilt die Systemsprache.
    /// Ein ungültiger oder fehlender Wert wird hier übergangen; die Kommandozeile meldet ihn dann selbst.
    /// </summary>
    /// <returns>true, wenn die Parameter nur aus einer gültigen Sprachangabe bestehen.</returns>
    internal static bool ApplyLanguageArgument(string[] args)
    {
        var gefunden = false;
        for (var i = 0; i < args.Length; i++)
        {
            var a = args[i].ToLowerInvariant().TrimStart('-', '/');
            if (a is not ("sprache" or "language") || i + 1 >= args.Length) continue;
            if (L.Parse(args[i + 1]) is { } sprache)
            {
                L.SetDefault(sprache);
                gefunden = true;
            }
            i++;
        }
        return gefunden && args.Length == 2;
    }
}
