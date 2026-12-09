using System.Windows;

namespace MVC.PqcCheck.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        var guard = StartupGuard.Check();

        // Mit Parametern: ohne Oberfläche (für Server ohne Desktop)
        if (e.Args.Length > 0)
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            var code = Headless.Run(e.Args, guard);
            Shutdown(code);
            return;
        }

        if (guard.Block)
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            MessageBox.Show("MVC PQC-Check startet aus Sicherheitsgründen nicht:\n\n" + string.Join("\n\n", guard.Problems),
                "MVC PQC-Check – Sicherheitsprüfung", MessageBoxButton.OK, MessageBoxImage.Stop);
            Shutdown(2);
            return;
        }

        DispatcherUnhandledException += (_, ex) =>
        {
            MessageBox.Show($"Unerwarteter Fehler:\n\n{ex.Exception.Message}", "MVC PQC-Check", MessageBoxButton.OK, MessageBoxImage.Error);
            ex.Handled = true;
        };

        var win = new MainWindow(guard);
        MainWindow = win;
        win.Show();
    }
}
