using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using MVC.PqcCheck.Core;

// Eigene P/Invokes nur aus System32 laden
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace MVC.PqcCheck.App;

/// <summary>
/// Schutz gegen DLL-Unterschieben (CWE-427): Der Standard-Suchpfad für DLLs wird beim Laden des Programms
/// auf System32 und ausdrücklich hinzugefügte Ordner beschränkt. Der Programmordner und der Arbeitsordner
/// werden damit nicht mehr nach DLLs durchsucht.
/// </summary>
internal static class DllHardening
{
    private const uint LoadLibrarySearchSystem32 = 0x00000800;
    private const uint LoadLibrarySearchUserDirs = 0x00000400;

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetDefaultDllDirectories(uint directoryFlags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetDllDirectoryW(string? pathName);

    public static bool Applied { get; private set; }

#pragma warning disable CA2255 // Absichtlich: muss vor jedem anderen Code laufen
    [ModuleInitializer]
    internal static void Apply()
    {
        // Arbeitsordner aus der Suche entfernen ("" = entfernen)
        SetDllDirectoryW("");
        Applied = SetDefaultDllDirectories(LoadLibrarySearchSystem32 | LoadLibrarySearchUserDirs);
    }
#pragma warning restore CA2255
}

/// <summary>Prüfungen beim Start: Signatur, fremde DLLs, unsicherer Programmordner.</summary>
internal static class StartupGuard
{
    public enum SignatureState { Signed, Unsigned, Invalid }

    /// <summary>Meldung in beiden Sprachen; der Text folgt der aktuellen Sprache (auch nach dem Umschalten in der Oberfläche).</summary>
    public sealed record Message(string De, string En)
    {
        public string Text => L.T(De, En);
    }

    public sealed record Result(bool Block, List<Message> ProblemMessages, List<Message> WarningMessages, SignatureState Signature, string Publisher)
    {
        /// <summary>Meldungen, die den Start verhindern – in der aktuellen Sprache.</summary>
        public List<string> Problems => ProblemMessages.Select(m => m.Text).ToList();

        /// <summary>Warnungen der Startprüfung – in der aktuellen Sprache.</summary>
        public List<string> Warnings => WarningMessages.Select(m => m.Text).ToList();

        public string SignatureText => Signature switch
        {
            SignatureState.Signed => L.T($"signiert: {Publisher}", $"signed: {Publisher}"),
            SignatureState.Unsigned => L.T("nicht signiert", "not signed"),
            _ => L.T("Signatur ungültig", "signature invalid"),
        };
    }

    /// <summary>Gruppen, die praktisch jeder Benutzer hat.</summary>
    private static readonly string[] LowPrivSids =
    [
        "S-1-1-0",      // Jeder
        "S-1-5-11",     // Authentifizierte Benutzer
        "S-1-5-32-545", // Benutzer
        "S-1-5-4",      // INTERAKTIV
    ];

    public static Result Check()
    {
        // Meldungen in beiden Sprachen festhalten, damit die Oberfläche sie beim Umschalten der Sprache neu anzeigen kann
        var problems = new List<Message>();
        var warnings = new List<Message>();
        var exe = Environment.ProcessPath ?? "";
        var dir = Path.GetDirectoryName(exe) ?? AppContext.BaseDirectory;

        // 1) Eigene Signatur
        var (state, publisher) = VerifySignature(exe);
        if (state == SignatureState.Invalid)
        {
            problems.Add(new Message(
                "Die Signatur dieser Programmdatei ist ungültig. Die Datei wurde möglicherweise verändert. Bitte das Programm neu herunterladen.",
                "The signature of this program file is invalid. The file may have been modified. Please download the program again."));
        }
        else if (state == SignatureState.Unsigned)
        {
            warnings.Add(new Message(
                "Diese Programmdatei ist nicht signiert. Nur Versionen aus vertrauenswürdiger Quelle verwenden.",
                "This program file is not signed. Only use versions from a trusted source."));
        }

        // 2) Fremde DLL-Dateien neben der EXE (die offizielle Version bringt keine mit)
        try
        {
            var dlls = Directory.GetFiles(dir, "*.dll").Select(Path.GetFileName).ToList();
            if (dlls.Count > 0)
            {
                var liste = string.Join(", ", dlls.Take(5));
                problems.Add(new Message(
                    $"Im Programmordner liegen fremde DLL-Dateien ({liste}). " +
                    "Aus Sicherheitsgründen startet das Programm nicht. Bitte in einen eigenen, leeren Ordner entpacken oder das MSI verwenden.",
                    $"Unknown DLL files are located in the program folder ({liste}). " +
                    "For security reasons the program does not start. Please extract it to a separate, empty folder or use the MSI."));
            }
        }
        catch (Exception ex)
        {
            warnings.Add(new Message(
                $"Programmordner konnte nicht geprüft werden: {ex.Message}",
                $"The program folder could not be checked: {ex.Message}"));
        }

        // 3) Als Administrator nur aus einem Ordner, in den normale Benutzer nicht schreiben dürfen
        if (IsElevated() && IsWritableByLowPrivileged(dir))
        {
            problems.Add(new Message(
                "Das Programm läuft als Administrator aus einem Ordner, in den normale Benutzer schreiben dürfen. " +
                "Dort könnten fremde Dateien untergeschoben werden. Bitte das MSI installieren oder in einen geschützten Ordner kopieren.",
                "The program is running as administrator from a folder that standard users can write to. " +
                "Unknown files could be planted there. Please install the MSI or copy the program to a protected folder."));
        }

        if (!DllHardening.Applied)
        {
            warnings.Add(new Message("Der DLL-Suchpfad konnte nicht eingeschränkt werden.", "The DLL search path could not be restricted."));
        }

        return new Result(problems.Count > 0, problems, warnings, state, publisher);
    }

    internal static bool IsElevated()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    internal static bool IsWritableByLowPrivileged(string directory)
    {
        try
        {
            var acl = new DirectoryInfo(directory).GetAccessControl(AccessControlSections.Access);
            const FileSystemRights write = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Write |
                                           FileSystemRights.Modify | FileSystemRights.FullControl | FileSystemRights.ChangePermissions |
                                           FileSystemRights.TakeOwnership;
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow) continue;
                if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
                if (!LowPrivSids.Contains(rule.IdentityReference.Value)) continue;
                if ((rule.FileSystemRights & write) != 0) return true;
            }
            return false;
        }
        catch
        {
            // Im Zweifel als unsicher behandeln
            return true;
        }
    }

    // ---------------- Authenticode (WinVerifyTrust) ----------------

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private const int TrustENoSignature = unchecked((int)0x800B0100);
    private const int TrustESubjectFormUnknown = unchecked((int)0x800B0003);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WintrustFileInfo
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WintrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WintrustData data);

    internal static (SignatureState State, string Publisher) VerifySignature(string file)
    {
        if (string.IsNullOrEmpty(file) || !File.Exists(file)) return (SignatureState.Unsigned, "");

        var fileInfo = new WintrustFileInfo
        {
            cbStruct = (uint)Marshal.SizeOf<WintrustFileInfo>(),
            pcwszFilePath = file,
        };
        var pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WintrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(fileInfo, pFile, false);
            var data = new WintrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WintrustData>(),
                dwUIChoice = 2,            // WTD_UI_NONE
                fdwRevocationChecks = 0,   // WTD_REVOKE_NONE
                dwUnionChoice = 1,         // WTD_CHOICE_FILE
                pFile = pFile,
                dwStateAction = 1,         // WTD_STATEACTION_VERIFY
                dwProvFlags = 0x1000,      // WTD_CACHE_ONLY_URL_RETRIEVAL (kein Netzwerkzugriff)
            };
            var action = GenericVerifyV2;
            var rc = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            data.dwStateAction = 2;        // WTD_STATEACTION_CLOSE
            WinVerifyTrust(IntPtr.Zero, ref action, ref data);

            if (rc == 0) return (SignatureState.Signed, Publisher(file));
            if (rc is TrustENoSignature or TrustESubjectFormUnknown) return (SignatureState.Unsigned, "");
            return (SignatureState.Invalid, "");
        }
        finally
        {
            Marshal.DestroyStructure<WintrustFileInfo>(pFile);
            Marshal.FreeHGlobal(pFile);
        }
    }

    private static string Publisher(string file)
    {
        try
        {
#pragma warning disable SYSLIB0057
            using var cert = System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(file);
#pragma warning restore SYSLIB0057
            var m = System.Text.RegularExpressions.Regex.Match(cert.Subject, @"CN=""?([^,""]+)");
            return m.Success ? m.Groups[1].Value : cert.Subject;
        }
        catch
        {
            return "";
        }
    }
}
