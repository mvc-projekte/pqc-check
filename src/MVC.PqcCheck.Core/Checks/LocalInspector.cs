using System.Management;
using Microsoft.Win32;

namespace MVC.PqcCheck.Core.Checks;

internal static class LocalInspector
{
    private static string B => Bereich.Lokal;

    public static string BitLockerMethod(int? m) => m switch
    {
        0 => L.T("keine", "none"),
        1 => "AES-CBC 128 (Diffuser)",
        2 => "AES-CBC 256 (Diffuser)",
        3 => "AES-CBC 128",
        4 => "AES-CBC 256",
        5 => L.T("Hardware-Verschlüsselung", "Hardware encryption"),
        6 => "XTS-AES 128",
        7 => "XTS-AES 256",
        null => L.T("nicht festgelegt", "not specified"),
        _ => L.T($"Wert {m}", $"Value {m}"),
    };

    private static bool Is256(int? m) => m is 2 or 4 or 7;

    public static List<Finding> Run(Action<string> log)
    {
        var findings = new List<Finding>();
        var me = Environment.MachineName;
        log(L.T("Prüfe diesen Rechner (BitLocker, Kerberos-Richtlinie, SCHANNEL) ...", "Checking this computer (BitLocker, Kerberos policy, SCHANNEL) ..."));

        // BitLocker je Laufwerk (braucht Adminrechte)
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\CIMV2\Security\MicrosoftVolumeEncryption", "SELECT * FROM Win32_EncryptableVolume");
            foreach (ManagementObject vol in searcher.Get())
            {
                using (vol)
                {
                    var drive = vol["DriveLetter"] as string ?? "?";
                    var conv = vol.InvokeMethod("GetConversionStatus", null, null);
                    var status = Convert.ToInt32(conv?["ConversionStatus"] ?? 0);
                    if (status == 0)
                    {
                        findings.Add(new Finding(B, $"{me} {drive}", "BitLocker", L.T("nicht verschlüsselt", "not encrypted"), Rating.Hinweis,
                            Empfehlung: L.T("Laufwerk mit XTS-AES 256 verschlüsseln.", "Encrypt the drive with XTS-AES 256.")));
                        continue;
                    }
                    var em = vol.InvokeMethod("GetEncryptionMethod", null, null);
                    int? method = em?["EncryptionMethod"] is { } v ? Convert.ToInt32(v) : null;
                    var ok = Is256(method);
                    findings.Add(new Finding(B, $"{me} {drive}", L.T("BitLocker-Verschlüsselung", "BitLocker encryption"), BitLockerMethod(method),
                        ok ? Rating.OK : Rating.Hinweis, ok ? QuantumSafe.Ja : QuantumSafe.Nein,
                        ok ? "" : L.T("AES-128 ist heute sicher, gegen künftige Quantencomputer wird XTS-AES 256 empfohlen (neu verschlüsseln nötig).",
                            "AES-128 is secure today; XTS-AES 256 is recommended against future quantum computers (re-encryption required).")));
                }
            }
        }
        catch (Exception ex)
        {
            findings.Add(new Finding(B, me, "BitLocker", L.T("nicht lesbar (Programm als Administrator starten) – nicht geprüft", "not readable (run the program as administrator) – not checked"),
                Rating.NichtGeprueft, Details: ex.Message));
        }

        // BitLocker-Richtlinie
        var pol = ReadInt(@"SOFTWARE\Policies\Microsoft\FVE", "EncryptionMethodWithXtsOs");
        var polOk = Is256(pol);
        findings.Add(new Finding(B, me, L.T("BitLocker-Richtlinie Systemlaufwerk", "BitLocker policy for the system drive"),
            pol is null ? L.T("nicht per Richtlinie festgelegt (Standard XTS-AES 128)", "not specified by policy (default XTS-AES 128)") : BitLockerMethod(pol),
            polOk ? Rating.OK : Rating.Hinweis, polOk ? QuantumSafe.Ja : QuantumSafe.Nein,
            polOk ? "" : L.T("Per GPO bzw. Intune XTS-AES 256 festlegen (gilt für neu verschlüsselte Laufwerke).",
                "Specify XTS-AES 256 via GPO or Intune (applies to newly encrypted drives).")));

        // Kerberos-Richtlinie
        var kv = ReadInt(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters", "SupportedEncryptionTypes");
        var kr = KerberosInspector.EncRating(kv);
        findings.Add(new Finding(B, me, L.T("Kerberos-Richtlinie (GPO)", "Kerberos policy (GPO)"), KerberosInspector.EncTypes(kv), kr,
            Empfehlung: kr == Rating.OK ? "" : L.T("Per GPO nur AES128/AES256 zulassen.", "Allow only AES128/AES256 via GPO.")));

        // SCHANNEL Serverseite
        foreach (var p in new[] { "SSL 3.0", "TLS 1.0", "TLS 1.1" })
        {
            var enabled = ReadInt($@"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\{p}\Server", "Enabled");
            var off = enabled == 0;
            findings.Add(new Finding(B, me, L.T($"{p} (Serverseite)", $"{p} (server side)"),
                off ? L.T("deaktiviert", "disabled") : enabled is null ? L.T("nicht ausdrücklich deaktiviert", "not explicitly disabled") : L.T("aktiviert", "enabled"),
                off ? Rating.OK : Rating.Hinweis,
                Empfehlung: off ? "" : L.T($"{p} per GPO abschalten (auf neueren Windows-Versionen oft schon Standard) – {TlsInspector.ChangeNeustart}.",
                    $"Disable {p} via GPO (often already the default on newer Windows versions) – {TlsInspector.ChangeNeustart}.")));
        }

        return findings;
    }

    private static int? ReadInt(string subKey, string name)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(subKey);
            return key?.GetValue(name) is int i ? i : null;
        }
        catch
        {
            return null;
        }
    }
}
