using System.Management;
using Microsoft.Win32;

namespace MVC.PqcCheck.Core.Checks;

internal static class LocalInspector
{
    private const string B = Bereich.Lokal;

    public static string BitLockerMethod(int? m) => m switch
    {
        0 => "keine",
        1 => "AES-CBC 128 (Diffuser)",
        2 => "AES-CBC 256 (Diffuser)",
        3 => "AES-CBC 128",
        4 => "AES-CBC 256",
        5 => "Hardware-Verschlüsselung",
        6 => "XTS-AES 128",
        7 => "XTS-AES 256",
        null => "nicht festgelegt",
        _ => $"Wert {m}",
    };

    private static bool Is256(int? m) => m is 2 or 4 or 7;

    public static List<Finding> Run(Action<string> log)
    {
        var findings = new List<Finding>();
        var me = Environment.MachineName;
        log("Prüfe diesen Rechner (BitLocker, Kerberos-Richtlinie, SCHANNEL) ...");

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
                        findings.Add(new Finding(B, $"{me} {drive}", "BitLocker", "nicht verschlüsselt", Rating.Hinweis,
                            Empfehlung: "Laufwerk mit XTS-AES 256 verschlüsseln."));
                        continue;
                    }
                    var em = vol.InvokeMethod("GetEncryptionMethod", null, null);
                    int? method = em?["EncryptionMethod"] is { } v ? Convert.ToInt32(v) : null;
                    var ok = Is256(method);
                    findings.Add(new Finding(B, $"{me} {drive}", "BitLocker-Verschlüsselung", BitLockerMethod(method),
                        ok ? Rating.OK : Rating.Hinweis, ok ? QuantumSafe.Ja : QuantumSafe.Nein,
                        ok ? "" : "AES-128 ist heute sicher, gegen künftige Quantencomputer wird XTS-AES 256 empfohlen (neu verschlüsseln nötig)."));
                }
            }
        }
        catch (Exception ex)
        {
            findings.Add(new Finding(B, me, "BitLocker", "nicht lesbar (Programm als Administrator starten) – nicht geprüft", Rating.NichtGeprueft, Details: ex.Message));
        }

        // BitLocker-Richtlinie
        var pol = ReadInt(@"SOFTWARE\Policies\Microsoft\FVE", "EncryptionMethodWithXtsOs");
        var polOk = Is256(pol);
        findings.Add(new Finding(B, me, "BitLocker-Richtlinie Systemlaufwerk",
            pol is null ? "nicht per Richtlinie festgelegt (Standard XTS-AES 128)" : BitLockerMethod(pol),
            polOk ? Rating.OK : Rating.Hinweis, polOk ? QuantumSafe.Ja : QuantumSafe.Nein,
            polOk ? "" : "Per GPO bzw. Intune XTS-AES 256 festlegen (gilt für neu verschlüsselte Laufwerke)."));

        // Kerberos-Richtlinie
        var kv = ReadInt(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters", "SupportedEncryptionTypes");
        var kr = KerberosInspector.EncRating(kv);
        findings.Add(new Finding(B, me, "Kerberos-Richtlinie (GPO)", KerberosInspector.EncTypes(kv), kr,
            Empfehlung: kr == Rating.OK ? "" : "Per GPO nur AES128/AES256 zulassen."));

        // SCHANNEL Serverseite
        foreach (var p in new[] { "SSL 3.0", "TLS 1.0", "TLS 1.1" })
        {
            var enabled = ReadInt($@"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\{p}\Server", "Enabled");
            var off = enabled == 0;
            findings.Add(new Finding(B, me, $"{p} (Serverseite)",
                off ? "deaktiviert" : enabled is null ? "nicht ausdrücklich deaktiviert" : "aktiviert",
                off ? Rating.OK : Rating.Hinweis,
                Empfehlung: off ? "" : $"{p} per GPO abschalten (auf neueren Windows-Versionen oft schon Standard) – {TlsInspector.ChangeNeustart}."));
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
