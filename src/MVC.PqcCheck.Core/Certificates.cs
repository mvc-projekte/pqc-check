using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace MVC.PqcCheck.Core;

public sealed record CertInfo(
    string Subject,
    string Issuer,
    DateTime NotBefore,
    DateTime NotAfter,
    string Thumbprint,
    string KeyAlg,
    int? KeySize,
    string SigAlg)
{
    public bool SelfSigned => string.Equals(Subject, Issuer, StringComparison.OrdinalIgnoreCase);
    public QuantumSafe Quantensicher => KeyAlg.StartsWith("ML-DSA", StringComparison.OrdinalIgnoreCase) ? QuantumSafe.Ja : QuantumSafe.Nein;
    public string KeyText => Fmt.Key(KeyAlg, KeySize);
}

public static class CertAnalyzer
{
    private static readonly Dictionary<string, string> KeyOids = new()
    {
        ["1.2.840.113549.1.1.1"] = "RSA",
        ["1.2.840.10045.2.1"] = "ECC",
        ["2.16.840.1.101.3.4.3.17"] = "ML-DSA-44",
        ["2.16.840.1.101.3.4.3.18"] = "ML-DSA-65",
        ["2.16.840.1.101.3.4.3.19"] = "ML-DSA-87",
    };

    private static readonly Dictionary<string, string> SigOids = new()
    {
        ["1.2.840.113549.1.1.4"] = "md5RSA",
        ["1.2.840.113549.1.1.5"] = "sha1RSA",
        ["1.2.840.113549.1.1.10"] = "RSASSA-PSS",
        ["1.2.840.113549.1.1.11"] = "sha256RSA",
        ["1.2.840.113549.1.1.12"] = "sha384RSA",
        ["1.2.840.113549.1.1.13"] = "sha512RSA",
        ["1.2.840.10045.4.1"] = "sha1ECDSA",
        ["1.2.840.10045.4.3.2"] = "sha256ECDSA",
        ["1.2.840.10045.4.3.3"] = "sha384ECDSA",
        ["1.2.840.10045.4.3.4"] = "sha512ECDSA",
        ["2.16.840.1.101.3.4.3.17"] = "ML-DSA-44",
        ["2.16.840.1.101.3.4.3.18"] = "ML-DSA-65",
        ["2.16.840.1.101.3.4.3.19"] = "ML-DSA-87",
    };

    public static string KeyAlgFromOid(string? oid, string? friendly = null) =>
        oid is not null && KeyOids.TryGetValue(oid, out var n) ? n : $"{friendly} ({oid})".Trim();

    public static CertInfo Analyze(byte[] rawData)
    {
        using var cert = X509CertificateLoader.LoadCertificate(rawData);
        return Analyze(cert);
    }

    public static CertInfo Analyze(X509Certificate2 c)
    {
        var keyOid = c.PublicKey.Oid.Value;
        var keyAlg = KeyAlgFromOid(keyOid, c.PublicKey.Oid.FriendlyName);
        int? size = null;

        if (keyAlg == "RSA")
        {
            try { using var rsa = c.GetRSAPublicKey(); size = rsa?.KeySize; } catch (CryptographicException) { }
        }
        else if (keyAlg == "ECC")
        {
            try { using var ec = c.GetECDsaPublicKey(); size = ec?.KeySize; } catch (CryptographicException) { }
            if (size is null or 0)
            {
                var hex = Convert.ToHexString(c.PublicKey.EncodedParameters?.RawData ?? Array.Empty<byte>());
                size = hex switch
                {
                    "06082A8648CE3D030107" => 256,
                    "06052B81040022" => 384,
                    "06052B81040023" => 521,
                    _ => null,
                };
            }
        }

        var sigOid = c.SignatureAlgorithm.Value ?? "";
        var sigAlg = SigOids.TryGetValue(sigOid, out var s) ? s : $"{c.SignatureAlgorithm.FriendlyName} ({sigOid})".Trim();

        return new CertInfo(c.Subject, c.Issuer, c.NotBefore, c.NotAfter, c.Thumbprint, keyAlg, size, sigAlg);
    }
}

public sealed record KeyRating(Rating Bewertung, string Begruendung, string Empfehlung, QuantumSafe Quantensicher);

/// <summary>Bewertung von Schlüssel, Signatur und Laufzeit in leichter Sprache.</summary>
public static class KeyRater
{
    public static string PqcTipp => L.T("Mittelfristig auf quantensicheres Verfahren (ML-DSA) umstellen – Ziel 2030.",
        "Migrate to a quantum-safe algorithm (ML-DSA) in the medium term – target 2030.");

    public static KeyRating Evaluate(
        string keyAlg,
        int? keySize,
        string? sigAlg,
        DateTime? notAfter,
        bool isRoot = false,
        bool isCa = false,
        bool skipExpiry = false,
        DateTime? now = null)
    {
        var ratings = new List<Rating>();
        var reasons = new List<string>();
        var tips = new List<string>();
        var today = now ?? DateTime.Now;
        var pqc = keyAlg.StartsWith("ML-DSA", StringComparison.OrdinalIgnoreCase);

        if (!string.IsNullOrEmpty(sigAlg) && Regex.IsMatch(sigAlg, "md5|sha1", RegexOptions.IgnoreCase))
        {
            if (isRoot)
            {
                ratings.Add(Rating.Hinweis);
                reasons.Add(L.T($"Signatur mit {sigAlg} (bei Root-CA weniger kritisch)", $"Signature with {sigAlg} (less critical for a root CA)"));
                tips.Add(L.T("Bei der nächsten Erneuerung SHA-256 oder besser verwenden.", "Use SHA-256 or better at the next renewal."));
            }
            else
            {
                ratings.Add(Rating.Kritisch);
                reasons.Add(L.T($"Veraltete Signatur {sigAlg}", $"Outdated signature {sigAlg}"));
                tips.Add(L.T("Zertifikat mit SHA-256 oder besser neu ausstellen.", "Reissue the certificate with SHA-256 or better."));
            }
        }

        var size = keySize ?? 0;
        if (keyAlg == "RSA")
        {
            if (size is > 0 and < 2048)
            {
                ratings.Add(Rating.Kritisch);
                reasons.Add(L.T($"RSA-Schlüssel nur {size} Bit", $"RSA key only {size} bits"));
                tips.Add(L.T("Neu ausstellen mit mindestens 3072 Bit.", "Reissue with at least 3072 bits."));
            }
            else if (size is >= 2048 and < 3072)
            {
                ratings.Add(Rating.Hinweis);
                reasons.Add(L.T($"RSA {size} Bit – heute noch sicher, BSI empfiehlt mindestens 3000 Bit", $"RSA {size} bits – still secure today, BSI recommends at least 3000 bits"));
                tips.Add(L.T("Neue Zertifikate mit 3072 Bit ausstellen.", "Issue new certificates with 3072 bits."));
            }
            else if (size >= 3072)
            {
                ratings.Add(Rating.OK);
            }
            else
            {
                ratings.Add(Rating.Info);
                reasons.Add(L.T("Schlüssellänge unbekannt", "Key length unknown"));
            }
        }
        else if (keyAlg == "ECC")
        {
            if (size is > 0 and < 256)
            {
                ratings.Add(Rating.Kritisch);
                reasons.Add(L.T($"ECC-Schlüssel nur {size} Bit", $"ECC key only {size} bits"));
            }
            else
            {
                ratings.Add(Rating.OK);
            }
        }
        else if (pqc)
        {
            ratings.Add(Rating.OK);
        }
        else
        {
            ratings.Add(Rating.Info);
            reasons.Add(L.T($"Unbekanntes Verfahren: {keyAlg}", $"Unknown algorithm: {keyAlg}"));
        }

        if (!skipExpiry && notAfter is { } na)
        {
            var days = (int)Math.Floor((na - today).TotalDays);
            var warnDays = isCa ? 365 : 90;
            if (days < 0)
            {
                ratings.Add(Rating.Kritisch);
                reasons.Add(L.T("Zertifikat ist abgelaufen", "Certificate has expired"));
                tips.Add(L.T("Erneuern oder entfernen.", "Renew or remove."));
            }
            else if (days < warnDays)
            {
                ratings.Add(Rating.Handeln);
                reasons.Add(L.T($"Läuft in {days} Tagen ab", $"Expires in {days} days"));
                tips.Add(L.T("Erneuerung einplanen.", "Plan the renewal."));
            }
        }

        if (!pqc) tips.Add(PqcTipp);

        return new KeyRating(
            ratings.MaxRating(),
            string.Join("; ", reasons),
            string.Join(" ", tips.Distinct()),
            pqc ? QuantumSafe.Ja : QuantumSafe.Nein);
    }
}
