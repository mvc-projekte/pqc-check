using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace MVC.PqcCheck.Core.Export;

/// <summary>
/// Schreibt die gefundenen Krypto-Bestandteile als CBOM im Standard CycloneDX 1.6,
/// damit sie mit anderen Werkzeugen (z. B. CBOMkit) weiterverarbeitet werden können.
/// </summary>
public static class CbomExporter
{
    private static readonly Dictionary<string, string> AlgOids = new()
    {
        ["RSA"] = "1.2.840.113549.1.1.1",
        ["ECC"] = "1.2.840.10045.2.1",
        ["ML-DSA-44"] = "2.16.840.1.101.3.4.3.17",
        ["ML-DSA-65"] = "2.16.840.1.101.3.4.3.18",
        ["ML-DSA-87"] = "2.16.840.1.101.3.4.3.19",
    };

    /// <summary>NIST-Sicherheitskategorie gegen Quantencomputer (0 = keine).</summary>
    internal static int QuantumLevel(string alg) => alg.ToUpperInvariant() switch
    {
        "ML-DSA-44" => 2,
        "ML-DSA-65" => 3,
        "ML-DSA-87" => 5,
        "ML-KEM" or "ML-KEM-768" => 3,
        "ML-KEM-512" => 1,
        "ML-KEM-1024" => 5,
        "ML-DSA" => 2,
        "SLH-DSA" => 1,
        "AES" or "SHA256" or "SHA3-256" => 1,
        _ => 0,
    };

    internal static string Primitive(string alg) => alg.ToUpperInvariant() switch
    {
        var a when a.StartsWith("ML-KEM") => "kem",
        var a when a.StartsWith("ML-DSA") || a.StartsWith("SLH-DSA") || a.StartsWith("ECDSA") => "signature",
        var a when a.StartsWith("ECDH") => "key-agree",
        "AES" => "block-cipher",
        var a when a.StartsWith("SHA") => "hash",
        "RSA" => "pke",
        "ECC" => "pke",
        _ => "other",
    };

    private static string QsWert(QuantumSafe q) => q switch
    {
        QuantumSafe.Ja => "Ja",
        QuantumSafe.Nein => "Nein",
        _ => "-",
    };

    private static string Iso(DateTime? d) => d is null ? "" : d.Value.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ");

    public static string Render(CheckResult result)
    {
        // Lesbare Texte (Fundstellen, Name der Inventur) in der Sprache der Befunde
        using var _ = L.Use(result.Meta.Sprache);
        var components = new JsonArray();
        var algRefs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var keyRefs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        string AlgRef(string alg, int? size, string kind = "")
        {
            var name = size is > 0 && !alg.StartsWith("ML-", StringComparison.OrdinalIgnoreCase) ? $"{alg}-{size}" : alg;
            if (algRefs.TryGetValue(name, out var r)) return r;
            r = $"crypto/algorithm/{name}".ToLowerInvariant();
            algRefs[name] = r;
            var algProps = new JsonObject
            {
                ["primitive"] = kind.Length > 0 ? kind : Primitive(alg),
                ["nistQuantumSecurityLevel"] = QuantumLevel(alg),
            };
            if (size is > 0) algProps["parameterSetIdentifier"] = size.Value.ToString();
            var crypto = new JsonObject { ["assetType"] = "algorithm", ["algorithmProperties"] = algProps };
            if (AlgOids.TryGetValue(alg, out var oid)) crypto["oid"] = oid;
            components.Add(new JsonObject
            {
                ["type"] = "cryptographic-asset",
                ["bom-ref"] = r,
                ["name"] = name,
                ["cryptoProperties"] = crypto,
            });
            return r;
        }

        string KeyRef(string alg, int? size)
        {
            var name = size is > 0 ? $"{alg}-{size} public key" : $"{alg} public key";
            if (keyRefs.TryGetValue(name, out var r)) return r;
            var alg_ = AlgRef(alg, size);
            r = $"crypto/key/{name.Replace(' ', '-')}".ToLowerInvariant();
            keyRefs[name] = r;
            var rel = new JsonObject { ["type"] = "public-key", ["algorithmRef"] = alg_ };
            if (size is > 0) rel["size"] = size.Value;
            components.Add(new JsonObject
            {
                ["type"] = "cryptographic-asset",
                ["bom-ref"] = r,
                ["name"] = name,
                ["cryptoProperties"] = new JsonObject { ["assetType"] = "related-crypto-material", ["relatedCryptoMaterialProperties"] = rel },
            });
            return r;
        }

        JsonObject Evidence(CryptoAsset a) => new()
        {
            ["occurrences"] = new JsonArray(new JsonObject { ["location"] = a.Location }),
        };

        JsonArray Props(CryptoAsset a)
        {
            // Wert maschinenlesbar und in beiden Sprachen gleich (wie bisher „Ja“/„Nein“/„-“)
            var p = new JsonArray(new JsonObject { ["name"] = "mvc:quantensicher", ["value"] = QsWert(a.Quantensicher) });
            if (a.Count > 1) p.Add(new JsonObject { ["name"] = "mvc:anzahl", ["value"] = a.Count.ToString() });
            return p;
        }

        var n = 0;
        foreach (var a in result.Assets)
        {
            n++;
            switch (a.Kind)
            {
                case "certificate":
                {
                    var cert = new JsonObject
                    {
                        ["subjectName"] = a.Subject ?? "",
                        ["issuerName"] = a.Issuer ?? "",
                        ["notValidBefore"] = Iso(a.NotBefore),
                        ["notValidAfter"] = Iso(a.NotAfter),
                        ["certificateFormat"] = "X.509",
                    };
                    if (!string.IsNullOrEmpty(a.SigAlg)) cert["signatureAlgorithmRef"] = AlgRef(a.SigAlg!, null, "signature");
                    if (!string.IsNullOrEmpty(a.KeyAlg)) cert["subjectPublicKeyRef"] = KeyRef(a.KeyAlg!, a.KeySize);
                    components.Add(new JsonObject
                    {
                        ["type"] = "cryptographic-asset",
                        ["bom-ref"] = $"crypto/certificate/{n}",
                        ["name"] = a.Name,
                        ["cryptoProperties"] = new JsonObject { ["assetType"] = "certificate", ["certificateProperties"] = cert },
                        ["evidence"] = Evidence(a),
                        ["properties"] = Props(a),
                    });
                    break;
                }
                case "protocol":
                {
                    var proto = new JsonObject { ["type"] = "tls" };
                    var ver = (a.ProtocolVersion ?? "").Replace("TLS", "", StringComparison.OrdinalIgnoreCase).Trim();
                    if (ver.Length > 0) proto["version"] = ver;
                    if (!string.IsNullOrEmpty(a.CipherSuite))
                        proto["cipherSuites"] = new JsonArray(a.CipherSuite!.Split(',').Select(s => (JsonNode)new JsonObject { ["name"] = s.Trim() }).ToArray());
                    components.Add(new JsonObject
                    {
                        ["type"] = "cryptographic-asset",
                        ["bom-ref"] = $"crypto/protocol/{n}",
                        ["name"] = a.Name,
                        ["cryptoProperties"] = new JsonObject { ["assetType"] = "protocol", ["protocolProperties"] = proto },
                        ["evidence"] = Evidence(a),
                        ["properties"] = Props(a),
                    });
                    break;
                }
                default:
                {
                    // Verfahren (z. B. aus Vorlagen oder ausgestellten Zertifikaten): Fundstelle am Verfahren vermerken
                    if (string.IsNullOrEmpty(a.KeyAlg)) break;
                    var r = AlgRef(a.KeyAlg!, a.KeySize);
                    var comp = components.OfType<JsonObject>().First(c => (string?)c["bom-ref"] == r);
                    if (comp["evidence"] is not JsonObject ev)
                    {
                        ev = new JsonObject { ["occurrences"] = new JsonArray() };
                        comp["evidence"] = ev;
                    }
                    ((JsonArray)ev["occurrences"]!).Add(new JsonObject
                    {
                        ["location"] = a.Count > 1 ? L.T($"{a.Location}: {a.Name} ({a.Count} Stück)", $"{a.Location}: {a.Name} ({a.Count} certificates)") : $"{a.Location}: {a.Name}",
                    });
                    break;
                }
            }
        }

        var bom = new JsonObject
        {
            ["bomFormat"] = "CycloneDX",
            ["specVersion"] = "1.6",
            ["serialNumber"] = $"urn:uuid:{Guid.NewGuid()}",
            ["version"] = 1,
            ["metadata"] = new JsonObject
            {
                ["timestamp"] = Iso(result.Meta.Datum),
                ["tools"] = new JsonObject
                {
                    ["components"] = new JsonArray(new JsonObject
                    {
                        ["type"] = "application",
                        ["name"] = "MVC PQC-Check",
                        ["version"] = result.Meta.Version,
                        ["publisher"] = "MVC Computertechnik",
                    }),
                },
                ["component"] = new JsonObject
                {
                    ["type"] = "data",
                    ["bom-ref"] = "inventory",
                    ["name"] = L.T($"Kryptografie-Inventur {result.Meta.Kunde}", $"Cryptography inventory {result.Meta.Kunde}"),
                },
            },
            ["components"] = components,
        };
        return bom.ToJsonString(new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
    }

    public static void Write(CheckResult result, string path) =>
        File.WriteAllText(path, Render(result), new UTF8Encoding(false));
}
