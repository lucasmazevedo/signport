// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core.Tests;

/// <summary>Synthetic installations that sign authorizations built from the Protocol's valid vector.</summary>
internal sealed class Installation : IDisposable
{
    private readonly ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public Installation(string name, string kid, string instanceId, string? issuer = null)
    {
        Issuer = issuer ?? $"https://{name}.example.invalid";
        InstanceId = instanceId;
        ECPoint point = key.ExportParameters(includePrivateParameters: false).Q;
        Jwk = new PublicJwk(kid, Base64Url.EncodeToString(point.X), Base64Url.EncodeToString(point.Y));
    }

    public string Issuer { get; }

    public string InstanceId { get; }

    public PublicJwk Jwk { get; }

    /// <summary>The record as the store would hold it: the pin of its key is a fixed function of the installation and the key id.</summary>
    public TrustedInstance Record => new TrustedInstance(InstanceId, Issuer, [Jwk]) { PinIds = TestIdentity.Pins(InstanceId, [Jwk]) };

    public TrustSnapshot Trust => new TrustSnapshot([Record]).Identified();

    public void Dispose() => key.Dispose();

    public string Sign(JsonNode claims, string? kid = null)
    {
        string header = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(
            $$"""{"alg":"ES256","typ":"signport-local-authz+jwt","kid":"{{kid ?? Jwk.Kid}}"}"""));
        string input = $"{header}.{Base64Url.EncodeToString(Encoding.UTF8.GetBytes(claims.ToJsonString()))}";
        byte[] signature = key.SignData(
            Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return $"{input}.{Base64Url.EncodeToString(signature)}";
    }

    /// <summary>A selection authorization (ADR-0022) signed by this installation: its own type, and the header may be overridden.</summary>
    public string SignSelection(JsonNode claims, string? kid = null, string typ = "signport-local-selection+jwt")
    {
        string header = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(
            $$"""{"alg":"ES256","typ":"{{typ}}","kid":"{{kid ?? Jwk.Kid}}"}"""));
        string input = $"{header}.{Base64Url.EncodeToString(Encoding.UTF8.GetBytes(claims.ToJsonString()))}";
        byte[] signature = key.SignData(
            Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return $"{input}.{Base64Url.EncodeToString(signature)}";
    }

    /// <summary>The claims of a selection authorization of this installation, valid at <see cref="Vectors.Now"/> (120 seconds of life).</summary>
    public JsonNode SelectionClaims()
    {
        JsonNode claims = JsonNode.Parse(Vectors.Fixture("authorization", "selection-claims.cases.json"))!["valid"]![0]!["data"]!.DeepClone();
        claims["iss"] = Issuer;
        claims["origin"] = Issuer;
        claims["instance_id"] = InstanceId;
        claims["iat"] = Vectors.Now - 30;
        claims["nbf"] = Vectors.Now - 30;
        claims["exp"] = Vectors.Now + 90;
        return claims;
    }

    /// <summary>Claims of this installation, valid at <see cref="Vectors.Now"/> for the given certificate.</summary>
    public JsonNode Claims(string certificateSha256)
    {
        JsonNode claims = Vectors.ValidClaims();
        claims["iss"] = Issuer;
        claims["origin"] = Issuer;
        claims["instance_id"] = InstanceId;
        claims["certificate_sha256"] = certificateSha256;
        claims["consent"]!["instance"]!["instance_id"] = InstanceId;
        claims["consent"]!["instance"]!["origin"] = Issuer;
        claims["consent"]!["certificate"]!["certificate_sha256"] = certificateSha256;
        Rehash(claims);
        return claims;
    }

    public static void Rehash(JsonNode claims)
    {
        using JsonDocument consent = JsonDocument.Parse(claims["consent"]!.ToJsonString());
        claims["consent_manifest_sha256"] = AuthorizationVerifier.ConsentHash(consent.RootElement);
    }

    public SignHashCommand Command(JsonNode claims, string? jws = null) => new(
        (string)claims["attempt_id"]!,
        (string)claims["origin"]!,
        (string)claims["signed_attributes_digest_b64"]!,
        (string)claims["digest_algorithm"]!,
        (string)claims["signature_algorithm"]!,
        (string)claims["certificate_sha256"]!,
        jws ?? Sign(claims));
}

internal static class Vectors
{
    public const long Now = 1_795_780_830;

    public static string Fixture(params string[] parts) =>
        File.ReadAllText(Path.Combine([TestData.RepositoryRoot, "packages", "protocol", "fixtures", "v1", .. parts]));

    public static JsonNode Load(string file) => JsonNode.Parse(Fixture("crypto", file))!;

    public static JsonNode ValidClaims()
    {
        string jws = (string)Load("authorization-jws.vectors.json")["cases"]![0]!["jws"]!;
        return JsonNode.Parse(Base64Url.DecodeFromChars(jws.Split('.')[1]))!;
    }

    public static PublicJwk Jwk(JsonNode jwk) => new((string)jwk["kid"]!, (string)jwk["x"]!, (string)jwk["y"]!);

    /// <summary>Every case of a vector file, as the host would receive it.</summary>
    public static IEnumerable<(string Name, SignHashCommand Command, TrustSnapshot Trust, long Now, VerificationPolicy Policy, string Expect, string? Detail)>
        Cases(string file)
    {
        JsonNode vectors = Load(file);
        JsonNode trust = vectors["trust"]!;
        var snapshot = new TrustSnapshot([new TrustedInstance(
            (string)trust["instance_id"]!,
            (string)trust["issuer"]!,
            [.. trust["jwks"]!["keys"]!.AsArray().Select(k => Jwk(k!))])]);
        var policy = new VerificationPolicy((long)trust["max_ttl_seconds"]!, (long)trust["clock_skew_seconds"]!);
        foreach (JsonNode? entry in vectors["cases"]!.AsArray())
        {
            JsonNode command = vectors["command"]!.DeepClone();
            foreach (var (member, value) in entry!["command_override"]?.AsObject() ?? [])
            {
                command[member] = value!.DeepClone();
            }

            var signHash = new SignHashCommand(
                (string)command["attemptId"]!,
                (string)(entry["sender_origin"] ?? vectors["sender_origin"])!,
                (string)command["signedAttributesDigestB64"]!,
                (string)command["digestAlgorithm"]!,
                (string)command["signatureAlgorithm"]!,
                (string)command["certificateSha256"]!,
                (string)entry["jws"]!);
            yield return ((string)entry["name"]!, signHash, snapshot, (long)entry["verify_at"]!, policy,
                (string)entry["expect"]!, (string?)entry["expect_detail"]);
        }
    }
}
