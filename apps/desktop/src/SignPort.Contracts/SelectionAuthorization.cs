// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using static SignPort.Contracts.Shape;

namespace SignPort.Contracts;

/// <summary>
/// The claims of authorization/selection-claims.schema.json (ADR-0022): the Hub's authorization of ONE signing selection.
/// It binds a request, never a certificate: it carries no certificate hash, digest, attempt, preparation, tenant or user.
/// </summary>
public sealed record SelectionClaims(
    string Issuer,
    long IssuedAt,
    long NotBefore,
    long Expires,
    string Jti,
    string InstanceId,
    string TransactionId,
    string DocumentId,
    string VersionId,
    string Origin,
    IReadOnlyList<string> DigestAlgorithms,
    IReadOnlyList<string> SignatureAlgorithms,
    string DocumentTitle,
    string Locale)
{
    /// <summary>The title may name a person: nothing of the claims appears in text form.</summary>
    public override string ToString() => nameof(SelectionClaims);
}

/// <summary>
/// Closed validators of the selection authorization schemas. Parity with fixtures/v1/authorization/selection-*.cases.json is
/// tested. Shape only: a schema-valid token is not an authorized one.
/// </summary>
public static class SelectionSchemas
{
    public const string Purpose = "select-signing-certificate";
    public const string Disclosure = "leaf-and-intermediates";
    public const string TokenType = "signport-local-selection+jwt";

    public static bool TryReadHeader(JsonElement header, out string kid)
    {
        kid = "";
        if (!Closed(header, ["alg", "typ", "kid"])
            || !Constant(header.GetProperty("alg"), "ES256")
            || !Constant(header.GetProperty("typ"), TokenType)
            || !Matches(header.GetProperty("kid"), Patterns.KeyId(), maxLength: 64))
        {
            return false;
        }

        kid = header.GetProperty("kid").GetString()!;
        return true;
    }

    public static bool TryReadClaims(JsonElement value, out SelectionClaims? claims)
    {
        claims = null;
        if (!Closed(value, [
                "iss", "aud", "iat", "nbf", "exp", "jti", "instance_id", "transaction_id", "document", "origin", "purpose",
                "disclosure", "key_policy", "consent"]))
        {
            return false;
        }

        JsonElement document = value.GetProperty("document");
        JsonElement policy = value.GetProperty("key_policy");
        JsonElement consent = value.GetProperty("consent");
        if (!Matches(value.GetProperty("iss"), Patterns.HttpsOrigin(), maxLength: 255)
            || !Constant(value.GetProperty("aud"), "org.signport.nativehost")
            || !Integer(value.GetProperty("iat"), 0, MaxUnixTime)
            || !Integer(value.GetProperty("nbf"), 0, MaxUnixTime)
            || !Integer(value.GetProperty("exp"), 0, MaxUnixTime)
            || !Matches(value.GetProperty("jti"), Patterns.Uuid())
            || !Matches(value.GetProperty("instance_id"), Patterns.Uuid())
            || !Matches(value.GetProperty("transaction_id"), Patterns.Uuid())
            || !Closed(document, ["document_id", "version_id"])
            || !Matches(document.GetProperty("document_id"), Patterns.Uuid())
            || !Matches(document.GetProperty("version_id"), Patterns.Uuid())
            || !Matches(value.GetProperty("origin"), Patterns.HttpsOrigin(), maxLength: 255)
            || !Constant(value.GetProperty("purpose"), Purpose)
            || !Constant(value.GetProperty("disclosure"), Disclosure)
            || !Closed(policy, ["digest_algorithms", "signature_algorithms"])
            || !TryReadSet(policy.GetProperty("digest_algorithms"), "SHA-256", out IReadOnlyList<string> digests)
            || !TryReadSet(policy.GetProperty("signature_algorithms"), "RSA_PKCS1_V1_5", out IReadOnlyList<string> signatures)
            || !Closed(consent, ["document_title", "locale"])
            || !Text(consent.GetProperty("document_title"), 200)
            || !Constant(consent.GetProperty("locale"), "pt-BR"))
        {
            return false;
        }

        claims = new SelectionClaims(
            value.GetProperty("iss").GetString()!,
            value.GetProperty("iat").GetInt64(),
            value.GetProperty("nbf").GetInt64(),
            value.GetProperty("exp").GetInt64(),
            value.GetProperty("jti").GetString()!,
            value.GetProperty("instance_id").GetString()!,
            value.GetProperty("transaction_id").GetString()!,
            document.GetProperty("document_id").GetString()!,
            document.GetProperty("version_id").GetString()!,
            value.GetProperty("origin").GetString()!,
            digests,
            signatures,
            consent.GetProperty("document_title").GetString()!,
            consent.GetProperty("locale").GetString()!);
        return true;
    }

    /// <summary>One to four distinct items, each equal to the only value the profile defines.</summary>
    private static bool TryReadSet(JsonElement value, string only, out IReadOnlyList<string> items)
    {
        items = [];
        if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() is < 1 or > 4)
        {
            return false;
        }

        var read = new List<string>();
        foreach (JsonElement item in value.EnumerateArray())
        {
            if (!Constant(item, only) || read.Contains(only))
            {
                return false;
            }

            read.Add(only);
        }

        items = read;
        return true;
    }
}
