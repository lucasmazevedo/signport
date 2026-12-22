// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SignPort.Contracts;

namespace SignPort.Security;

/// <summary>Host limits on top of the signed times (plan P2 §6.1); 300 s is the longest lifetime the Hub issues.</summary>
public sealed record VerificationPolicy(long MaxLifetimeSeconds, long ClockSkewSeconds)
{
    public static VerificationPolicy Default { get; } = new(300, 30);
}

/// <summary>
/// Either a refusal code, or the verified claims, the record whose key verified them and the binding to the pin of
/// that key (ADR-0019): the identity a later check and the release decision compare against.
/// </summary>
public sealed record Verification(string? Code, string? Detail, AuthorizationClaims? Claims, TrustedInstance? Instance, TrustBinding? Binding = null)
{
    public bool Succeeded => Code is null;
}

/// <summary>
/// The host checks of claims.schema.json, in its order, mirroring the Protocol reference verifier. The
/// record whose pinned key verifies the signature is the only one consulted afterwards; keys of other
/// records are never tried. The page origin is what the extension asserts and is not authenticated here. One check is deliberately
/// stricter than the Protocol reference verifier: the Desktop requires the origin to be the trusted issuer (ADR-0020, MD-02); a
/// reviewed P3-Q12 decision would add a Protocol rule and a vector, or replace it.
/// </summary>
public static class AuthorizationVerifier
{
    private const int MaxCompactCharacters = 8192;
    private const int MaxSegmentBytes = 6144;
    private const int MaxDepth = 64;

    public static Verification Verify(SignHashCommand command, TrustSnapshot trust, long now, VerificationPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(trust);
        ArgumentNullException.ThrowIfNull(policy);

        string jws = command.Authorization;
        if (jws.Length is < 16 or > MaxCompactCharacters || !Patterns.CompactJws().IsMatch(jws))
        {
            return Invalid("compact form");
        }

        string[] segments = jws.Split('.');
        byte[]? headerBytes = Base64UrlStrict.Decode(segments[0]);
        byte[]? payloadBytes = Base64UrlStrict.Decode(segments[1]);
        byte[]? signature = Base64UrlStrict.Decode(segments[2]);
        if (headerBytes is null || payloadBytes is null || signature is null)
        {
            return Invalid("base64url");
        }

        if (!TryParseSegment(headerBytes, out JsonElement header))
        {
            return Invalid("header decode");
        }

        if (!AuthorizationSchemas.TryReadHeader(header, out string kid))
        {
            return Invalid("header schema");
        }

        if (signature.Length != Es256.SignatureBytes)
        {
            return Invalid("signature encoding");
        }

        var matches = trust.Find(kid);
        if (matches.Count != 1)
        {
            return Refuse(ErrorCodes.InstanceUntrusted, matches.Count == 0 ? "unknown kid" : "ambiguous kid");
        }

        (TrustedInstance instance, PublicJwk key) = matches[0];
        if (!Es256.IsUsable(key))
        {
            return Refuse(ErrorCodes.InstanceUntrusted, "trusted key profile");
        }

        // Over the segments exactly as received, never re-encoded.
        if (!Es256.Verify(key, Encoding.ASCII.GetBytes($"{segments[0]}.{segments[1]}"), signature))
        {
            return Invalid("signature");
        }

        if (!TryParseSegment(payloadBytes, out JsonElement payload))
        {
            return Invalid("payload json");
        }

        if (!AuthorizationSchemas.TryReadClaims(payload, out AuthorizationClaims? claims))
        {
            return Invalid("claims schema");
        }

        if (claims!.Issuer != instance.Issuer || claims.InstanceId != instance.InstanceId)
        {
            return Refuse(ErrorCodes.InstanceUntrusted, "issuer/instance");
        }

        if (claims.Expires - claims.IssuedAt > policy.MaxLifetimeSeconds
            || claims.NotBefore > claims.Expires || claims.IssuedAt > claims.Expires)
        {
            return Invalid("lifetime");
        }

        if (now + policy.ClockSkewSeconds < claims.NotBefore || now - policy.ClockSkewSeconds >= claims.Expires)
        {
            return Refuse(ErrorCodes.AuthorizationExpired, "time window");
        }

        if (claims.Origin != command.Origin)
        {
            return Refuse(ErrorCodes.OriginDenied, "origin");
        }

        // Deployment-model restriction (ADR-0020, MD-02): one signing origin per installation, the issuer itself. A trusted key that signs
        // for another origin (a key misuse, a Hub defect or a future multi-origin Hub) is refused before consent and before consumption.
        // A reviewed P3-Q12 decision may replace this with a set of authorized origins from trusted configuration; no schema, store
        // format or fixture depends on it. The claims, origin and issuer share the HttpsOrigin form, so ordinal equality is exact.
        if (claims.Origin != instance.Issuer)
        {
            return Refuse(ErrorCodes.OriginDenied, "origin issuer");
        }

        if (command.AttemptId != claims.AttemptId
            || command.SignedAttributesDigestB64 != claims.SignedAttributesDigestB64
            || command.DigestAlgorithm != claims.DigestAlgorithm
            || command.SignatureAlgorithm != claims.SignatureAlgorithm
            || command.CertificateSha256 != claims.CertificateSha256)
        {
            return Invalid("command binding");
        }

        ConsentManifest consent = claims.Consent;
        if (consent.InstanceId != claims.InstanceId
            || consent.InstanceOrigin != claims.Origin
            || consent.DocumentSha256 != claims.DocumentSha256
            || consent.CertificateSha256 != claims.CertificateSha256
            || consent.Purpose != claims.Purpose)
        {
            return Invalid("consent consistency");
        }

        return ConsentHash(consent.Source) == claims.ConsentManifestSha256
            ? new Verification(null, null, claims, instance, trust.BindingFor(instance, key))
            : Invalid("consent hash");
    }

    public static string ConsentHash(JsonElement consent) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Jcs.Canonicalize(consent))));

    private static bool TryParseSegment(byte[] bytes, out JsonElement value)
    {
        value = default;
        return bytes.Length <= MaxSegmentBytes && StrictJson.TryParse(bytes, MaxDepth, out value);
    }

    private static Verification Invalid(string detail) => Refuse(ErrorCodes.AuthorizationInvalid, detail);

    private static Verification Refuse(string code, string detail) => new(code, detail, null, null);
}
