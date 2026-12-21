// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.Json;
using SignPort.Contracts;

namespace SignPort.Security;

/// <summary>
/// Host limits of a selection authorization (ADR-0022): at most 180 seconds of life, and only <c>nbf</c> takes the bounded
/// skew. Expiry is strict: the signing authorization is accepted until <c>exp</c> plus its skew, a selection never is.
/// </summary>
public sealed record SelectionVerificationPolicy(long MaxLifetimeSeconds, long NotBeforeSkewSeconds)
{
    public static SelectionVerificationPolicy Default { get; } = new(180, 30);
}

/// <summary>Either a refusal code, or the verified claims, the record whose key verified them and the binding to that key's pin.</summary>
public sealed record SelectionVerification(string? Code, string? Detail, SelectionClaims? Claims, TrustedInstance? Instance, TrustBinding? Binding = null)
{
    public bool Succeeded => Code is null;
}

/// <summary>
/// The typed entry point that verifies the Hub's selection authorization (ADR-0022). It is NOT a signing authorization
/// verifier and shares none of its claims or decisions: it reuses only the primitives (strict Base64url, strict JSON, ES256, the
/// trust store lookup of a pinned key), and the header type, the closed claims and the checks are its own. A signing authorization
/// is refused here at the header and a selection token is refused by <see cref="AuthorizationVerifier"/>. A successful result
/// proves that the Hub authorized this request for this origin and instance; it does not prove which page sent the request, that
/// the user consented, which certificate will be chosen, or that the signer holds a key, and it releases nothing.
/// The token, its claims and the document title never appear in any message.
/// </summary>
public static class SelectionAuthorizationVerifier
{
    private const int MaxCompactCharacters = 8192;
    private const int MaxSegmentBytes = 6144;
    private const int MaxDepth = 64;

    /// <param name="origin">The origin the extension reports for the page: asserted by the extension, not authenticated here.</param>
    public static SelectionVerification Verify(string origin, string authorization, TrustSnapshot trust, long now, SelectionVerificationPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(origin);
        ArgumentNullException.ThrowIfNull(authorization);
        ArgumentNullException.ThrowIfNull(trust);
        ArgumentNullException.ThrowIfNull(policy);

        if (authorization.Length is < 16 or > MaxCompactCharacters || !Patterns.CompactJws().IsMatch(authorization))
        {
            return Invalid("compact form");
        }

        string[] segments = authorization.Split('.');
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

        // The type is a constant checked before any claim is read: a signing authorization stops here.
        if (!SelectionSchemas.TryReadHeader(header, out string kid))
        {
            return Invalid("header schema");
        }

        if (signature.Length != Es256.SignatureBytes)
        {
            return Invalid("signature encoding");
        }

        // Nothing is released under a store without pin identity (format 1, or records that carry none).
        if (trust.Legacy || trust.StoreId is null)
        {
            return Refuse(ErrorCodes.InstanceUntrusted, "trust identity");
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

        if (!SelectionSchemas.TryReadClaims(payload, out SelectionClaims? claims))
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

        // Strict at entry and, by the gate, at release: no skew is granted after exp.
        if (now + policy.NotBeforeSkewSeconds < claims.NotBefore || now >= claims.Expires)
        {
            return Refuse(ErrorCodes.AuthorizationExpired, "time window");
        }

        // origin == the Hub issuer == the origin the extension reports. The report is asserted, not proved.
        if (claims.Origin != claims.Issuer || claims.Origin != origin)
        {
            return Refuse(ErrorCodes.OriginDenied, "origin");
        }

        TrustBinding binding = trust.BindingFor(instance, key);
        return binding.IsComplete
            ? new SelectionVerification(null, null, claims, instance, binding)
            : Refuse(ErrorCodes.InstanceUntrusted, "trust identity");
    }

    private static bool TryParseSegment(byte[] bytes, out JsonElement value)
    {
        value = default;
        return bytes.Length <= MaxSegmentBytes && StrictJson.TryParse(bytes, MaxDepth, out value);
    }

    private static SelectionVerification Invalid(string detail) => Refuse(ErrorCodes.AuthorizationInvalid, detail);

    private static SelectionVerification Refuse(string code, string detail) => new(code, detail, null, null);
}
