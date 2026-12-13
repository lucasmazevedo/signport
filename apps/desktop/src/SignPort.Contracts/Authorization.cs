// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;

namespace SignPort.Contracts;

/// <summary>The signHash payload, after RequestValidator accepted the request.</summary>
public sealed record SignHashCommand(
    string AttemptId,
    string Origin,
    string SignedAttributesDigestB64,
    string DigestAlgorithm,
    string SignatureAlgorithm,
    string CertificateSha256,
    string Authorization)
{
    public static SignHashCommand From(JsonElement payload) => new(
        payload.GetProperty("attemptId").GetString()!,
        payload.GetProperty("origin").GetString()!,
        payload.GetProperty("signedAttributesDigestB64").GetString()!,
        payload.GetProperty("digestAlgorithm").GetString()!,
        payload.GetProperty("signatureAlgorithm").GetString()!,
        payload.GetProperty("certificateSha256").GetString()!,
        payload.GetProperty("authorization").GetString()!);

    /// <summary>The token and the command never appear in text form.</summary>
    public override string ToString() => nameof(SignHashCommand);
}

/// <summary>What the native consent shows: exactly the signed manifest (consent-manifest.schema.json).</summary>
public sealed record ConsentManifest(
    string InstanceId,
    string InstanceName,
    string InstanceOrigin,
    string Purpose,
    string SignerDisplayName,
    string DocumentTitle,
    int DocumentVersion,
    string DocumentSha256,
    string CertificateSubject,
    string CertificateSha256,
    JsonElement Source)
{
    public override string ToString() => nameof(ConsentManifest);
}

/// <summary>The claims of claims.schema.json that the host uses.</summary>
public sealed record AuthorizationClaims(
    string Issuer,
    long IssuedAt,
    long NotBefore,
    long Expires,
    string Jti,
    string InstanceId,
    string AttemptId,
    string Origin,
    string DocumentSha256,
    string CertificateSha256,
    string SignedAttributesDigestB64,
    string DigestAlgorithm,
    string SignatureAlgorithm,
    string Purpose,
    ConsentManifest Consent,
    string ConsentManifestSha256)
{
    public override string ToString() => nameof(AuthorizationClaims);
}

/// <summary>A public ES256 JWK of jwks.schema.json.</summary>
public sealed record PublicJwk(string Kid, string X, string Y);

/// <summary>The members of GET /api/v1/instance that provisioning checks.</summary>
public sealed record InstanceInfo(string InstanceId, string Issuer, string Audience, IReadOnlyList<int> NativeProtocols);
