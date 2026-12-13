// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core;

// The pipeline of plan P2 §5 and §6, written against interfaces. No build implements them yet: the
// certificate and key providers are D3 and D5, the consent window and the consume client D4. The host
// therefore constructs no pipeline and signHash stays refused.

/// <summary>The DER certificate; obtaining it never opens a private key. The pipeline hashes it itself.</summary>
public sealed record PublicCertificate(byte[] Der);

public interface ICertificateCatalog
{
    PublicCertificate? Find(string sha256);
}

public interface IConsentPrompt
{
    /// <summary>
    /// Shows the signed manifest and the issuer of the trust record whose key verified it: the manifest's
    /// own name and origin are what that Hub says, the issuer is what the operator pinned. False on
    /// cancel, close or expiry.
    /// </summary>
    bool Confirm(TrustedInstance installation, ConsentManifest consent, DateTimeOffset expiresAt);
}

public enum ConsumeOutcome
{
    Consumed,
    Invalid,
    Replay,
    Revoked,
    Expired,
    Failed,
}

public interface IAuthorizationConsumer
{
    /// <summary>One request to the endpoint of the verifying trust record; never repeated.</summary>
    ConsumeOutcome Consume(Uri endpoint, SignHashCommand command, AuthorizationClaims claims);
}

public interface ISigningKeys
{
    /// <summary>Opens a private key; middleware may show its own window here.</summary>
    ISigningKey Open(string certificateSha256);
}

public interface ISigningKey : IDisposable
{
    byte[] SignHash(byte[] sha256Digest);
}

public sealed record SigningResult(string? Code, byte[]? Signature)
{
    public bool Succeeded => Code is null;
}

public sealed class SigningPipeline(
    Func<TrustSnapshot> trust,
    ICertificateCatalog certificates,
    IConsentPrompt consent,
    IAuthorizationConsumer consumer,
    ISigningKeys keys,
    TimeProvider time,
    VerificationPolicy policy,
    HostLog log)
{
    private static readonly TimeSpan ConsumeDeadline = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan SignDeadline = TimeSpan.FromSeconds(5);

    public SigningResult Execute(string requestId, SignHashCommand command)
    {
        try
        {
            return Run(requestId, command);
        }
#pragma warning disable CA1031 // The boundary of a signing request: one fixed answer, types only in the log.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            log.Write(HostEvent.Failure, ErrorCodes.InternalError, requestId, exception);
            return new SigningResult(ErrorCodes.InternalError, null);
        }
    }

    private SigningResult Run(string requestId, SignHashCommand command)
    {
        Verification verified = Verify(requestId, command);
        if (!verified.Succeeded)
        {
            return Refuse(requestId, verified.Code!);
        }

        AuthorizationClaims claims = verified.Claims!;
        PublicCertificate? certificate = certificates.Find(claims.CertificateSha256);
        if (certificate is null || !Is(certificate, claims.CertificateSha256))
        {
            return Refuse(requestId, ErrorCodes.CertificateNotFound);
        }

        using RSA? publicKey = ReadRsaKey(certificate.Der);
        if (publicKey is null)
        {
            return Refuse(requestId, ErrorCodes.UnsupportedAlgorithm);
        }

        DateTimeOffset expires = DateTimeOffset.FromUnixTimeSeconds(claims.Expires);
        if (!consent.Confirm(verified.Instance!, claims.Consent, expires))
        {
            return Refuse(requestId, ErrorCodes.ConsentDeclined);
        }

        // The window may stay open for minutes: verify again against the store as it is now, so that a
        // removed key or an expiry reached meanwhile consumes nothing.
        Verification current = Verify(requestId, command);
        if (!current.Succeeded)
        {
            return Refuse(requestId, current.Code!);
        }

        long asked = time.GetTimestamp();
        ConsumeOutcome outcome;
        try
        {
            outcome = consumer.Consume(current.Instance!.ConsumeEndpoint, command, claims);
        }
#pragma warning disable CA1031 // Any failure to learn the result is ambiguous and aborts.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            log.Write(HostEvent.Failure, ErrorCodes.AuthorizationConsumeFailed, requestId, exception);
            outcome = ConsumeOutcome.Failed;
        }

        long answered = time.GetTimestamp();
        string? refusal = outcome switch
        {
            ConsumeOutcome.Consumed => time.GetElapsedTime(asked, answered) > ConsumeDeadline ? ErrorCodes.AuthorizationConsumeFailed : null,
            ConsumeOutcome.Invalid => ErrorCodes.AuthorizationInvalid,
            ConsumeOutcome.Replay => ErrorCodes.Replay,
            ConsumeOutcome.Revoked => ErrorCodes.AuthorizationRevoked,
            ConsumeOutcome.Expired => ErrorCodes.AuthorizationExpired,
            _ => ErrorCodes.AuthorizationConsumeFailed,
        };
        if (refusal is not null)
        {
            return Refuse(requestId, refusal);
        }

        // Final checks, before the key is opened and again immediately before it signs.
        PublicCertificate? again = certificates.Find(claims.CertificateSha256);
        if (again is null || !Is(again, claims.CertificateSha256))
        {
            return Refuse(requestId, ErrorCodes.CertificateNotFound);
        }

        if (!InTime(claims, answered))
        {
            return Refuse(requestId, LateCode(claims));
        }

        byte[] digest = Convert.FromBase64String(claims.SignedAttributesDigestB64);
        byte[] signature;
        using (ISigningKey key = keys.Open(claims.CertificateSha256))
        {
            if (!InTime(claims, answered))
            {
                return Refuse(requestId, LateCode(claims));
            }

            // Exactly once: no retry, no other provider.
            signature = key.SignHash((byte[])digest.Clone());
        }

        if (!publicKey.VerifyHash(digest, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
        {
            return Refuse(requestId, ErrorCodes.InternalError);
        }

        log.Write(HostEvent.Authorization, "OK", requestId);
        return new SigningResult(null, signature);
    }

    private long Now() => time.GetUtcNow().ToUnixTimeSeconds();

    private bool InTime(AuthorizationClaims claims, long answered) =>
        Now() < claims.Expires + policy.ClockSkewSeconds && time.GetElapsedTime(answered) <= SignDeadline;

    private string LateCode(AuthorizationClaims claims) =>
        Now() >= claims.Expires + policy.ClockSkewSeconds ? ErrorCodes.AuthorizationExpired : ErrorCodes.AuthorizationConsumeFailed;

    private SigningResult Refuse(string requestId, string code)
    {
        log.Write(HostEvent.Authorization, code, requestId);
        return new SigningResult(code, null);
    }

    private static bool Is(PublicCertificate certificate, string sha256) =>
        Convert.ToHexStringLower(SHA256.HashData(certificate.Der)) == sha256;

    /// <summary>The RSA public key of at least 2048 bits, or null for any other key or an unreadable certificate.</summary>
    private static RSA? ReadRsaKey(byte[] der)
    {
        try
        {
            using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(der);
            RSA? rsa = certificate.GetRSAPublicKey();
            if (rsa is null || rsa.KeySize >= 2048)
            {
                return rsa;
            }

            rsa.Dispose();
        }
        catch (CryptographicException)
        {
            // Not a certificate this host can use.
        }

        return null;
    }

    private Verification Verify(string requestId, SignHashCommand command)
    {
        TrustSnapshot records;
        try
        {
            records = trust();
        }
        catch (TrustStoreException exception)
        {
            log.Write(HostEvent.TrustStoreRejected, ErrorCodes.InstanceUntrusted, requestId, exception);
            return new Verification(ErrorCodes.InstanceUntrusted, "trust store", null, null);
        }

        return AuthorizationVerifier.Verify(command, records, Now(), policy);
    }
}
