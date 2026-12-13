// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core;

// The pipeline of plan P2 §5 and §6, written against interfaces. No build implements them yet: the
// certificate and key providers are D3 and D5, the consent window and the consume client D4. The host
// therefore constructs no pipeline and signHash stays refused.

/// <summary>Public certificate data; obtaining it never opens a private key.</summary>
public sealed record PublicCertificate(string Sha256, byte[] SubjectPublicKeyInfo);

public interface ICertificateCatalog
{
    PublicCertificate? Find(string sha256);
}

public interface IConsentPrompt
{
    /// <summary>Shows exactly the signed manifest; false on cancel, close or expiry.</summary>
    bool Confirm(ConsentManifest consent, DateTimeOffset expiresAt);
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
        TrustSnapshot records;
        try
        {
            records = trust();
        }
        catch (TrustStoreException exception)
        {
            log.Write(HostEvent.TrustStoreRejected, ErrorCodes.InstanceUntrusted, requestId, exception);
            return Refuse(requestId, ErrorCodes.InstanceUntrusted);
        }

        Verification verified = AuthorizationVerifier.Verify(command, records, Now(), policy);
        if (!verified.Succeeded)
        {
            return Refuse(requestId, verified.Code!);
        }

        AuthorizationClaims claims = verified.Claims!;
        PublicCertificate? certificate = certificates.Find(claims.CertificateSha256);
        if (certificate is null || certificate.Sha256 != claims.CertificateSha256)
        {
            return Refuse(requestId, ErrorCodes.CertificateNotFound);
        }

        using RSA? publicKey = ImportRsa(certificate.SubjectPublicKeyInfo);
        if (publicKey is null)
        {
            return Refuse(requestId, ErrorCodes.UnsupportedAlgorithm);
        }

        DateTimeOffset expires = DateTimeOffset.FromUnixTimeSeconds(claims.Expires);
        if (!consent.Confirm(claims.Consent, expires))
        {
            return Refuse(requestId, ErrorCodes.ConsentDeclined);
        }

        // A window left open past the expiry consumes nothing.
        if (Now() - policy.ClockSkewSeconds >= claims.Expires)
        {
            return Refuse(requestId, ErrorCodes.AuthorizationExpired);
        }

        long asked = time.GetTimestamp();
        ConsumeOutcome outcome;
        try
        {
            outcome = consumer.Consume(verified.Instance!.ConsumeEndpoint, command, claims);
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
        if (again is null || again.Sha256 != claims.CertificateSha256
            || !again.SubjectPublicKeyInfo.AsSpan().SequenceEqual(certificate.SubjectPublicKeyInfo))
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

    private static RSA? ImportRsa(byte[] subjectPublicKeyInfo)
    {
        var rsa = RSA.Create();
        try
        {
            rsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo, out int read);
            if (read == subjectPublicKeyInfo.Length && rsa.KeySize >= 2048)
            {
                return rsa;
            }
        }
        catch (CryptographicException)
        {
            // Not an RSA key.
        }

        rsa.Dispose();
        return null;
    }
}
