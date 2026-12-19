// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SignPort.Contracts;
using SignPort.Cryptography;
using SignPort.Security;

namespace SignPort.Core;

public sealed record SigningResult(string? Code, byte[]? Signature)
{
    public bool Succeeded => Code is null;
}

public interface ISigner
{
    SigningResult Execute(string requestId, SignHashCommand command, CancellationToken cancel);
}

/// <summary>
/// The order of plan P2 §5 and §6: verify, find the certificate, take the turn, ask the user, verify
/// again, consume once, check again, open the key, check again, sign once. A private key is opened only
/// after an approval and a confirmed consumption. The cancellation token is the end of the browser pipe.
/// <para>
/// Revocation (ADR-0019): the first verification fixes the binding of the operation to the key pin that verified its
/// authorization; the second must find the same pin before anything is consumed; two more reads, after consumption and
/// before signing, only avoid useless work; the release gate, the last step, is the one decision that orders the
/// result against a removal. Producing a signature, authorizing its release, handing it to the pipe and its receipt
/// are different events, and only the second is decided here.
/// </para>
/// </summary>
public sealed class SigningPipeline(
    Func<TrustSnapshot> trust,
    ICertificateCatalog certificates,
    IConsentPrompt consent,
    IAuthorizationConsumer consumer,
    ISigningKeys keys,
    OperationTurn turn,
    TimeProvider time,
    VerificationPolicy policy,
    HostLog log,
    IReleaseGate gate) : ISigner
{
    private static readonly TimeSpan ConsumeDeadline = HttpConsumeClient.Deadline;
    private static readonly TimeSpan SignDeadline = TimeSpan.FromSeconds(5);

    public SigningResult Execute(string requestId, SignHashCommand command, CancellationToken cancel = default)
    {
        try
        {
            return Run(requestId, command, cancel);
        }
        catch (KeyProviderException exception)
        {
            log.Write(HostEvent.Failure, exception.Code, requestId, exception);
            return new SigningResult(exception.Code, null);
        }
#pragma warning disable CA1031 // The boundary of a signing request: one fixed answer, types only in the log.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            log.Write(HostEvent.Failure, ErrorCodes.InternalError, requestId, exception);
            return new SigningResult(ErrorCodes.InternalError, null);
        }
    }

    private SigningResult Run(string requestId, SignHashCommand command, CancellationToken cancel)
    {
        Verification verified = Verify(requestId, command);
        if (!verified.Succeeded)
        {
            return Refuse(requestId, verified.Code!);
        }

        AuthorizationClaims claims = verified.Claims!;
        TrustBinding binding = verified.Binding!;
        PublicCertificate? certificate = certificates.Find(claims.CertificateSha256);
        if (certificate is null || certificate.Sha256 != claims.CertificateSha256)
        {
            return Refuse(requestId, ErrorCodes.CertificateNotFound);
        }

        using X509Certificate2 parsed = X509CertificateLoader.LoadCertificate(certificate.Der);
        using RSA? publicKey = parsed.GetRSAPublicKey();
        if (publicKey is null || publicKey.KeySize < 2048)
        {
            return Refuse(requestId, ErrorCodes.UnsupportedAlgorithm);
        }

        string? unusable = keys.Refusal(claims.CertificateSha256);

        // Finding the certificate may have loaded a provider module, and the window stays open for minutes.
        CrashReporting.Harden();
        if (unusable is not null)
        {
            return Refuse(requestId, unusable);
        }

        // The verifier bounds the lifetime from iat; the waits are bounded from now as well.
        DateTimeOffset latest = time.GetUtcNow().AddSeconds(policy.MaxLifetimeSeconds + policy.ClockSkewSeconds);
        DateTimeOffset expires = DateTimeOffset.FromUnixTimeSeconds(claims.Expires);
        expires = expires < latest ? expires : latest;
        using IDisposable? held = turn(expires - time.GetUtcNow(), cancel);
        if (held is null)
        {
            return Refuse(requestId, cancel.IsCancellationRequested ? ErrorCodes.NativeDisconnected : ErrorCodes.AuthorizationExpired);
        }

        using IConsentSession? approval = consent.Confirm(
            new ConsentRequest(verified.Instance!, claims.Consent, CertificateText.CommonName(parsed.SubjectName), expires), cancel);
        if (cancel.IsCancellationRequested)
        {
            return Refuse(requestId, ErrorCodes.NativeDisconnected);
        }

        if (approval is null)
        {
            return Refuse(requestId, time.GetUtcNow() >= expires ? ErrorCodes.AuthorizationExpired : ErrorCodes.ConsentDeclined);
        }

        // The window may stay open for minutes: verify again against the store as it is now, so that a
        // removed key or an expiry reached meanwhile consumes nothing.
        Verification current = Verify(requestId, command);
        if (!current.Succeeded)
        {
            return Refuse(requestId, current.Code!);
        }

        // The pin the user confirmed must be the pin that authorizes consumption: a removal and re-enrollment of the same
        // key while the window was open is a different pin and consumes nothing.
        if (!binding.SameAs(current.Binding))
        {
            return Refuse(requestId, ErrorCodes.InstanceUntrusted);
        }

        if (approval.Withdrawn || cancel.IsCancellationRequested)
        {
            return Refuse(requestId, Abandoned(cancel));
        }

        long asked = time.GetTimestamp();
        ConsumeOutcome outcome;
        try
        {
            outcome = consumer.Consume(current.Instance!.ConsumeEndpoint, command, claims, cancel);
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
        if (again is null || again.Sha256 != claims.CertificateSha256)
        {
            return Refuse(requestId, ErrorCodes.CertificateNotFound);
        }

        if (Stop(approval, claims, answered, cancel) is { } stopped)
        {
            return Refuse(requestId, stopped);
        }

        if (Revoked(requestId, binding))
        {
            return Refuse(requestId, ErrorCodes.InstanceUntrusted);
        }

        byte[] digest = Convert.FromBase64String(claims.SignedAttributesDigestB64);
        byte[] signature;
        using (ISigningKey key = keys.Open(claims.CertificateSha256, approval.WindowHandle))
        {
            // A provider's module is now loaded; it must not have given the process its error reporting back.
            CrashReporting.Harden();
            if (Stop(approval, claims, answered, cancel) is { } late)
            {
                return Refuse(requestId, late);
            }

            if (Revoked(requestId, binding))
            {
                return Refuse(requestId, ErrorCodes.InstanceUntrusted);
            }

            // Exactly once: no retry, no other provider.
            signature = key.SignHash((byte[])digest.Clone());
            CrashReporting.Harden();
        }

        // Taken back while the provider was signing: the signature is discarded.
        if (approval.Withdrawn || cancel.IsCancellationRequested)
        {
            return Refuse(requestId, Abandoned(cancel));
        }

        if (!publicKey.VerifyHash(digest, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
        {
            return Refuse(requestId, ErrorCodes.InternalError);
        }

        // The release decision: the last step, after everything that can take time, and the only one that is ordered
        // against a removal (ADR-0019). It checks neither the signing deadline nor the expiry: the PIN is typed inside
        // SignHash, and the authorization was consumed before the key was opened. After it the host writes the frame.
        ReleaseDecision decision = gate.Decide(binding, cancel);
        if (decision != ReleaseDecision.Released)
        {
            if (decision == ReleaseDecision.Failed)
            {
                // The store or its lock could not be had: not a revocation. The code to the browser stays the same.
                log.Write(HostEvent.TrustStoreRejected, ErrorCodes.InstanceUntrusted, requestId);
            }

            return Refuse(requestId, decision == ReleaseDecision.Cancelled ? Abandoned(cancel) : ErrorCodes.InstanceUntrusted);
        }

        log.Write(HostEvent.Authorization, "OK", requestId);
        return new SigningResult(null, signature);
    }

    /// <summary>
    /// A read without the lock: whether the pin of the operation is gone. It saves a PIN prompt or a key use for a
    /// pin that was already removed; the release gate decides, this does not. An unreadable store counts as gone.
    /// </summary>
    private bool Revoked(string requestId, TrustBinding binding)
    {
        try
        {
            return !trust().Holds(binding);
        }
        catch (TrustStoreException exception)
        {
            log.Write(HostEvent.TrustStoreRejected, ErrorCodes.InstanceUntrusted, requestId, exception);
            return true;
        }
    }

    private long Now() => time.GetUtcNow().ToUnixTimeSeconds();

    /// <summary>Why no signature may start any more, or null.</summary>
    private string? Stop(IConsentSession approval, AuthorizationClaims claims, long answered, CancellationToken cancel)
    {
        if (approval.Withdrawn || cancel.IsCancellationRequested)
        {
            return Abandoned(cancel);
        }

        if (Now() >= claims.Expires + policy.ClockSkewSeconds)
        {
            return ErrorCodes.AuthorizationExpired;
        }

        return time.GetElapsedTime(answered) > SignDeadline ? ErrorCodes.AuthorizationConsumeFailed : null;
    }

    private static string Abandoned(CancellationToken cancel) =>
        cancel.IsCancellationRequested ? ErrorCodes.NativeDisconnected : ErrorCodes.ConsentDeclined;

    private SigningResult Refuse(string requestId, string code)
    {
        log.Write(HostEvent.Authorization, code, requestId);
        return new SigningResult(code, null);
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

        Verification result = AuthorizationVerifier.Verify(command, records, Now(), policy);

        // Nothing is signed under a store without pin identity (format 1, or records that carry none).
        return !result.Succeeded || result.Binding is { IsComplete: true }
            ? result
            : new Verification(ErrorCodes.InstanceUntrusted, "trust identity", null, null);
    }
}
