// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SignPort.Contracts;
using SignPort.Cryptography;
using SignPort.Security;

namespace SignPort.Core.Tests;

/// <summary>Scripted consent, consumer, certificate catalog, time and software keys that count every use and can run a step at each stage.</summary>
internal sealed class Scripted : TimeProvider, ICertificateCatalog, IConsentPrompt, IAuthorizationConsumer, ISigningKeys, IDisposable
{
    private long ticks;

    public Scripted()
    {
        Certificate = Issue(new CertificateRequest("CN=Synthetic", Rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Sign = digest => Rsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    public RSA Rsa { get; } = RSA.Create(2048);

    public TrustedInstance? Installation { get; private set; }

    public static PublicCertificate RsaCertificate(int bits)
    {
        using var key = RSA.Create(bits);
        return Issue(new CertificateRequest("CN=Other", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    public static PublicCertificate EllipticCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return Issue(new CertificateRequest("CN=Elliptic", key, HashAlgorithmName.SHA256));
    }

    private static PublicCertificate Issue(CertificateRequest request)
    {
        using X509Certificate2 certificate = request.CreateSelfSigned(
            DateTimeOffset.FromUnixTimeSeconds(Vectors.Now).AddDays(-1), DateTimeOffset.FromUnixTimeSeconds(Vectors.Now).AddDays(1));
        return new PublicCertificate(certificate.RawData);
    }

    public DateTimeOffset Now { get; set; } = DateTimeOffset.FromUnixTimeSeconds(Vectors.Now);

    public PublicCertificate? Certificate { get; set; }

    public bool Approve { get; set; } = true;

    public string? Unusable { get; set; }

    public string? Refusal(string certificateSha256) => Unusable;

    public ConsumeOutcome Outcome { get; set; } = ConsumeOutcome.Consumed;

    public Func<byte[], byte[]> Sign { get; set; }

    public Action? OnConsent { get; set; }

    public Action? OnConsume { get; set; }

    public Action? OnFind { get; set; }

    public Action? OnOpen { get; set; }

    /// <summary>Called inside <c>SignHash</c>, before the signature is computed: the key is in use, a PIN may be being typed.</summary>
    public Action? OnSign { get; set; }

    /// <summary>Called once the signature exists, still inside the key scope.</summary>
    public Action? OnSigned { get; set; }

    public int Consents { get; private set; }

    public int Consumes { get; private set; }

    public int Opens { get; private set; }

    public int Signs { get; private set; }

    public int Closed { get; private set; }

    public ConsentManifest? Shown { get; private set; }

    public string? CertificateName { get; private set; }

    public bool Withdrawn { get; set; }

    public bool TurnAvailable { get; set; } = true;

    public TimeSpan Waited { get; private set; }

    public nint Parent { get; private set; }

    public int Dismissed { get; set; }

    public Uri? Endpoint { get; private set; }

    public override long TimestampFrequency => 1;

    public override long GetTimestamp() => ticks;

    public override DateTimeOffset GetUtcNow() => Now;

    public void Elapse(int seconds) => ticks += seconds;

    public void Dispose() => Rsa.Dispose();

    public PublicCertificate? Find(string sha256)
    {
        OnFind?.Invoke();
        return Certificate;
    }

    public IConsentSession? Confirm(ConsentRequest request, CancellationToken cancel)
    {
        Consents++;
        Installation = request.Installation;
        Shown = request.Manifest;
        CertificateName = request.CertificateName;
        OnConsent?.Invoke();
        return Approve ? new Approval(this) : null;
    }

    public IDisposable? Turn(TimeSpan wait, CancellationToken cancel)
    {
        Waited = wait;
        return TurnAvailable ? new Approval(null) : null;
    }

    public ConsumeOutcome Consume(Uri endpoint, SignHashCommand command, AuthorizationClaims claims, CancellationToken cancel)
    {
        Consumes++;
        Endpoint = endpoint;
        OnConsume?.Invoke();
        return Outcome;
    }

    public ISigningKey Open(string certificateSha256, nint parentWindow)
    {
        Opens++;
        Parent = parentWindow;
        OnOpen?.Invoke();
        return new Key(this);
    }

    private sealed class Approval(Scripted? world) : IConsentSession
    {
        public nint WindowHandle => world is null ? 0 : 42;

        public bool Withdrawn => world is not null && world.Withdrawn;

        public void Dispose()
        {
            if (world is not null)
            {
                world.Dismissed++;
            }
        }
    }

    private sealed class Key(Scripted world) : ISigningKey
    {
        public byte[] SignHash(byte[] sha256Digest)
        {
            world.Signs++;
            world.OnSign?.Invoke();
            byte[] signature = world.Sign(sha256Digest);
            world.OnSigned?.Invoke();
            return signature;
        }

        public void Dispose() => world.Closed++;
    }
}
