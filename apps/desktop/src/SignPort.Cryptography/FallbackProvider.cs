// SPDX-License-Identifier: GPL-3.0-or-later
namespace SignPort.Cryptography;

/// <summary>
/// The Windows store first, PKCS#11 for certificates the store does not have. The choice is made once by the
/// fingerprint: a failed provider is never replaced by the other.
/// </summary>
public sealed class FallbackProvider(ICertificateStore store, ISigningKeys keys, Pkcs11Provider pkcs11)
    : ICertificateStore, ISigningKeys, IDisposable
{
    public IReadOnlyList<PublicCertificate> WithPrivateKey() => [.. store.WithPrivateKey(), .. pkcs11.WithPrivateKey()];

    public IReadOnlyList<byte[]> Chain(PublicCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return InStore(certificate.Sha256) ? store.Chain(certificate) : pkcs11.Chain(certificate);
    }

    public string? Refusal(string certificateSha256) => InStore(certificateSha256)
        ? keys.Refusal(certificateSha256)
        : pkcs11.Refusal(certificateSha256);

    public ISigningKey Open(string certificateSha256, nint parentWindow) => InStore(certificateSha256)
        ? keys.Open(certificateSha256, parentWindow)
        : pkcs11.Open(certificateSha256, parentWindow);

    public void Dispose() => pkcs11.Dispose();

    private bool InStore(string sha256) => store.WithPrivateKey().Any(c => c.Sha256 == sha256);
}
