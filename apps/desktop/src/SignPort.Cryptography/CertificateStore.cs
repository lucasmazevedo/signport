// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SignPort.Cryptography;

/// <summary>The DER certificate; obtaining it never opens a private key. Its users hash it themselves.</summary>
public sealed record PublicCertificate(byte[] Der)
{
    public string Sha256 => Convert.ToHexStringLower(SHA256.HashData(Der));
}

public interface ICertificateStore
{
    /// <summary>
    /// Certificates the store associates with a private key. That is store metadata: it opens no key and
    /// says nothing about a token being connected.
    /// </summary>
    IReadOnlyList<PublicCertificate> WithPrivateKey();

    /// <summary>The issuers above the certificate that are available locally, nearest first.</summary>
    IReadOnlyList<byte[]> Chain(PublicCertificate certificate);
}

/// <summary>CurrentUser/My, read only. The only store the protocol names.</summary>
public sealed class UserCertificateStore : ICertificateStore
{
    public IReadOnlyList<PublicCertificate> WithPrivateKey()
    {
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var found = new List<PublicCertificate>();
        foreach (X509Certificate2 certificate in store.Certificates)
        {
            using (certificate)
            {
                if (certificate.HasPrivateKey)
                {
                    found.Add(new PublicCertificate(certificate.RawData));
                }
            }
        }

        return found;
    }

    public IReadOnlyList<byte[]> Chain(PublicCertificate certificate) => LocalChain.Build(certificate, []);
}

/// <summary>Issuers available locally. No network request is ever driven by the content of a certificate.</summary>
internal static class LocalChain
{
    private const int MaxChain = 10;

    public static IReadOnlyList<byte[]> Build(PublicCertificate certificate, IEnumerable<byte[]> extra)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        using X509Certificate2 leaf = X509CertificateLoader.LoadCertificate(certificate.Der);
        using var chain = new X509Chain();

        // Trust is decided elsewhere.
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllFlags;
        foreach (byte[] der in extra)
        {
            chain.ChainPolicy.ExtraStore.Add(X509CertificateLoader.LoadCertificate(der));
        }

        chain.Build(leaf);
        var issuers = new List<byte[]>();
        foreach (X509ChainElement element in chain.ChainElements.Skip(1).Take(MaxChain))
        {
            issuers.Add(element.Certificate.RawData);
        }

        foreach (X509ChainElement element in chain.ChainElements)
        {
            element.Certificate.Dispose();
        }

        foreach (X509Certificate2 added in chain.ChainPolicy.ExtraStore)
        {
            added.Dispose();
        }

        return issuers;
    }
}
