// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SignPort.Cryptography;

/// <summary>CertificateSummary of native/results.schema.json, with names already minimized.</summary>
public sealed record CertificateSummary(
    string Sha256,
    string Subject,
    string Issuer,
    string SerialNumberHex,
    DateTime NotBefore,
    DateTime NotAfter,
    string KeyAlgorithm,
    int? KeySizeBits,
    string Eligibility);

public interface ICertificateCatalog
{
    /// <summary>The certificate with this fingerprint, if the store associates it with a key.</summary>
    PublicCertificate? Find(string sha256);
}

/// <summary>Everything the host says about certificates comes from public data: no key is opened.</summary>
public sealed class CertificateCatalog(ICertificateStore store, TimeProvider time) : ICertificateCatalog
{
    public const string Eligible = "eligible";
    private const int MaxListed = 100;
    private const int MinRsaBits = 2048;

    public PublicCertificate? Find(string sha256) => store.WithPrivateKey().FirstOrDefault(c => c.Sha256 == sha256);

    public IReadOnlyList<byte[]> Chain(PublicCertificate certificate) => store.Chain(certificate);

    /// <summary>At most 100, eligible first, then by later expiry and fingerprint: the order is stable.</summary>
    public IReadOnlyList<CertificateSummary> List(bool includeExpired)
    {
        DateTime now = time.GetUtcNow().UtcDateTime;
        var summaries = new List<CertificateSummary>();
        foreach (PublicCertificate certificate in store.WithPrivateKey())
        {
            if (Describe(certificate, now) is { } summary && (includeExpired || summary.Eligibility != "expired"))
            {
                summaries.Add(summary);
            }
        }

        return
        [
            .. summaries.DistinctBy(s => s.Sha256)
                .OrderBy(s => s.Eligibility == Eligible ? 0 : 1)
                .ThenByDescending(s => s.NotAfter)
                .ThenBy(s => s.Sha256, StringComparer.Ordinal)
                .Take(MaxListed),
        ];
    }

    /// <summary>Null for a certificate that cannot be represented in the protocol.</summary>
    private static CertificateSummary? Describe(PublicCertificate stored, DateTime now)
    {
        try
        {
            using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(stored.Der);
            string serial = Convert.ToHexStringLower(certificate.SerialNumberBytes.Span);
            if (serial.Length is 0 or > 64)
            {
                return null;
            }

            string algorithm = certificate.GetKeyAlgorithm() switch
            {
                "1.2.840.113549.1.1.1" => "RSA",
                "1.2.840.10045.2.1" => "EC",
                _ => "OTHER",
            };
            int? bits = null;
            if (algorithm == "RSA")
            {
                using RSA? rsa = certificate.GetRSAPublicKey();
                bits = rsa?.KeySize;
            }
            else if (algorithm == "EC")
            {
                using ECDsa? ecdsa = certificate.GetECDsaPublicKey();
                bits = ecdsa?.KeySize;
            }

            DateTime notBefore = certificate.NotBefore.ToUniversalTime();
            DateTime notAfter = certificate.NotAfter.ToUniversalTime();
            string eligibility = now > notAfter ? "expired"
                : now < notBefore ? "not_yet_valid"
                : algorithm != "RSA" || bits is null or < MinRsaBits || !MaySign(certificate) ? "unsupported_key"
                : Eligible;
            return new CertificateSummary(
                stored.Sha256,
                CertificateText.CommonName(certificate.SubjectName),
                CertificateText.CommonName(certificate.IssuerName),
                serial,
                notBefore,
                notAfter,
                algorithm,
                bits is > 0 and <= 16384 ? bits : null,
                eligibility);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    /// <summary>A key usage extension, when present, must allow a signature.</summary>
    private static bool MaySign(X509Certificate2 certificate) =>
        certificate.Extensions.OfType<X509KeyUsageExtension>().All(
            usage => (usage.KeyUsages & (X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation)) != 0);
}
