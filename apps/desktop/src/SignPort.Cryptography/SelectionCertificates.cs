// SPDX-License-Identifier: GPL-3.0-or-later
using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace SignPort.Cryptography;

/// <summary>
/// One certificate the selection window may offer (ADR-0021, ADR-0022). The holder is the minimized common name, shown only
/// inside the native window; the document label is display text built for the page and never an identity input; the DER and
/// the intermediates stay in the host until the user chose and the disclosure gate allowed it.
/// </summary>
public sealed record SelectableCertificate(
    string Sha256,
    string Holder,
    string Issuer,
    string DocumentLabel,
    DateTime NotBefore,
    DateTime NotAfter,
    string KeyAlgorithm,
    byte[] Der,
    IReadOnlyList<byte[]> Intermediates)
{
    /// <summary>
    /// False when a certificate of the chain has equal subject and issuer names and this host cannot show whether it is a self-signed
    /// root (RSA-PSS or another algorithm it does not verify): the contract says no root is released, so the certificate is never
    /// offered for a signing selection. Identification discloses no chain and is not affected.
    /// </summary>
    public bool ChainDeterminate { get; init; } = true;

    public override string ToString() => nameof(SelectableCertificate);
}

/// <summary>
/// The size limits of the closed selection result (common.schema.json DerBase64: 16384 base64 characters, so 12288 bytes; at most
/// ten intermediates). A certificate that would break them is never offered, and the result writer refuses to write one.
/// </summary>
public static class SelectionLimits
{
    public const int MaxDerBytes = 12288;

    public const int MaxIntermediates = 10;

    public static bool Fits(SelectableCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return IsDer(certificate.Der)
            && certificate.Intermediates.Count <= MaxIntermediates
            && certificate.Intermediates.All(IsDer);
    }

    /// <summary>The DerBase64 shape of common.schema.json: a DER SEQUENCE (first byte 0x30), at least 5 bytes (8 base64 characters) and at most 12288.</summary>
    public static bool IsDer(byte[] der)
    {
        ArgumentNullException.ThrowIfNull(der);
        return der.Length is >= 5 and <= MaxDerBytes && der[0] == 0x30;
    }
}

/// <summary>The certificates a selection may offer: eligible ones only, from public data, opening no private key.</summary>
public interface ISelectionProvider
{
    IReadOnlyList<SelectableCertificate> Eligible();
}

/// <summary>The product provider over the existing catalog: store metadata and public certificates only, no key and no secret.</summary>
public sealed class CatalogSelectionProvider(ICertificateStore store, TimeProvider time) : ISelectionProvider
{
    private const int MaxOffered = 50;

    public IReadOnlyList<SelectableCertificate> Eligible()
    {
        var catalog = new CertificateCatalog(store, time);
        // One pass over the store to index the public certificates; the catalog's own listing is the second. Never one pass per offer.
        Dictionary<string, PublicCertificate> byHash = [];
        foreach (PublicCertificate stored in store.WithPrivateKey())
        {
            byHash.TryAdd(stored.Sha256, stored);
        }

        var offered = new List<SelectableCertificate>();
        foreach (CertificateSummary summary in catalog.List(includeExpired: false))
        {
            if (summary.Eligibility != CertificateCatalog.Eligible || offered.Count >= MaxOffered)
            {
                continue;
            }

            if (!byHash.TryGetValue(summary.Sha256, out PublicCertificate? found) || found.Der.Length > SelectionLimits.MaxDerBytes)
            {
                continue;
            }

            IReadOnlyList<byte[]> issuers = store.Chain(found);
            offered.Add(new SelectableCertificate(
                summary.Sha256,
                summary.Subject,
                summary.Issuer,
                SelectionLabel.For(found.Der),
                summary.NotBefore,
                summary.NotAfter,
                summary.KeyAlgorithm,
                found.Der,
                SelectionChain.Intermediates(issuers))
            {
                ChainDeterminate = SelectionChain.Determinate(issuers),
            });
        }

        return offered;
    }
}

/// <summary>
/// The intermediates a signing selection may release: at most 10, each within the size limit, and never a self-signed root. A
/// certificate is a self-signed root only when its subject and issuer names are the same AND its signature verifies under its
/// own public key (<see cref="SelfSignedRoot"/>); a certificate that merely carries the same name (a key-rollover or other
/// cross-certificate signed by another key) is kept. Nothing here makes any certificate trusted: the Hub and the Engine treat all
/// of it as untrusted input.
/// </summary>
public static class SelectionChain
{
    public const int MaxIntermediates = SelectionLimits.MaxIntermediates;

    public static IReadOnlyList<byte[]> Intermediates(IReadOnlyList<byte[]> issuers)
    {
        ArgumentNullException.ThrowIfNull(issuers);
        var kept = new List<byte[]>();
        foreach (byte[] der in issuers)
        {
            if (kept.Count >= MaxIntermediates)
            {
                break;
            }

            if (SelectionLimits.IsDer(der) && SelfSignedRoot.Classify(der) == RootKind.Other)
            {
                kept.Add(der);
            }
        }

        return kept;
    }

    /// <summary>
    /// False if any certificate of the chain might be a self-signed root that is not shown to be one here (equal names, signature
    /// algorithm not verified). The contract omits roots, so such a chain is refused for signing rather than released with a root.
    /// </summary>
    public static bool Determinate(IReadOnlyList<byte[]> issuers)
    {
        ArgumentNullException.ThrowIfNull(issuers);
        return issuers.All(der => !SelectionLimits.IsDer(der) || SelfSignedRoot.Classify(der) != RootKind.Undetermined);
    }
}

/// <summary>What a certificate is for the purpose of building a signing selection's intermediates.</summary>
public enum RootKind
{
    /// <summary>The DER cannot be read as a certificate: it is never offered.</summary>
    Unreadable,

    /// <summary>The subject and issuer names are equal and the signature verifies under the certificate's own public key.</summary>
    SelfSigned,

    /// <summary>
    /// The names are equal but the signature algorithm is one this host does not verify (RSA-PSS, for instance): it may be a self-signed
    /// root, so a chain holding it is not released in a signing selection.
    /// </summary>
    Undetermined,

    /// <summary>Anything else: a readable certificate that is not verified here to be self-signed (cross-certificates, rollovers, unsupported signature algorithms).</summary>
    Other,
}

/// <summary>
/// The determination that a certificate is a self-signed root: the subject and issuer names are equal and the signature over the
/// TBSCertificate verifies with the certificate's own public key, using the platform's RSA and ECDSA verification (no primitive of
/// ours). A readable certificate whose names differ, or whose signature is shown not to verify under its own key, is
/// <see cref="RootKind.Other"/> and is kept. One with equal names whose signature algorithm is not verified here (RSA-PSS, for
/// instance) is <see cref="RootKind.Undetermined"/>: the contract releases no root, so a chain holding it is not released for signing.
/// </summary>
public static class SelfSignedRoot
{
    private const string RsaSha1 = "1.2.840.113549.1.1.5";
    private const string RsaSha256 = "1.2.840.113549.1.1.11";
    private const string RsaSha384 = "1.2.840.113549.1.1.12";
    private const string RsaSha512 = "1.2.840.113549.1.1.13";
    private const string EcdsaSha256 = "1.2.840.10045.4.3.2";
    private const string EcdsaSha384 = "1.2.840.10045.4.3.3";
    private const string EcdsaSha512 = "1.2.840.10045.4.3.4";

    public static RootKind Classify(byte[] der)
    {
        ArgumentNullException.ThrowIfNull(der);
        try
        {
            using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(der);
            bool selfNamed = certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData);
            if (!selfNamed)
            {
                return RootKind.Other;
            }

            return Verifies(der, certificate) switch
            {
                Check.Verified => RootKind.SelfSigned,
                Check.Unsupported => RootKind.Undetermined,
                _ => RootKind.Other,
            };
        }
        catch (CryptographicException)
        {
            return RootKind.Unreadable;
        }
    }

    private enum Check
    {
        Verified,
        Failed,
        Unsupported,
    }

    private static Check Verifies(byte[] der, X509Certificate2 certificate)
    {
        try
        {
            AsnReader outer = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
            ReadOnlyMemory<byte> tbs = outer.ReadEncodedValue();
            string algorithm = outer.ReadSequence().ReadObjectIdentifier();
            byte[] signature = outer.ReadBitString(out int unusedBits);
            if (unusedBits != 0)
            {
                return Check.Failed;
            }

            switch (algorithm)
            {
                case RsaSha1 or RsaSha256 or RsaSha384 or RsaSha512:
                    using (RSA? rsa = PublicKey(certificate.GetRSAPublicKey))
                    {
                        // No usable RSA key (an RSA-PSS key, a key the platform cannot import): not shown to be anything, so Unsupported.
                        return rsa is null
                            ? Check.Unsupported
                            : rsa.VerifyData(tbs.Span, signature, HashOf(algorithm), RSASignaturePadding.Pkcs1) ? Check.Verified : Check.Failed;
                    }

                case EcdsaSha256 or EcdsaSha384 or EcdsaSha512:
                    using (ECDsa? ecdsa = PublicKey(certificate.GetECDsaPublicKey))
                    {
                        return ecdsa is null
                            ? Check.Unsupported
                            : ecdsa.VerifyData(tbs.Span, signature, HashOf(algorithm), DSASignatureFormat.Rfc3279DerSequence) ? Check.Verified : Check.Failed;
                    }

                default:
                    return Check.Unsupported;
            }
        }
        catch (AsnContentException)
        {
            // The loader accepted a certificate this strict DER reader cannot parse: not shown to be anything, so Unsupported.
            return Check.Unsupported;
        }
        catch (CryptographicException)
        {
            return Check.Failed;
        }
        catch (NotSupportedException)
        {
            // A platform that cannot verify this key type (PlatformNotSupportedException included): not shown to be a root nor to be
            // anything else, so the chain is not released for signing.
            return Check.Unsupported;
        }
    }

    /// <summary>The public key, or null when the platform has none of this type or cannot import it.</summary>
    private static T? PublicKey<T>(Func<T?> get)
        where T : class, IDisposable
    {
        try
        {
            return get();
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private static HashAlgorithmName HashOf(string algorithm) => algorithm switch
    {
        RsaSha1 => HashAlgorithmName.SHA1,
        RsaSha256 or EcdsaSha256 => HashAlgorithmName.SHA256,
        RsaSha384 or EcdsaSha384 => HashAlgorithmName.SHA384,
        _ => HashAlgorithmName.SHA512,
    };
}

/// <summary>
/// The label a page may receive after an identification (ADR-0021 point 5): the kind and the document number masked so that at
/// most three digits are visible, never the name. DISPLAY TEXT ONLY: it is taken from the trailing digits of the common name
/// and is never an identity input; the Hub and the Engine take identity from the validated certificate and nothing else.
/// </summary>
public static partial class SelectionLabel
{
    public const string Plain = "Certificado digital";

    [GeneratedRegex(@":(?<digits>[0-9]{11}|[0-9]{14})\z", RegexOptions.CultureInvariant)]
    private static partial Regex Trailing();

    public static string For(byte[] der)
    {
        ArgumentNullException.ThrowIfNull(der);
        try
        {
            using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(der);
            foreach (X500RelativeDistinguishedName part in certificate.SubjectName.EnumerateRelativeDistinguishedNames(reversed: false))
            {
                if (!part.HasMultipleElements && part.GetSingleElementType().Value == "2.5.4.3")
                {
                    return From(part.GetSingleElementValue() ?? "");
                }
            }
        }
        catch (CryptographicException)
        {
        }

        return Plain;
    }

    public static string From(string commonName)
    {
        ArgumentNullException.ThrowIfNull(commonName);
        Match match = Trailing().Match(commonName);
        if (!match.Success)
        {
            return Plain;
        }

        string digits = match.Groups["digits"].Value;
        return digits.Length == 11
            ? string.Create(CultureInfo.InvariantCulture, $"e-CPF ***.***.{digits[6..9]}-**")
            : "e-CNPJ **.***.***/****-**";
    }
}
