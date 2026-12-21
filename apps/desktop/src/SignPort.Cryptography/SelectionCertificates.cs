// SPDX-License-Identifier: GPL-3.0-or-later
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
    string DocumentLabel,
    DateTime NotBefore,
    DateTime NotAfter,
    string KeyAlgorithm,
    byte[] Der,
    IReadOnlyList<byte[]> Intermediates)
{
    public override string ToString() => nameof(SelectableCertificate);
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

            if (!byHash.TryGetValue(summary.Sha256, out PublicCertificate? found))
            {
                continue;
            }

            offered.Add(new SelectableCertificate(
                summary.Sha256,
                summary.Subject,
                SelectionLabel.For(found.Der),
                summary.NotBefore,
                summary.NotAfter,
                summary.KeyAlgorithm,
                found.Der,
                SelectionChain.Intermediates(store.Chain(found))));
        }

        return offered;
    }
}

/// <summary>
/// The intermediates a signing selection may release: at most 10, and never a self-signed root. A certificate whose subject
/// and issuer names are the same is treated as a root and omitted without verifying its signature: omitting is the safe
/// direction, a certificate that is not self-issued (a cross-certificate included) is kept, and nothing here makes any certificate
/// trusted: the Hub and the Engine treat all of it as untrusted input.
/// </summary>
public static class SelectionChain
{
    public const int MaxIntermediates = 10;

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

            if (!SelfIssued(der))
            {
                kept.Add(der);
            }
        }

        return kept;
    }

    private static bool SelfIssued(byte[] der)
    {
        try
        {
            using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(der);
            return certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData);
        }
        catch (CryptographicException)
        {
            // Anything that cannot be read is not offered as an intermediate.
            return true;
        }
    }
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
