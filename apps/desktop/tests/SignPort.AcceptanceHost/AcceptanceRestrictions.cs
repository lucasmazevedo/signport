// SPDX-License-Identifier: GPL-3.0-or-later
// What the synthetic acceptance host of ADR-0023 adds to the real parts: it replaces none of them, it only refuses
// more. No window and no platform call here, so that the portable tests compile and exercise it.
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SignPort.Contracts;
using SignPort.Core;
using SignPort.Cryptography;
using SignPort.Security;

namespace SignPort.AcceptanceHost;

/// <summary>The one certificate the campaign may show and sign with, and until when. Written by the registration script.</summary>
internal sealed record Campaign(string CertificateSha256, DateTimeOffset ExpiresAt)
{
    private static readonly TimeSpan Longest = TimeSpan.FromHours(24);

    public static Campaign? Load(string path, TimeProvider time)
    {
        if (!File.Exists(path)
            || !StrictJson.TryParse(File.ReadAllBytes(path), maxDepth: 2, out JsonElement root)
            || Member(root, "certificateSha256") is not { } certificate
            || !DateTimeOffset.TryParse(
                Member(root, "expiresAt"), System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal, out DateTimeOffset until))
        {
            return null;
        }

        TimeSpan left = until - time.GetUtcNow();
        return left > TimeSpan.Zero && left <= Longest ? new Campaign(certificate, until) : null;
    }

    private static string? Member(JsonElement root, string name) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty(name, out JsonElement value)
        && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}

/// <summary>
/// The marker a test certificate carries in its subject and in its issuer: one organizational unit, exactly. A
/// certificate of a public authority names that authority as issuer and so never qualifies. It protects against an
/// operator's mistake and is not a security control, since anyone can issue such a certificate.
/// </summary>
internal static class SyntheticMarker
{
    public const string OrganizationalUnit = "SIGNPORT-SYNTHETIC";

    private const string OrganizationalUnitOid = "2.5.4.11";

    public static bool IsOn(byte[] der)
    {
        try
        {
            using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(der);
            return Marks(certificate.SubjectName) && Marks(certificate.IssuerName);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool Marks(X500DistinguishedName name) =>
        name.EnumerateRelativeDistinguishedNames().Any(part =>
            !part.HasMultipleElements
            && part.GetSingleElementType().Value == OrganizationalUnitOid
            && part.GetSingleElementValue() == OrganizationalUnit);
}

/// <summary>The bounds of a campaign, asked again at every use.</summary>
internal sealed class Bounds(Campaign campaign, Func<bool> onlyLoopbackTrust, TimeProvider time)
{
    public bool Allows(string certificateSha256) =>
        certificateSha256 == campaign.CertificateSha256 && time.GetUtcNow() < campaign.ExpiresAt && onlyLoopbackTrust();

    /// <summary>A development Hub reached as localhost, and nothing else.</summary>
    public static bool IsLoopbackIssuer(string value) =>
        Uri.TryCreate(value, UriKind.Absolute, out Uri? issuer) && issuer.Scheme == Uri.UriSchemeHttps && issuer.Host == "localhost";
}

/// <summary>The selection window offers only the pinned, marked certificate.</summary>
internal sealed class PinnedSelection(Bounds bounds, ISelectionProvider certificates) : ISelectionProvider
{
    public IReadOnlyList<SelectableCertificate> Eligible() =>
        [.. certificates.Eligible().Where(found => bounds.Allows(found.Sha256) && SyntheticMarker.IsOn(found.Der))];
}

/// <summary>Refuses before the pipeline sees the command; everything it lets through is verified as usual.</summary>
internal sealed class PinnedSigner(Bounds bounds, Func<string, byte[]?> publicCertificate, ISigner pipeline, HostLog log) : ISigner
{
    public SigningResult Execute(string requestId, SignHashCommand command, CancellationToken cancel)
    {
        // The consume request goes to the pinned issuer, so one foreign record in the store refuses everything.
        if (!bounds.Allows(command.CertificateSha256)
            || publicCertificate(command.CertificateSha256) is not { } der
            || !SyntheticMarker.IsOn(der))
        {
            log.Write(HostEvent.Authorization, "OUTSIDE_CAMPAIGN", requestId);
            return new SigningResult(ErrorCodes.DriverUnavailable, null);
        }

        return pipeline.Execute(requestId, command, cancel);
    }
}
