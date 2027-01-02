// SPDX-License-Identifier: GPL-3.0-or-later
// What the pilot host of ADR-0025 adds to the real parts: it replaces none of them, it only refuses more. No window
// and no platform call here, so that the portable tests compile and exercise it.
using System.Formats.Asn1;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using SignPort.Contracts;
using SignPort.Core;
using SignPort.Cryptography;
using SignPort.Security;

namespace SignPort.PilotHost;

/// <summary>
/// One certificate, one test document, one installation and one machine, for at most four hours. Written by the
/// registration script; a file that says anything else is no session.
/// </summary>
internal sealed partial record PilotSession(
    string CertificateSha256,
    string DocumentSha256,
    string IncrementSha256,
    string AttributesSha256,
    string InstanceId,
    string Issuer,
    string Machine,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt)
{
    public static readonly TimeSpan Longest = TimeSpan.FromHours(4);
    public static readonly TimeSpan Skew = TimeSpan.FromSeconds(30);
    private const int MaxBytes = 4096;
    private const int Members = 9;

    public static PilotSession? Load(string path, TimeProvider time)
    {
        var file = new FileInfo(path);
        if (!file.Exists || file.Length > MaxBytes
            || !StrictJson.TryParse(File.ReadAllBytes(path), maxDepth: 2, out JsonElement root)
            || root.ValueKind != JsonValueKind.Object
            || root.EnumerateObject().Count() != Members
            || Hex(root, "certificateSha256") is not { } certificate
            || Hex(root, "documentSha256") is not { } document
            || Hex(root, "machine") is not { } machine
            || Hex(root, "incrementSha256") is not { } increment
            || Hex(root, "attributesSha256") is not { } policy
            || Text(root, "instanceId") is not { Length: > 0 } instance
            || Text(root, "issuer") is not { } issuer
            || !Bounds.IsLoopbackIssuer(issuer)
            || Instant(root, "createdAt") is not { } created
            || Instant(root, "expiresAt") is not { } expires)
        {
            return null;
        }

        DateTimeOffset now = time.GetUtcNow();
        TimeSpan lifetime = expires - created;
        return lifetime > TimeSpan.Zero && lifetime <= Longest && created <= now + Skew && now < expires
            ? new PilotSession(certificate, document, increment, policy, instance, issuer, machine, created, expires)
            : null;
    }

    private static string? Text(JsonElement root, string name) =>
        root.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static string? Hex(JsonElement root, string name) =>
        Text(root, name) is { } value && Sha256Hex().IsMatch(value) ? value : null;

    private static DateTimeOffset? Instant(JsonElement root, string name) =>
        DateTimeOffset.TryParseExact(
            Text(root, name), "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset instant)
            ? instant
            : null;

    [GeneratedRegex(@"^[0-9a-f]{64}\z")]
    private static partial Regex Sha256Hex();
}

/// <summary>
/// Closed while empty: only a certificate marked synthetic is offered, reviewed or used. Opening it for one real
/// certificate, and for no other, is a reviewed change of these two lines to what "pilot.ps1 authorize" prints, made with
/// the maintainer's authorization for that use (ADR-0025). pilot.ps1 reads the first line too, and only to know whether it
/// is empty.
/// </summary>
internal static class PilotGate
{
    /// <summary>An HMAC under a secret that never leaves the maintainer's Windows: it tells nobody which certificate.</summary>
    public static string AuthorizedCommitment => "07fb11a1c80f0893182e92ccee45b076af8eec7e8b3bd9d83795a09401a798b1";

    /// <summary>When the authorization ends, in UTC (yyyy-MM-ddTHH:mm:ssZ).</summary>
    public static string AuthorizedUntil => "2027-01-04T23:48:54Z";

    /// <summary>By the decoded attribute, not by the text of the name, where a holder's name could imitate it.</summary>
    public static bool IsSynthetic(X509Certificate2 certificate) =>
        certificate.SubjectName.EnumerateRelativeDistinguishedNames().Any(
            part => !part.HasMultipleElements
                && part.GetSingleElementType().Value == OrganizationalUnit
                && part.GetSingleElementValue() == Marker);

    private const string OrganizationalUnit = "2.5.4.11";
    private const string Marker = "SIGNPORT-SYNTHETIC";
}

/// <summary>The private half of the authorization, on this machine.</summary>
internal interface IPilotAuthorizationStore
{
    byte[]? Secret();

    bool Spent();

    /// <summary>Marks the authorization as used, once: false when it already was, or when the mark cannot be written.</summary>
    bool Spend();

    /// <summary>Takes the mark back, only when no signature left the host.</summary>
    void Return();
}

/// <summary>
/// The authorization for one real certificate, in two halves. The reviewed commit holds the HMAC-SHA-256 of the
/// certificate's fingerprint, this machine and the end of the authorization; the secret key of that HMAC stays here. Without
/// the secret the commit names nobody, even to who has the certificate; with another certificate, machine, date or secret
/// the HMAC is another one, so nothing written on this machine changes which certificate is authorized.
/// </summary>
internal sealed class PilotAuthorization(string commitment, string until, IPilotAuthorizationStore store)
{
    public const int SecretBytes = 32;
    public const string Format = "yyyy-MM-dd'T'HH:mm:ss'Z'";
    public static readonly TimeSpan LongestSession = TimeSpan.FromHours(1);
    public static readonly TimeSpan LongestValidity = TimeSpan.FromHours(72);

    public static string Commit(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> certificate, string machine, DateTimeOffset until) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(secret, Encoding.ASCII.GetBytes(string.Join(
            '\n', "signport-pilot-v2", Convert.ToHexStringLower(SHA256.HashData(certificate)), machine,
            until.UtcDateTime.ToString(Format, CultureInfo.InvariantCulture)))));

    public bool Covers(X509Certificate2 certificate, string? machine, DateTimeOffset now) =>
        End() is { } end && now < end && end - now <= LongestValidity && machine is not null && Matches(certificate, machine, end)
        && !store.Spent();

    /// <summary>For a session: an hour at most, and none of it after the authorization.</summary>
    public bool Covers(X509Certificate2 certificate, string? machine, DateTimeOffset now, PilotSession session) =>
        session.ExpiresAt - session.CreatedAt <= LongestSession && End() is { } end && session.ExpiresAt <= end
        && Covers(certificate, machine, now);

    public bool Spend() => store.Spend();

    public void Return() => store.Return();

    private DateTimeOffset? End() =>
        commitment.Length == 2 * SHA256.HashSizeInBytes && DateTimeOffset.TryParseExact(
            until, Format, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out DateTimeOffset end)
            ? end
            : null;

    private bool Matches(X509Certificate2 certificate, string machine, DateTimeOffset end)
    {
        byte[]? secret = null;
        try
        {
            secret = store.Secret();
            return secret is { Length: SecretBytes } && CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(Commit(secret, certificate.RawData, machine, end)), Encoding.ASCII.GetBytes(commitment));
        }
        catch (Exception exception) when (exception is CryptographicException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }
}

/// <summary>The bounds of the session, asked again at every use. <c>certificate</c> gives the DER in the store.</summary>
internal sealed class Bounds(
    PilotSession session, Func<TrustSnapshot> trust, Func<string?> machine, Func<string, byte[]?> certificate, TimeProvider time,
    PilotAuthorization authorization)
{
    private readonly long started = time.GetTimestamp();
    private readonly TimeSpan left = session.ExpiresAt - time.GetUtcNow();
    private bool spent;

    public PilotSession Session => session;

    public bool Allows(string certificateSha256)
    {
        // The wall clock may be turned back; the time already spent in this process may not.
        DateTimeOffset now = time.GetUtcNow();
        if (certificateSha256 != session.CertificateSha256 || now >= session.ExpiresAt || now < session.CreatedAt - PilotSession.Skew
            || time.GetElapsedTime(started) >= left || machine() != session.Machine
            || !Admits(certificate(certificateSha256), now))
        {
            return false;
        }

        try
        {
            // One installation, the one the session names: a second record in the store refuses everything.
            return trust().Instances is [{ } only] && only.InstanceId == session.InstanceId && only.Issuer == session.Issuer;
        }
        catch (TrustStoreException)
        {
            return false;
        }
    }

    /// <summary>
    /// Right before the pipeline: a synthetic certificate needs nothing; a real one gives its only use, and gives it back
    /// only by <see cref="Return"/>.
    /// </summary>
    public bool Spend()
    {
        if (IsSynthetic())
        {
            return true;
        }

        if (!authorization.Spend())
        {
            return false;
        }

        return spent = true;
    }

    /// <summary>Only what this instance spent: never the mark of an earlier use.</summary>
    public void Return()
    {
        if (spent)
        {
            authorization.Return();
            spent = false;
        }
    }

    private bool IsSynthetic() => Parsed(certificate(session.CertificateSha256), PilotGate.IsSynthetic);

    private bool Admits(byte[]? der, DateTimeOffset now) => Parsed(
        der, found => PilotGate.IsSynthetic(found) || authorization.Covers(found, session.Machine, now, session));

    private static bool Parsed(byte[]? der, Func<X509Certificate2, bool> rule)
    {
        if (der is null)
        {
            return false;
        }

        try
        {
            using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(der);
            return rule(certificate);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>A development Hub reached as localhost, and nothing else.</summary>
    public static bool IsLoopbackIssuer(string value) =>
        Uri.TryCreate(value, UriKind.Absolute, out Uri? issuer) && issuer.Scheme == Uri.UriSchemeHttps && issuer.Host == "localhost";
}

/// <summary>The selection window offers only the pinned certificate.</summary>
internal sealed class PinnedSelection(Bounds bounds, ISelectionProvider certificates) : ISelectionProvider
{
    public IReadOnlyList<SelectableCertificate> Eligible() =>
        [.. certificates.Eligible().Where(found => bounds.Allows(found.Sha256))];
}

/// <summary>
/// What the window returns is asked again: a session that ended while it was open discloses nothing. A selection
/// authorization may live for two minutes, so a session with less than that left selects nothing either.
/// </summary>
internal sealed class PinnedPrompt(Bounds bounds, ISelectionPrompt window, TimeProvider time) : ISelectionPrompt
{
    private static readonly TimeSpan Margin = TimeSpan.FromMinutes(2);

    public string? Choose(SelectionRequest request, CancellationToken cancel)
    {
        if (bounds.Session.ExpiresAt - time.GetUtcNow() < Margin)
        {
            return null;
        }

        return window.Choose(request, cancel) is { } chosen && bounds.Allows(chosen) ? chosen : null;
    }
}

/// <summary>The signature policy of the signed attributes, decoded for a person to read.</summary>
internal sealed record SignaturePolicyValue(string Oid, string Sha256, string Uri);

/// <summary>What the person approves before a session exists.</summary>
internal sealed record PreparationReview(
    byte[] Increment, string IncrementSha256, string AttributesSha256, SignaturePolicyValue Policy);

/// <summary>
/// The proof, from bytes alone, that the digest an authorization asks to sign is over the authorized document and
/// nothing else a person would see: the signed attributes hash to the digest and are exactly those approved for the
/// pilot's certificate and policy; their messageDigest covers the whole prepared PDF but its empty signature; the
/// prepared PDF begins with exactly the authorized document; and the revision appended to it is, byte for byte, the
/// one approved for this document, with only the values that change between preparations left out. The files are
/// untrusted; only the hashes decide.
/// </summary>
internal static partial class PreparationBinding
{
    private const string ContentTypeOid = "1.2.840.113549.1.9.3";
    private const string DataOid = "1.2.840.113549.1.7.1";
    private const string MessageDigestOid = "1.2.840.113549.1.9.4";
    private const string PolicyAttributeOid = "1.2.840.113549.1.9.16.2.15";
    private const string SigningCertificateOid = "1.2.840.113549.1.9.16.2.47";
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
    private const string PolicyUriOid = "1.2.840.113549.1.9.16.5.1";

    // ICP-Brasil AD-RB PAdES 1.3, as pinned in docs/references/icp-brasil/sources.json: never taken from the Engine.
    private const string OfficialPolicyOid = "2.16.76.1.7.1.11.1.3";
    private const string OfficialPolicyHash = "23e4be4b9b362172e4ebb0e72b86a133ece5aad843d8651c6e38a0ba3f08fc60";
    private const string PolicyUri = "http://politicas.icpbrasil.gov.br/PA_PAdES_AD_RB_v1_3.der";

    // The private-use policy of the synthetic laboratory, approved only for a certificate marked synthetic.
    private const string SyntheticPolicyOid = "2.999.7.1.11.1.3";

    private const int EntryLength = 20;
    private const int MaxRevisions = 64;

    // Every name the approved revision may use. An action, a script, another kind of annotation or an appearance
    // would need a name that is not here.
    private static readonly HashSet<string> Names = new(
        [
            "Type", "Catalog", "Pages", "AcroForm", "Page", "MediaBox", "Contents", "Resources", "Font", "F1", "Parent",
            "Annots", "ModDate", "Producer", "Fields", "SigFlags", "FT", "Sig", "T", "Annot", "Subtype", "Widget", "F",
            "Rect", "P", "V", "ByteRange", "Filter", "PBAD_PAdES", "SubFilter", "PBAD.PAdES", "M", "Root", "Info", "ID",
            "Size", "Prev",
        ],
        StringComparer.Ordinal);

    public static bool Holds(byte[] prepared, byte[] signedAttributes, PilotSession session, string digestB64)
    {
        var digest = new byte[SHA256.HashSizeInBytes];
        if (!Convert.TryFromBase64String(digestB64, digest, out int written) || written != digest.Length
            || !SHA256.HashData(signedAttributes).AsSpan().SequenceEqual(digest)
            || Covered(prepared) is not { } gap
            || Read(signedAttributes) is not { } attributes
            || attributes.CertificateSha256 != session.CertificateSha256
            || attributes.Sha256 != session.AttributesSha256
            || DocumentLength(prepared.AsSpan(0, gap.Start), session.DocumentSha256) is not { } length
            || Increment(prepared, length) is not { } increment
            || Sha(increment) != session.IncrementSha256)
        {
            return false;
        }

        using var content = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        content.AppendData(prepared.AsSpan(0, gap.Start));
        content.AppendData(prepared.AsSpan(gap.End));
        return content.GetHashAndReset().AsSpan().SequenceEqual(attributes.MessageDigest);
    }

    /// <summary>
    /// A preparation a person may approve for a certificate: every check of <see cref="Holds"/> that needs no session,
    /// the certificate's own issuer and serial number in the attributes, and the synthetic policy only for a
    /// certificate marked synthetic.
    /// </summary>
    public static PreparationReview? Review(
        byte[] prepared, byte[] signedAttributes, string documentSha256, X509Certificate2 certificate,
        Func<X509Certificate2, bool> authorized)
    {
        if (!(PilotGate.IsSynthetic(certificate) || authorized(certificate))
            || Covered(prepared) is not { } gap
            || Read(signedAttributes) is not { } attributes
            || attributes.CertificateSha256 != Sha(certificate.RawData)
            || !attributes.Issuer.AsSpan().SequenceEqual(certificate.IssuerName.RawData)
            || !attributes.Serial.AsSpan().SequenceEqual(certificate.SerialNumberBytes.Span)
            || attributes.Policy.Oid == SyntheticPolicyOid && !PilotGate.IsSynthetic(certificate)
            || DocumentLength(prepared.AsSpan(0, gap.Start), documentSha256) is not { } length
            || Increment(prepared, length) is not { } increment)
        {
            return null;
        }

        var session = new PilotSession(
            attributes.CertificateSha256, documentSha256, Sha(increment), attributes.Sha256, "review", "review",
            "review", default, default);
        return Holds(prepared, signedAttributes, session, Convert.ToBase64String(SHA256.HashData(signedAttributes)))
            ? new PreparationReview(increment, session.IncrementSha256, attributes.Sha256, attributes.Policy)
            : null;
    }

    /// <summary>The times the preparation shows to whoever opens the file, which the hash leaves out.</summary>
    public static (DateTimeOffset Signed, DateTimeOffset Modified)? Times(byte[] prepared)
    {
        string text = Encoding.Latin1.GetString(prepared);
        MatchCollection signed = SigningDate().Matches(text);
        MatchCollection modified = ModificationDate().Matches(text);
        return signed.Count > 0 && modified.Count > 0
            && Moment(signed[^1]) is { } m && Moment(modified[^1]) is { } changed
            ? (m, changed)
            : null;
    }

    private static DateTimeOffset? Moment(Match date)
    {
        if (!DateTime.TryParseExact(
            date.Groups[1].ValueSpan, "yyyyMMddHHmmss", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime at)
            || at.Year is < 2000 or > 2100)
        {
            return null;
        }

        var offset = TimeSpan.Zero;
        if (date.Groups[2].Success)
        {
            int hours = int.Parse(date.Groups[3].ValueSpan, CultureInfo.InvariantCulture);
            int minutes = int.Parse(date.Groups[4].ValueSpan, CultureInfo.InvariantCulture);
            if (hours > 13 || minutes > 59)
            {
                return null;
            }

            offset = new TimeSpan(hours, minutes, 0) * (date.Groups[2].Value == "3" ? 1 : -1);
        }

        return new DateTimeOffset(at, offset);
    }

    private static string Sha(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    /// <summary>The unsigned gap of the last ByteRange, when it covers everything else and holds only zeros.</summary>
    private static (int Start, int End)? Covered(byte[] prepared)
    {
        string text = Encoding.Latin1.GetString(prepared);
        int at = text.LastIndexOf("/ByteRange", StringComparison.Ordinal);
        if (at < 0)
        {
            return null;
        }

        Match match = ByteRange().Match(text, at);
        if (!match.Success
            || Number(match.Groups[1].ValueSpan) is not { } start
            || Number(match.Groups[2].ValueSpan) is not { } end
            || Number(match.Groups[3].ValueSpan) is not { } rest
            || start <= 0 || end > prepared.Length || end - 2 <= start || (long)end + rest != prepared.Length
            || prepared[start] != '<' || prepared[end - 1] != '>'
            || prepared.AsSpan(start + 1, end - start - 2).IndexOfAnyExcept((byte)'0') >= 0)
        {
            return null;
        }

        return (start, end);
    }

    private static int? Number(ReadOnlySpan<char> digits) =>
        int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out int value) ? value : null;

    /// <summary>
    /// The appended revision with the empty signature and the values of one preparation left out: the ByteRange, the
    /// dates, the identifiers, the field name and the offsets. Each of them must appear exactly once in its own form,
    /// and each offset is checked first: a cross-reference entry points at its own object inside this revision, and
    /// startxref at this table. A revision with a stream, an escaped name or a name outside the list is none.
    /// </summary>
    private static byte[]? Increment(byte[] prepared, int documentLength)
    {
        if (Covered(prepared) is not { } gap || gap.Start <= documentLength)
        {
            return null;
        }

        string text = Encoding.Latin1.GetString(prepared);
        int table = text.LastIndexOf("\nxref\n", StringComparison.Ordinal) + 1;
        if (table <= gap.End)
        {
            return null;
        }

        Match tail = StartXref().Match(text, table);
        if (!tail.Success || Number(tail.Groups[1].ValueSpan) != table || Offsets(text, table, documentLength) is not { } offsets)
        {
            return null;
        }

        var masked = new StringBuilder(text);
        foreach (int offset in offsets)
        {
            masked.Remove(offset, 10).Insert(offset, "0000000000");
        }

        // Only digits of equal width changed so far: positions before the table still hold.
        string? entries = masked.ToString(table, text.Length - table);
        string? body = text[documentLength..gap.Start] + "<>" + text[gap.End..table];
        body = Only(ByteRangeWithPadding(), body, "/ByteRange []");
        body = Only(SigningDate(), body, "/M ()");
        body = Only(ModificationDate(), body, "/ModDate ()");
        body = Only(FieldName(), body, "/T ()");
        entries = Only(FileId(), entries, "/ID []");
        entries = Only(StartXref(), entries, "startxref\n0\n%%EOF\n");
        if (body is null || entries is null)
        {
            return null;
        }

        string revision = body + entries;
        return revision.Contains('#', StringComparison.Ordinal)
            || revision.Contains("stream", StringComparison.Ordinal)
            || Name().Matches(revision).Any(found => !Names.Contains(found.Groups[1].Value))
            ? null
            : Encoding.Latin1.GetBytes(revision);
    }

    private static string? Only(Regex value, string? text, string left) =>
        text is not null && value.Count(text) == 1 ? value.Replace(text, left) : null;

    /// <summary>Where each in-use offset of the final table is written; null unless every one of them is right.</summary>
    private static List<int>? Offsets(string text, int table, int documentLength)
    {
        var written = new List<int>();
        int at = table + "xref\n".Length;
        while (Subsection().Match(text, at) is { Success: true } head)
        {
            if (Number(head.Groups[1].ValueSpan) is not { } first || Number(head.Groups[2].ValueSpan) is not { } count || count > 64)
            {
                return null;
            }

            at += head.Length;
            for (int i = 0; i < count; i++, at += EntryLength)
            {
                if (at + EntryLength > text.Length || Entry().Match(text, at) is not { Success: true } entry)
                {
                    return null;
                }

                if (entry.Groups[3].Value != "n")
                {
                    // Only the head of the free list: the revision frees nothing of the document.
                    if (first + i != 0)
                    {
                        return null;
                    }

                    continue;
                }

                string header = $"{first + i} {Number(entry.Groups[2].ValueSpan)} obj";
                if (Number(entry.Groups[1].ValueSpan) is not { } offset || offset < documentLength || offset >= table
                    || text[offset - 1] != '\n' || string.CompareOrdinal(text, offset, header, 0, header.Length) != 0)
                {
                    return null;
                }

                written.Add(at);
            }
        }

        return string.CompareOrdinal(text, at, "trailer\n", 0, "trailer\n".Length) == 0 ? written : null;
    }

    private sealed record SignedValues(
        byte[] MessageDigest, string CertificateSha256, byte[] Issuer, byte[] Serial, string Sha256,
        SignaturePolicyValue Policy);

    /// <summary>
    /// The four attributes the Engine writes, each once: data content, the message digest, a known signature policy
    /// and the signing certificate. Their hash covers the last two whole.
    /// </summary>
    private static SignedValues? Read(byte[] signedAttributes)
    {
        try
        {
            var reader = new AsnReader(signedAttributes, AsnEncodingRules.DER);
            AsnReader set = reader.ReadSetOf();
            reader.ThrowIfNotEmpty();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            byte[]? message = null;
            byte[]? policy = null;
            byte[]? certificate = null;
            while (set.HasData)
            {
                AsnReader attribute = set.ReadSequence();
                string type = attribute.ReadObjectIdentifier();
                AsnReader values = attribute.ReadSetOf();
                attribute.ThrowIfNotEmpty();
                if (!seen.Add(type))
                {
                    return null;
                }

                switch (type)
                {
                    case ContentTypeOid when values.ReadObjectIdentifier() == DataOid:
                        break;
                    case MessageDigestOid:
                        message = values.ReadOctetString();
                        break;
                    case PolicyAttributeOid:
                        policy = values.ReadEncodedValue().ToArray();
                        break;
                    case SigningCertificateOid:
                        certificate = values.ReadEncodedValue().ToArray();
                        break;
                    default:
                        return null;
                }

                values.ThrowIfNotEmpty();
            }

            if (seen.Count != 4 || message is null || policy is null || certificate is null
                || Policy(policy) is not { } known)
            {
                return null;
            }

            // signingCertificateV2 with one certificate, the default hash (SHA-256) and its issuer and serial number.
            var outer = new AsnReader(certificate, AsnEncodingRules.DER);
            AsnReader signing = outer.ReadSequence();
            AsnReader certificates = signing.ReadSequence();
            signing.ThrowIfNotEmpty();
            AsnReader first = certificates.ReadSequence();
            certificates.ThrowIfNotEmpty();
            byte[] hash = first.ReadOctetString();
            AsnReader issuerSerial = first.ReadSequence();
            first.ThrowIfNotEmpty();
            AsnReader names = issuerSerial.ReadSequence();
            AsnReader directory = names.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 4, isConstructed: true));
            byte[] issuer = directory.ReadEncodedValue().ToArray();
            directory.ThrowIfNotEmpty();
            names.ThrowIfNotEmpty();
            byte[] serial = issuerSerial.ReadIntegerBytes().ToArray();
            issuerSerial.ThrowIfNotEmpty();
            return new SignedValues(
                message, Convert.ToHexStringLower(hash), issuer, serial, Sha([.. policy, .. certificate]), known);
        }
        catch (AsnContentException)
        {
            return null;
        }
    }

    /// <summary>The official policy with its pinned hash, or the synthetic one; one qualifier, the policy address.</summary>
    private static SignaturePolicyValue? Policy(byte[] encoded)
    {
        var reader = new AsnReader(encoded, AsnEncodingRules.DER);
        AsnReader policy = reader.ReadSequence();
        string oid = policy.ReadObjectIdentifier();
        AsnReader digest = policy.ReadSequence();
        AsnReader algorithm = digest.ReadSequence();
        if (algorithm.ReadObjectIdentifier() != Sha256Oid)
        {
            return null;
        }

        algorithm.ThrowIfNotEmpty();
        string hash = Convert.ToHexStringLower(digest.ReadOctetString());
        digest.ThrowIfNotEmpty();
        AsnReader qualifiers = policy.ReadSequence();
        policy.ThrowIfNotEmpty();
        AsnReader qualifier = qualifiers.ReadSequence();
        qualifiers.ThrowIfNotEmpty();
        if (qualifier.ReadObjectIdentifier() != PolicyUriOid)
        {
            return null;
        }

        string uri = qualifier.ReadCharacterString(UniversalTagNumber.IA5String);
        qualifier.ThrowIfNotEmpty();
        return uri == PolicyUri && (oid == SyntheticPolicyOid || oid == OfficialPolicyOid && hash == OfficialPolicyHash)
            ? new SignaturePolicyValue(oid, hash, uri)
            : null;
    }

    /// <summary>The length of the revision ending before the signature that is exactly the authorized document.</summary>
    private static int? DocumentLength(ReadOnlySpan<byte> prepared, string documentSha256)
    {
        ReadOnlySpan<byte> marker = "%%EOF"u8;
        using var hashed = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        int done = 0;
        int from = 0;
        for (int seen = 0; seen < MaxRevisions && prepared[from..].IndexOf(marker) is var found and >= 0; seen++)
        {
            int end = from + found + marker.Length;
            for (int eol = 0; eol <= 2 && end + eol <= prepared.Length; eol++)
            {
                hashed.AppendData(prepared[done..(end + eol)]);
                done = end + eol;
                if (Convert.ToHexStringLower(hashed.GetCurrentHash()) == documentSha256)
                {
                    return done;
                }
            }

            from = end;
        }

        return null;
    }

    [GeneratedRegex(@"\G/ByteRange\s*\[\s*0\s+(\d{1,10})\s+(\d{1,10})\s+(\d{1,10})\s*\]")]
    private static partial Regex ByteRange();

    [GeneratedRegex(@"/ByteRange \[0 \d{1,10} \d{1,10} \d{1,10}\] *")]
    private static partial Regex ByteRangeWithPadding();

    [GeneratedRegex(@"/M \(D\\072(\d{14})Z\)")]
    private static partial Regex SigningDate();

    [GeneratedRegex(@"/ModDate \(D\\072(\d{14})(?:Z|\\05([35])(\d\d)\\047(\d\d)\\047)\)")]
    private static partial Regex ModificationDate();

    [GeneratedRegex(@"/T \(SignPort\\055[0-9a-f]{32}\)")]
    private static partial Regex FieldName();

    [GeneratedRegex(@"/ID \[ <[0-9a-f]{32}> <[0-9a-f]{32}> \]")]
    private static partial Regex FileId();

    [GeneratedRegex(@"startxref\n(\d{1,10})\n%%EOF\n\z")]
    private static partial Regex StartXref();

    [GeneratedRegex(@"\G(\d{1,10}) (\d{1,4})\n")]
    private static partial Regex Subsection();

    [GeneratedRegex(@"\G(\d{10}) (\d{5}) ([nf]) \n")]
    private static partial Regex Entry();

    [GeneratedRegex(@"/([^\s/<>\[\]()]*)")]
    private static partial Regex Name();
}

/// <summary>
/// Refuses before the pipeline sees the command, and so before any window: outside the session, another document, or
/// no proof that the digest is over it. Everything it lets through is verified again by the pipeline, as usual.
/// </summary>
internal sealed class PilotSigner(
    Bounds bounds,
    PilotSession session,
    Func<TrustSnapshot> trust,
    string evidenceDirectory,
    ISigner pipeline,
    HostLog log,
    TimeProvider time,
    VerificationPolicy policy) : ISigner
{
    private static readonly TimeSpan SigningWindow = TimeSpan.FromMinutes(10);

    private const long MaxPreparedBytes = 12 * 1024 * 1024;
    private const long MaxAttributeBytes = 64 * 1024;

    public SigningResult Execute(string requestId, SignHashCommand command, CancellationToken cancel)
    {
        if (!bounds.Allows(command.CertificateSha256))
        {
            return Refuse(requestId, "OUTSIDE_CAMPAIGN", ErrorCodes.DriverUnavailable);
        }

        Verification verified;
        try
        {
            verified = AuthorizationVerifier.Verify(command, trust(), time.GetUtcNow().ToUnixTimeSeconds(), policy);
        }
        catch (TrustStoreException)
        {
            return Refuse(requestId, ErrorCodes.InstanceUntrusted, ErrorCodes.InstanceUntrusted);
        }

        if (!verified.Succeeded)
        {
            return Refuse(requestId, verified.Code!, verified.Code!);
        }

        AuthorizationClaims claims = verified.Claims!;
        // The pipeline waits for the person until the authorization ends, and never looks at the session again.
        if (claims.Expires + policy.ClockSkewSeconds > session.ExpiresAt.ToUnixTimeSeconds())
        {
            return Refuse(requestId, "OUTSIDE_CAMPAIGN", ErrorCodes.DriverUnavailable);
        }

        if (claims.DocumentSha256 != session.DocumentSha256)
        {
            return Refuse(requestId, "DOCUMENT_NOT_AUTHORIZED", ErrorCodes.DriverUnavailable);
        }

        if (!Bound(claims))
        {
            return Refuse(requestId, "PREPARATION_NOT_BOUND", ErrorCodes.DriverUnavailable);
        }

        return Once(bounds, () => pipeline.Execute(requestId, command, cancel))
            ?? Refuse(requestId, "PILOT_AUTHORIZATION_SPENT", ErrorCodes.DriverUnavailable);
    }

    /// <summary>One signature for one authorization: null when it was already used. A crash meanwhile leaves it used.</summary>
    internal static SigningResult? Once(Bounds bounds, Func<SigningResult> sign)
    {
        if (!bounds.Spend())
        {
            return null;
        }

        SigningResult result = sign();
        // The person declined or took the consent back, or the consumption at the Hub was not confirmed in time: a signature,
        // if one was made at all, was discarded. Any other end keeps the mark.
        if (result.Code is ErrorCodes.ConsentDeclined or ErrorCodes.AuthorizationConsumeFailed)
        {
            bounds.Return();
        }

        return result;
    }

    private bool Bound(AuthorizationClaims claims)
    {
        var digest = new byte[SHA256.HashSizeInBytes];
        if (!Convert.TryFromBase64String(claims.SignedAttributesDigestB64, digest, out int written) || written != digest.Length)
        {
            return false;
        }

        // The names come from the digest, in hexadecimal: nothing from outside can name a path.
        string name = Path.Combine(evidenceDirectory, Convert.ToHexStringLower(digest));
        try
        {
            return Read(name + ".pdf", MaxPreparedBytes) is { } prepared
                && Read(name + ".attrs", MaxAttributeBytes) is { } attributes
                && PreparationBinding.Holds(prepared, attributes, session, claims.SignedAttributesDigestB64)
                && PreparationBinding.Times(prepared) is { } shown
                && (shown.Signed - time.GetUtcNow()).Duration() <= SigningWindow
                && (shown.Modified - time.GetUtcNow()).Duration() <= SigningWindow;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static byte[]? Read(string path, long limit)
    {
        var file = new FileInfo(path);
        return file.Exists && file.Length <= limit ? File.ReadAllBytes(path) : null;
    }

    private SigningResult Refuse(string requestId, string record, string code)
    {
        log.Write(HostEvent.Authorization, record, requestId);
        return new SigningResult(code, null);
    }
}
