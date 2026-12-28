// SPDX-License-Identifier: GPL-3.0-or-later
// What the pilot host of ADR-0025 adds to the real parts: it replaces none of them, it only refuses more. No window
// and no platform call here, so that the portable tests compile and exercise it.
using System.Formats.Asn1;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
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
    string PolicyAttributeSha256,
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
            || Hex(root, "policyAttributeSha256") is not { } policy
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

/// <summary>The bounds of the session, asked again at every use.</summary>
internal sealed class Bounds(PilotSession session, Func<TrustSnapshot> trust, Func<string?> machine, TimeProvider time)
{
    private readonly long started = time.GetTimestamp();
    private readonly TimeSpan left = session.ExpiresAt - time.GetUtcNow();

    public PilotSession Session => session;

    public bool Allows(string certificateSha256)
    {
        // The wall clock may be turned back; the time already spent in this process may not.
        DateTimeOffset now = time.GetUtcNow();
        if (certificateSha256 != session.CertificateSha256 || now >= session.ExpiresAt || now < session.CreatedAt - PilotSession.Skew
            || time.GetElapsedTime(started) >= left || machine() != session.Machine)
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

/// <summary>
/// The proof, from bytes alone, that the digest an authorization asks to sign is over the authorized document and
/// nothing else a person would see: the signed attributes hash to the digest and are exactly those of the pilot's
/// certificate and policy; their messageDigest covers the whole prepared PDF but its empty signature; the prepared PDF
/// begins with exactly the authorized document; and the revision appended to it is, byte for byte, the one approved
/// for this document, with only the values that change between preparations left out. The files are untrusted; only
/// the hashes decide.
/// </summary>
internal static partial class PreparationBinding
{
    private const string ContentTypeOid = "1.2.840.113549.1.9.3";
    private const string DataOid = "1.2.840.113549.1.7.1";
    private const string MessageDigestOid = "1.2.840.113549.1.9.4";
    private const string PolicyAttributeOid = "1.2.840.113549.1.9.16.2.15";
    private const string SigningCertificateOid = "1.2.840.113549.1.9.16.2.47";
    private const int EntryLength = 20;

    public static bool Holds(byte[] prepared, byte[] signedAttributes, PilotSession session, string digestB64)
    {
        var digest = new byte[SHA256.HashSizeInBytes];
        if (!Convert.TryFromBase64String(digestB64, digest, out int written) || written != digest.Length
            || !SHA256.HashData(signedAttributes).AsSpan().SequenceEqual(digest)
            || Covered(prepared) is not { } gap
            || MessageDigest(signedAttributes, session) is not { } message
            || DocumentLength(prepared.AsSpan(0, gap.Start), session.DocumentSha256) is not { } length
            || Increment(prepared, length) is not { } increment
            || Sha(increment) != session.IncrementSha256)
        {
            return false;
        }

        using var content = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        content.AppendData(prepared.AsSpan(0, gap.Start));
        content.AppendData(prepared.AsSpan(gap.End));
        return content.GetHashAndReset().AsSpan().SequenceEqual(message);
    }

    /// <summary>The signing time the preparation shows to whoever opens the file, which the hash leaves out.</summary>
    public static DateTimeOffset? SigningTime(byte[] prepared)
    {
        MatchCollection found = SigningTimeValue().Matches(Encoding.Latin1.GetString(prepared));
        return found.Count > 0 && DateTimeOffset.TryParseExact(
            found[^1].Groups[1].Value, "yyyyMMddHHmmss", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset at)
            ? at
            : null;
    }

    /// <summary>SHA-256 of the signature policy attribute, hash and qualifiers included.</summary>
    public static string? PolicyAttribute(byte[] signedAttributes)
    {
        try
        {
            AsnReader set = new AsnReader(signedAttributes, AsnEncodingRules.DER).ReadSetOf();
            while (set.HasData)
            {
                AsnReader attribute = set.ReadSequence();
                if (attribute.ReadObjectIdentifier() == PolicyAttributeOid)
                {
                    return Sha(attribute.ReadSetOf().ReadEncodedValue().ToArray());
                }
            }

            return null;
        }
        catch (AsnContentException)
        {
            return null;
        }
    }

    /// <summary>The appended revision of a preparation of this document, for a person to read before approving it.</summary>
    public static (string Sha256, byte[] Text)? Describe(byte[] prepared, string documentSha256) =>
        Covered(prepared) is { } gap
        && DocumentLength(prepared.AsSpan(0, gap.Start), documentSha256) is { } length
        && Increment(prepared, length) is { } increment
        && increment.AsSpan().IndexOf("stream"u8) < 0
            ? (Sha(increment), increment)
            : null;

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
            || start <= 0 || end <= start + 2 || end > prepared.Length || (long)end + rest != prepared.Length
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
    /// dates, the identifiers, the field name and the offsets. Each offset left out is checked first: a cross-reference
    /// entry points at its own object inside this revision, and startxref at this table.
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
        string entries = masked.ToString(table, text.Length - table);
        string body = text[documentLength..gap.Start] + "<>" + text[gap.End..table];
        body = ByteRangeWithPadding().Replace(body, "/ByteRange []");
        body = SigningDate().Replace(body, "$1()");
        body = FieldName().Replace(body, "/T ()");
        entries = FileId().Replace(entries, "/ID []");
        entries = StartXref().Replace(entries, "startxref\n0\n%%EOF\n");
        return Encoding.Latin1.GetBytes(body + entries);
    }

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

    /// <summary>
    /// The messageDigest, when the attributes are the four the Engine writes, each once: data content, this digest, the
    /// session's policy and the session's certificate.
    /// </summary>
    private static byte[]? MessageDigest(byte[] signedAttributes, PilotSession session)
    {
        try
        {
            var reader = new AsnReader(signedAttributes, AsnEncodingRules.DER);
            AsnReader set = reader.ReadSetOf();
            reader.ThrowIfNotEmpty();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            byte[]? message = null;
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
                    case PolicyAttributeOid when Sha(values.ReadEncodedValue().ToArray()) == session.PolicyAttributeSha256:
                        break;
                    case SigningCertificateOid when Certificate(values) == session.CertificateSha256:
                        break;
                    default:
                        return null;
                }

                values.ThrowIfNotEmpty();
            }

            return seen.Count == 4 ? message : null;
        }
        catch (AsnContentException)
        {
            return null;
        }
    }

    /// <summary>The one certificate of signingCertificateV2, with the default hash, SHA-256.</summary>
    private static string Certificate(AsnReader values)
    {
        AsnReader signing = values.ReadSequence();
        AsnReader certificates = signing.ReadSequence();
        signing.ThrowIfNotEmpty();
        AsnReader first = certificates.ReadSequence();
        certificates.ThrowIfNotEmpty();
        return Convert.ToHexStringLower(first.ReadOctetString());
    }

    /// <summary>The length of the revision ending before the signature that is exactly the authorized document.</summary>
    private static int? DocumentLength(ReadOnlySpan<byte> prepared, string documentSha256)
    {
        ReadOnlySpan<byte> marker = "%%EOF"u8;
        for (int from = 0; prepared[from..].IndexOf(marker) is var found and >= 0; from += found + marker.Length)
        {
            int end = from + found + marker.Length;
            for (int eol = 0; eol <= 2 && end + eol <= prepared.Length; eol++)
            {
                if (Convert.ToHexStringLower(SHA256.HashData(prepared[..(end + eol)])) == documentSha256)
                {
                    return end + eol;
                }
            }
        }

        return null;
    }

    [GeneratedRegex(@"\G/ByteRange\s*\[\s*0\s+(\d{1,10})\s+(\d{1,10})\s+(\d{1,10})\s*\]")]
    private static partial Regex ByteRange();

    [GeneratedRegex(@"/ByteRange \[0 \d{1,10} \d{1,10} \d{1,10}\] *")]
    private static partial Regex ByteRangeWithPadding();

    [GeneratedRegex(@"(/M |/ModDate )\(D\\072\d{14}(?:Z|\\05[35]\d\d\\047\d\d\\047)\)")]
    private static partial Regex SigningDate();

    [GeneratedRegex(@"/T \(SignPort\\055[0-9a-f]{32}\)")]
    private static partial Regex FieldName();

    [GeneratedRegex(@"/M \(D\\072(\d{14})Z\)")]
    private static partial Regex SigningTimeValue();

    [GeneratedRegex(@"/ID \[ <[0-9a-f]{32}> <[0-9a-f]{32}> \]")]
    private static partial Regex FileId();

    [GeneratedRegex(@"startxref\n(\d{1,10})\n%%EOF\n\z")]
    private static partial Regex StartXref();

    [GeneratedRegex(@"\G(\d{1,10}) (\d{1,4})\n")]
    private static partial Regex Subsection();

    [GeneratedRegex(@"\G(\d{10}) (\d{5}) ([nf]) \n")]
    private static partial Regex Entry();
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

        return pipeline.Execute(requestId, command, cancel);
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
                && PreparationBinding.SigningTime(prepared) is { } signed
                && (signed - time.GetUtcNow()).Duration() <= SigningWindow;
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
