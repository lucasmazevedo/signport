// SPDX-License-Identifier: GPL-3.0-or-later
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SignPort.Contracts;
using SignPort.Core;
using SignPort.Cryptography;
using SignPort.PilotHost;
using SignPort.Security;

namespace SignPort.Core.Tests;

/// <summary>
/// ADR-0025: the pilot host only refuses more than the parts it composes. Its restrictions are compiled and run here;
/// its composition is read as text, since the executable is Windows-only.
/// </summary>
public sealed class PilotHostTests : IDisposable
{
    private const string Instance = "01936f3c-0000-4000-8000-00000000a001";
    private const string Issuer = "https://localhost:8443";
    private const string Machine = "5f2b6c1d9e3a47b08c6d5e4f3a2b1c0d5f2b6c1d9e3a47b08c6d5e4f3a2b1c0d";

    // Two preparations of the test document by the real Engine, with the synthetic PKI of its tests.
    private static readonly Preparation[] Prepared = Fixtures();
    private static readonly Preparation First = Prepared[0];
    private static readonly string Certificate = First.CertificateSha256;

    private readonly Installation hub = new("localhost", "pilot-1", Instance, Issuer);
    private readonly string directory = Directory.CreateTempSubdirectory("signport-pilot-").FullName;
    private readonly Clock clock = new();

    public void Dispose()
    {
        hub.Dispose();
        Directory.Delete(directory, recursive: true);
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.FromUnixTimeSeconds(Vectors.Now);

        public long Elapsed { get; set; }

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Elapsed;

        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static string Sha(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    private sealed record Preparation(
        string DocumentSha256, string CertificateSha256, byte[] Certificate, byte[] Pdf, byte[] Attributes)
    {
        public string Digest => Convert.ToBase64String(SHA256.HashData(Attributes));

        public PreparationReview? Review()
        {
            using X509Certificate2 signer = X509CertificateLoader.LoadCertificate(Certificate);
            return PreparationBinding.Review(Pdf, Attributes, DocumentSha256, signer, _ => false);
        }
    }

    private static Preparation[] Fixtures()
    {
        using JsonDocument file = JsonDocument.Parse(File.ReadAllText(Path.Combine(
            TestData.RepositoryRoot, "apps", "desktop", "tests", "SignPort.Core.Tests", "pilot-binding.json")));
        return
        [
            .. file.RootElement.GetProperty("cases").EnumerateArray().Select(found => new Preparation(
                found.GetProperty("documentSha256").GetString()!,
                found.GetProperty("certificateSha256").GetString()!,
                found.GetProperty("certificateB64").GetBytesFromBase64(),
                found.GetProperty("preparedB64").GetBytesFromBase64(),
                found.GetProperty("attributesB64").GetBytesFromBase64())),
        ];
    }

    // ---- session

    private JsonObject SessionJson(TimeSpan? lifetime = null) => new()
    {
        ["certificateSha256"] = Certificate,
        ["documentSha256"] = First.DocumentSha256,
        ["incrementSha256"] = First.Review()!.IncrementSha256,
        ["attributesSha256"] = First.Review()!.AttributesSha256,
        ["instanceId"] = Instance,
        ["issuer"] = Issuer,
        ["machine"] = Machine,
        ["createdAt"] = clock.Now.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
        ["expiresAt"] = (clock.Now + (lifetime ?? TimeSpan.FromHours(2))).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
    };

    private PilotSession? Load(JsonObject json)
    {
        string path = Path.Combine(directory, "session.json");
        File.WriteAllText(path, json.ToJsonString());
        return PilotSession.Load(path, clock);
    }

    private PilotSession Session() => Load(SessionJson())!;

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    public void A_session_of_at_most_four_hours_loads(int hours) => Assert.NotNull(Load(SessionJson(TimeSpan.FromHours(hours))));

    [Theory]
    [InlineData(241)]
    [InlineData(1440)]
    [InlineData(0)]
    [InlineData(-5)]
    public void A_longer_or_empty_lifetime_is_no_session(int minutes) => Assert.Null(Load(SessionJson(TimeSpan.FromMinutes(minutes))));

    [Fact]
    public void An_expired_session_is_no_session()
    {
        JsonObject json = SessionJson();
        clock.Now += TimeSpan.FromHours(2);
        Assert.Null(Load(json));
    }

    [Fact]
    public void A_session_created_in_the_future_is_no_session()
    {
        JsonObject json = SessionJson();
        clock.Now -= TimeSpan.FromMinutes(5);
        Assert.Null(Load(json));
    }

    [Theory]
    [InlineData("issuer", "http://localhost:8443")]
    [InlineData("issuer", "https://127.0.0.1:8443")]
    [InlineData("issuer", "https://localhost.example.invalid")]
    [InlineData("issuer", "https://hub.example.invalid")]
    [InlineData("certificateSha256", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("documentSha256", "abc")]
    [InlineData("machine", "")]
    [InlineData("instanceId", "")]
    [InlineData("incrementSha256", "abc")]
    [InlineData("attributesSha256", "abc")]
    public void A_wrong_member_is_no_session(string member, string value)
    {
        JsonObject json = SessionJson();
        json[member] = value;
        Assert.Null(Load(json));
    }

    [Fact]
    public void A_missing_or_extra_member_is_no_session()
    {
        JsonObject missing = SessionJson();
        missing.Remove("incrementSha256");
        Assert.Null(Load(missing));
        JsonObject extra = SessionJson();
        extra["hours"] = "4";
        Assert.Null(Load(extra));
        Assert.Null(PilotSession.Load(Path.Combine(directory, "absent.json"), clock));
    }

    // ---- bounds

    private Bounds Bounds(Func<TrustSnapshot>? trust = null, Func<string?>? machine = null) =>
        new(Session(), trust ?? (() => hub.Trust), machine ?? (() => Machine), Stored, clock, Closed);

    private static PilotAuthorization Closed => new("", "", new Store(null));

    private static byte[]? Stored(string sha256) => sha256 == Certificate ? First.Certificate : null;

    /// <summary>A certificate as a person's would be: everything right but the synthetic marker.</summary>
    private static byte[] Unmarked(string subject = "CN=Pessoa de Teste, OU=Certificado A1")
    {
        using var key = RSA.Create(2048);
        return new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1)).RawData;
    }

    // ---- the authorization for one real certificate

    private static readonly byte[] Real = Unmarked();

    private sealed class Store(byte[]? secret) : IPilotAuthorizationStore
    {
        public byte[]? Kept { get; set; } = secret;

        public bool Used { get; set; }

        public bool Unwritable { get; init; }

        // As the file does: a copy every time, which the caller clears.
        public byte[]? Secret() => Kept is [0xFF, ..] ? throw new CryptographicException("altered") : (byte[]?)Kept?.Clone();

        public bool Spent() => Used;

        public bool Spend() => !Unwritable && !Used && (Used = true);

        public void Return() => Used = false;
    }

    private static byte[] Secret(byte first = 1) => [first, .. new byte[PilotAuthorization.SecretBytes - 1]];

    private static string Text(DateTimeOffset at) =>
        at.ToString(PilotAuthorization.Format, System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>What the reviewed commit says for <see cref="Real"/>, this machine and a day from now.</summary>
    private PilotAuthorization Authorization(Store store, DateTimeOffset? until = null, string? commitment = null)
    {
        DateTimeOffset end = until ?? clock.Now.AddDays(1);
        return new(commitment ?? PilotAuthorization.Commit(Secret(), Real, Machine, end), Text(end), store);
    }

    private PilotSession RealSession(int minutes = 60) =>
        Load(SessionJson(TimeSpan.FromMinutes(minutes)))! with { CertificateSha256 = Sha(Real) };

    private bool Allowed(PilotAuthorization authorization, PilotSession? session = null, string? machine = Machine, byte[]? stored = null)
    {
        session ??= RealSession();
        return new Bounds(session, () => hub.Trust, () => machine, _ => stored ?? Real, clock, authorization).Allows(session.CertificateSha256);
    }

    [Fact]
    public void As_published_no_real_certificate_is_authorized()
    {
        // Both lines empty, or both as "authorize" prints them.
        Assert.Matches("^([0-9a-f]{64})?$", PilotGate.AuthorizedCommitment);
        Assert.Matches("^(20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?$", PilotGate.AuthorizedUntil);
        Assert.Equal(PilotGate.AuthorizedCommitment.Length == 0, PilotGate.AuthorizedUntil.Length == 0);
        Assert.False(Allowed(new PilotAuthorization(PilotGate.AuthorizedCommitment, PilotGate.AuthorizedUntil, new Store(Secret()))));
        Assert.False(Allowed(new PilotAuthorization("", "", new Store(Secret()))));
        Assert.False(Allowed(new PilotAuthorization("", Text(clock.Now.AddDays(1)), new Store(Secret()))));
        Assert.False(Allowed(Authorization(new Store(Secret()), commitment: new string('0', 64))));
    }

    [Fact]
    public void Only_a_decoded_marker_makes_a_certificate_synthetic()
    {
        Assert.False(new Bounds(Session(), () => hub.Trust, () => Machine, _ => null, clock, Closed).Allows(Certificate));
        Assert.False(new Bounds(Session(), () => hub.Trust, () => Machine, _ => [0x30, 0x00], clock, Closed).Allows(Certificate));
        foreach (string subject in (string[])["CN=\"x, OU=SIGNPORT-SYNTHETIC, y\"", "OU=SIGNPORT-SYNTHETIC-NOT"])
        {
            using X509Certificate2 imitation = X509CertificateLoader.LoadCertificate(Unmarked(subject));
            Assert.False(PilotGate.IsSynthetic(imitation));
        }
    }

    [Fact]
    public void The_commitment_is_an_HMAC_over_everything_it_binds()
    {
        DateTimeOffset end = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        // Written out, so that the format cannot drift between who authorizes and who checks.
        byte[] expected = HMACSHA256.HashData(
            Secret(), Encoding.ASCII.GetBytes($"signport-pilot-v2\n{Sha(Real)}\n{Machine}\n2027-01-15T08:00:00Z"));
        string commitment = PilotAuthorization.Commit(Secret(), Real, Machine, end);
        Assert.Equal(Convert.ToHexStringLower(expected), commitment);
        Assert.Equal(5, new HashSet<string>
        {
            commitment,
            PilotAuthorization.Commit(Secret(2), Real, Machine, end),
            PilotAuthorization.Commit(Secret(), Unmarked(), Machine, end),
            PilotAuthorization.Commit(Secret(), Real, new string('0', 64), end),
            PilotAuthorization.Commit(Secret(), Real, Machine, end.AddSeconds(1)),
        }.Count);
    }

    [Fact]
    public void The_authorized_certificate_is_allowed_and_no_local_change_puts_another_in_its_place()
    {
        var store = new Store(Secret());
        PilotAuthorization authorization = Authorization(store);
        Assert.True(Allowed(authorization));

        // Everything an operator can rewrite here: the session, the certificate in the store, and the secret.
        byte[] another = Unmarked();
        PilotSession session = RealSession() with { CertificateSha256 = Sha(another) };
        Assert.False(Allowed(authorization, session, stored: another));
        for (byte guess = 0; guess < 64; guess++)
        {
            store.Kept = Secret(guess);
            Assert.False(Allowed(authorization, session, stored: another));
        }
    }

    [Fact]
    public void A_secret_that_is_missing_altered_or_another_refuses()
    {
        foreach (byte[]? kept in (byte[]?[])[null, [], new byte[31], [.. Secret(), 0], Secret(2), [0xFF, 1, 2]])
        {
            Assert.False(Allowed(Authorization(new Store(kept))));
        }
    }

    [Fact]
    public void The_authorization_ends_and_never_outlives_what_it_says()
    {
        var store = new Store(Secret());
        Assert.False(Allowed(Authorization(store, clock.Now)));
        Assert.False(Allowed(Authorization(store, clock.Now.AddMinutes(59))));      // the session would outlive it
        Assert.True(Allowed(Authorization(store, clock.Now.AddHours(72))));
        Assert.False(Allowed(Authorization(store, clock.Now.AddHours(73))));
        Assert.False(Allowed(Authorization(store), RealSession(61)));
        // The same commitment with another date written beside it.
        DateTimeOffset end = clock.Now.AddDays(1);
        string commitment = PilotAuthorization.Commit(Secret(), Real, Machine, end);
        Assert.False(Allowed(new PilotAuthorization(commitment, Text(end.AddHours(1)), store)));
        Assert.False(Allowed(new PilotAuthorization(commitment, "2027", store)));
    }

    [Fact]
    public void Another_machine_is_not_the_authorized_one()
    {
        string machine = new('a', 64);
        Assert.False(Allowed(Authorization(new Store(Secret())), RealSession() with { Machine = machine }, machine));
        Assert.False(Allowed(Authorization(new Store(Secret())), machine: null));
    }

    [Fact]
    public void One_authorization_gives_one_signature()
    {
        var store = new Store(Secret());
        Bounds bounds = new(RealSession(), () => hub.Trust, () => Machine, _ => Real, clock, Authorization(store));
        Assert.True(bounds.Spend());
        Assert.False(bounds.Spend());
        Assert.False(bounds.Allows(Sha(Real)));
        bounds.Return();
        Assert.True(bounds.Allows(Sha(Real)));
        Assert.False(new Bounds(RealSession(), () => hub.Trust, () => Machine, _ => Real, clock, Authorization(
            new Store(Secret()) { Unwritable = true })).Spend());

        // A synthetic certificate has no authorization to spend.
        var untouched = new Store(null);
        Assert.True(new Bounds(Session(), () => hub.Trust, () => Machine, Stored, clock, Authorization(untouched)).Spend());
        Assert.False(untouched.Used);

        // Nor does it give back the use of an earlier real one, even when it is gone from Windows by then.
        var used = new Store(Secret()) { Used = true };
        byte[]? there = Stored(Certificate);
        Bounds synthetic = new(Session(), () => hub.Trust, () => Machine, _ => there, clock, Authorization(used));
        Assert.True(synthetic.Spend());
        there = null;
        synthetic.Return();
        Assert.True(used.Used);
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData(ErrorCodes.InternalError, true)]
    [InlineData(ErrorCodes.PinCancelled, true)]
    [InlineData(ErrorCodes.ConsentDeclined, false)]
    [InlineData(ErrorCodes.AuthorizationConsumeFailed, false)]
    public void Only_an_answer_that_discards_the_signature_gives_the_authorization_back(string? code, bool used)
    {
        var store = new Store(Secret());
        PilotSession session = RealSession();
        var bounds = new Bounds(session, () => hub.Trust, () => Machine, _ => Real, clock, Authorization(store));
        Assert.Equal(code, PilotSigner.Once(bounds, () => new SigningResult(code, null))!.Code);
        Assert.Equal(used, store.Used);
        Assert.Equal(used, PilotSigner.Once(bounds, () => new SigningResult(null, null)) is null);
    }

    [Fact]
    public void A_crash_while_signing_leaves_the_authorization_used()
    {
        var store = new Store(Secret());
        var bounds = new Bounds(RealSession(), () => hub.Trust, () => Machine, _ => Real, clock, Authorization(store));
        Assert.Throws<IOException>(() => PilotSigner.Once(bounds, () => throw new IOException("cut off")));
        Assert.True(store.Used);
        Assert.Null(PilotSigner.Once(bounds, () => new SigningResult(null, null)));
    }

    [Fact]
    public void Only_the_pinned_certificate_is_allowed()
    {
        Assert.True(Bounds().Allows(Certificate));
        Assert.False(Bounds().Allows(new string('b', 64)));
    }

    [Fact]
    public void Turning_the_clock_back_does_not_extend_a_session()
    {
        Bounds bounds = Bounds();
        DateTimeOffset start = clock.Now;
        clock.Now = start - TimeSpan.FromMinutes(5);
        Assert.False(bounds.Allows(Certificate));
        clock.Now = start;
        clock.Elapsed = TimeSpan.FromHours(2).Ticks;
        Assert.False(bounds.Allows(Certificate));
    }

    [Fact]
    public void Expiry_is_asked_at_every_use()
    {
        Bounds bounds = Bounds();
        Assert.True(bounds.Allows(Certificate));
        clock.Now += TimeSpan.FromHours(2);
        Assert.False(bounds.Allows(Certificate));
    }

    [Theory]
    [InlineData("another machine")]
    [InlineData(null)]
    public void Another_or_an_unknown_machine_is_refused(string? machine) =>
        Assert.False(Bounds(machine: () => machine).Allows(Certificate));

    [Fact]
    public void Anything_but_the_one_installation_of_the_session_is_refused()
    {
        using var other = new Installation("localhost", "pilot-2", "01936f3c-0000-4000-8000-00000000a002", "https://localhost:9443");
        using var renamed = new Installation("localhost", "pilot-3", "01936f3c-0000-4000-8000-00000000a003", Issuer);
        Assert.False(Bounds(() => new TrustSnapshot([hub.Record, other.Record])).Allows(Certificate));
        Assert.False(Bounds(() => renamed.Trust).Allows(Certificate));
        Assert.False(Bounds(() => other.Trust).Allows(Certificate));
        Assert.False(Bounds(() => TrustSnapshot.Empty).Allows(Certificate));
        Assert.False(Bounds(() => throw new TrustStoreException("unreadable")).Allows(Certificate));
    }

    private sealed class Offers(params string[] fingerprints) : ISelectionProvider
    {
        public IReadOnlyList<SelectableCertificate> Eligible() =>
            [.. fingerprints.Select(sha => new SelectableCertificate(
                sha, "Teste", "Teste", "***", DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddDays(1), "RSA-2048", [], []))];
    }

    [Fact]
    public void The_selection_offers_only_the_pinned_certificate()
    {
        var selection = new PinnedSelection(Bounds(), new Offers(new string('b', 64), Certificate));
        Assert.Equal([Certificate], selection.Eligible().Select(found => found.Sha256));
    }

    private sealed class Window(string? answer, Action? meanwhile = null) : ISelectionPrompt
    {
        public int Shown { get; private set; }

        public string? Choose(SelectionRequest request, CancellationToken cancel)
        {
            Shown++;
            meanwhile?.Invoke();
            return answer;
        }
    }

    private string? Choose(Window window, PilotSession session) =>
        new PinnedPrompt(new Bounds(session, () => hub.Trust, () => Machine, Stored, clock, Closed), window, clock)
            .Choose(
                new SelectionRequest(default, "https://localhost:8443", "issuer", null, TimeSpan.FromMinutes(2), []),
                TestContext.Current.CancellationToken);

    [Fact]
    public void The_window_answers_only_while_the_session_lasts()
    {
        Assert.Equal(Certificate, Choose(new Window(Certificate), Session()));
        Assert.Null(Choose(new Window(new string('b', 64)), Session()));
        PilotSession session = Session();
        Assert.Null(Choose(new Window(Certificate, () => clock.Now += TimeSpan.FromHours(3)), session));
    }

    [Fact]
    public void Near_the_end_of_the_session_no_window_opens()
    {
        PilotSession session = Session();
        clock.Now += TimeSpan.FromMinutes(119);
        var window = new Window(Certificate);
        Assert.Null(Choose(window, session));
        Assert.Equal(0, window.Shown);
    }

    // ---- binding of the prepared PDF to the authorized document and digest

    private static bool Holds(PilotSession session, byte[] pdf, byte[] attributes) =>
        PreparationBinding.Holds(pdf, attributes, session, Convert.ToBase64String(SHA256.HashData(attributes)));

    private static byte[] Covered(byte[] pdf)
    {
        string text = Encoding.Latin1.GetString(pdf);
        string[] range = text[text.LastIndexOf("/ByteRange [", StringComparison.Ordinal)..].Split('[', ']')[1].Split(' ');
        int start = int.Parse(range[1], System.Globalization.CultureInfo.InvariantCulture);
        int end = int.Parse(range[2], System.Globalization.CultureInfo.InvariantCulture);
        return SHA256.HashData([.. pdf.AsSpan(0, start), .. pdf.AsSpan(end)]);
    }

    /// <summary>The attributes of the first preparation, with the messageDigest of another file.</summary>
    private static byte[] AttributesFor(byte[] pdf)
    {
        byte[] attributes = [.. First.Attributes];
        int at = attributes.AsSpan().IndexOf(Covered(First.Pdf));
        Covered(pdf).CopyTo(attributes, at);
        return attributes;
    }

    /// <summary>A change of equal length, so that every offset of the file stays right.</summary>
    private static byte[] Edited(string from, string to)
    {
        Assert.Equal(from.Length, to.Length);
        string text = Encoding.Latin1.GetString(First.Pdf);
        int at = text.LastIndexOf(from, StringComparison.Ordinal);
        Assert.True(at > 0, from);
        return Encoding.Latin1.GetBytes(text[..at] + to + text[(at + from.Length)..]);
    }

    [Fact]
    public void A_preparation_of_the_authorized_document_is_bound() =>
        Assert.True(Holds(Session(), First.Pdf, First.Attributes));

    [Fact]
    public void Two_preparations_of_the_document_append_the_same_revision()
    {
        Assert.NotEqual(Prepared[1].CertificateSha256, First.CertificateSha256);
        Assert.NotEqual(FieldOf(First), FieldOf(Prepared[1]));
        Assert.Equal(First.Review()!.IncrementSha256, Prepared[1].Review()!.IncrementSha256);
    }

    private static string FieldOf(Preparation preparation)
    {
        string text = Encoding.Latin1.GetString(preparation.Pdf);
        return text[text.LastIndexOf("/T (", StringComparison.Ordinal)..].Split(')')[0];
    }

    [Theory]
    [InlineData("/Contents 4 0 R", "/Contents 9 0 R")]
    [InlineData("/MediaBox [ 0 0 595 842 ]", "/MediaBox [ 0 0 595 001 ]")]
    [InlineData("/Annots [ 9 0 R ]", "/Annots [ 4 0 R ]")]
    [InlineData("/Rect [ 0 0 0 0 ]", "/Rect [ 0 0 9 9 ]")]
    [InlineData("/SigFlags 3", "/SigFlags 1")]
    [InlineData("/Root 1 0 R", "/Root 5 0 R")]
    public void A_revision_that_differs_from_the_approved_one_is_refused(string from, string to)
    {
        byte[] shadow = Edited(from, to);
        Assert.False(Holds(Session(), shadow, AttributesFor(shadow)));
    }

    [Fact]
    public void A_field_of_another_name_is_refused()
    {
        byte[] renamed = Edited("/T (SignPort\\055", "/T (Approved\\055");
        Assert.False(Holds(Session(), renamed, AttributesFor(renamed)));
    }

    [Theory]
    [InlineData("/Subtype /Widget", "/Subtype /Screen")]
    [InlineData("/Type /Annot", "/Type /Anno#")]
    [InlineData("/SigFlags 3", "/OpenActi 3")]
    [InlineData("/FT /Sig", "/AA /Sig")]
    [InlineData("/Producer", "stream   ")]
    [InlineData("Z)\n>>", "9)\n>>")]
    [InlineData("/ModDate (D\\072", "/ModDate (X\\072")]
    [InlineData("/T (SignPort\\055", "/T ()SignPort\\05")]
    [InlineData("/ID [ <", "/ID []<")]
    public void A_revision_outside_the_known_form_cannot_be_approved(string from, string to)
    {
        using X509Certificate2 signer = X509CertificateLoader.LoadCertificate(First.Certificate);
        byte[] changed = Edited(from, to);
        Assert.NotNull(First.Review());
        Assert.Null(PreparationBinding.Review(changed, AttributesFor(changed), First.DocumentSha256, signer, _ => false));
    }

    [Fact]
    public void A_date_no_calendar_offset_can_hold_is_no_time()
    {
        string text = Encoding.Latin1.GetString(First.Pdf);
        int at = text.LastIndexOf("/ModDate (D\\072", StringComparison.Ordinal) + "/ModDate (D\\072".Length;
        byte[] pdf = Encoding.Latin1.GetBytes(text[..at] + "00010101000000" + text[(at + 14)..]);
        Assert.Null(PreparationBinding.Times(pdf));
    }

    /// <summary>The first preparation's attributes with one byte changed, under a session that approved them.</summary>
    private bool HoldsChanged(string after, int skip)
    {
        byte[] attributes = [.. First.Attributes];
        int at = attributes.AsSpan().IndexOf(Encoding.ASCII.GetBytes(after));
        Assert.True(at > 0, after);
        attributes[at + skip] ^= 1;
        AsnReader set = new AsnReader(attributes, AsnEncodingRules.DER).ReadSetOf();
        byte[] policy = [];
        byte[] certificate = [];
        while (set.HasData)
        {
            AsnReader attribute = set.ReadSequence();
            string type = attribute.ReadObjectIdentifier();
            byte[] value = attribute.ReadSetOf().ReadEncodedValue().ToArray();
            (policy, certificate) = type switch
            {
                "1.2.840.113549.1.9.16.2.15" => (value, certificate),
                "1.2.840.113549.1.9.16.2.47" => (policy, value),
                _ => (policy, certificate),
            };
        }

        return Holds(Session() with { AttributesSha256 = Sha([.. policy, .. certificate]) }, First.Pdf, attributes);
    }

    [Fact]
    public void Another_policy_address_is_refused_even_when_approved_by_hash() =>
        Assert.False(HoldsChanged("PA_PAdES_AD_RB_v1_3", "PA_PAdES_AD_RB_v1_".Length));

    [Fact]
    public void Another_issuer_or_policy_cannot_be_approved()
    {
        using X509Certificate2 signer = X509CertificateLoader.LoadCertificate(First.Certificate);
        using X509Certificate2 other = X509CertificateLoader.LoadCertificate(Prepared[1].Certificate);
        byte[] issuer = [.. First.Attributes];
        issuer[issuer.AsSpan().LastIndexOf("SignPort Synthetic"u8)] ^= 1;
        Assert.Null(PreparationBinding.Review(First.Pdf, issuer, First.DocumentSha256, signer, _ => false));
        byte[] hash = [.. First.Attributes];
        hash[hash.AsSpan().IndexOf("http://politicas"u8) - 20] ^= 1;
        Assert.NotEqual(First.Review()!.AttributesSha256, PreparationBinding.Review(First.Pdf, hash, First.DocumentSha256, signer, _ => false)?.AttributesSha256);
        Assert.Null(PreparationBinding.Review(First.Pdf, First.Attributes, First.DocumentSha256, other, _ => false));
    }

    [Fact]
    public void Offsets_that_point_elsewhere_are_refused()
    {
        string text = Encoding.Latin1.GetString(First.Pdf);
        string table = text[text.LastIndexOf("\nxref\n", StringComparison.Ordinal)..];
        string entry = table.Split('\n').Last(line => line.EndsWith(" n ", StringComparison.Ordinal));
        byte[] elsewhere = Edited(entry, "0000000017" + entry[10..]);
        Assert.False(Holds(Session(), elsewhere, AttributesFor(elsewhere)));
        string start = text[text.LastIndexOf("startxref", StringComparison.Ordinal)..];
        string value = start.Split('\n')[1];
        byte[] moved = Edited(start, start.Replace(value, new string('1', value.Length), StringComparison.Ordinal));
        Assert.False(Holds(Session(), moved, AttributesFor(moved)));
    }

    [Fact]
    public void Every_other_broken_link_of_the_chain_is_refused()
    {
        PilotSession session = Session();
        byte[] unfilled = [.. First.Pdf];
        unfilled[unfilled.AsSpan().IndexOf("000000000000000000000000000000000000000000000000"u8) + 8] = (byte)'1';
        byte[] appended = [.. First.Pdf, .. "3 0 obj<<>>endobj\n"u8];
        byte[] tampered = [.. First.Pdf];
        tampered[20] ^= 1;

        Assert.False(Holds(session, unfilled, First.Attributes));
        Assert.False(Holds(session, appended, First.Attributes));
        Assert.False(Holds(session, tampered, First.Attributes));
        Assert.False(Holds(session, Prepared[1].Pdf, Prepared[1].Attributes));
        Assert.False(Holds(session with { DocumentSha256 = new string('0', 64) }, First.Pdf, First.Attributes));
        Assert.False(Holds(session with { IncrementSha256 = new string('0', 64) }, First.Pdf, First.Attributes));
        Assert.False(Holds(session with { CertificateSha256 = new string('0', 64) }, First.Pdf, First.Attributes));
        Assert.False(Holds(session, [.. "x /ByteRange [0 2147483647 100 1]"u8], First.Attributes));
        Assert.False(Holds(session with { AttributesSha256 = new string('0', 64) }, First.Pdf, First.Attributes));
        Assert.False(Holds(session, First.Pdf, [1, 2, 3]));
        Assert.False(PreparationBinding.Holds(First.Pdf, First.Attributes, session, "not base64"));
        Assert.False(PreparationBinding.Holds(First.Pdf, First.Attributes, session, Prepared[1].Digest));
    }

    [Theory]
    [InlineData("1.2.840.113549.1.9.16.2.16")]
    [InlineData("1.2.840.113549.1.9.4")]
    public void An_attribute_more_or_a_repeated_one_is_refused(string oid)
    {
        AsnReader set = new AsnReader(First.Attributes, AsnEncodingRules.DER).ReadSetOf();
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSetOf())
        {
            while (set.HasData)
            {
                writer.WriteEncodedValue(set.ReadEncodedValue().Span);
            }

            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(oid);
                using (writer.PushSetOf())
                {
                    writer.WriteOctetString(Covered(First.Pdf));
                }
            }
        }

        Assert.False(Holds(Session(), First.Pdf, writer.Encode()));
    }

    // ---- the signer

    private sealed class Pipeline : ISigner
    {
        public int Calls { get; private set; }

        public SigningResult Execute(string requestId, SignHashCommand command, CancellationToken cancel)
        {
            Calls++;
            return new SigningResult(ErrorCodes.ConsentDeclined, null);
        }
    }

    private (SigningResult Result, int Calls) Sign(
        string? document = null, bool evidence = true, Action<JsonNode>? change = null, PilotSession? session = null,
        TimeSpan? age = null)
    {
        // The preparation is dated as if the Engine had just made it, by the clock of the test.
        string text = Encoding.Latin1.GetString(First.Pdf);
        int at = text.LastIndexOf("/M (D\\072", StringComparison.Ordinal) + "/M (D\\072".Length;
        string date = (clock.Now + (age ?? TimeSpan.Zero)).ToString("yyyyMMddHHmmss", System.Globalization.CultureInfo.InvariantCulture);
        text = text[..at] + date + text[(at + date.Length)..];
        int modified = text.LastIndexOf("/ModDate (D\\072", StringComparison.Ordinal) + "/ModDate (D\\072".Length;
        TimeSpan offset = PreparationBinding.Times(First.Pdf)!.Value.Modified.Offset;
        date = (clock.Now + (age ?? TimeSpan.Zero)).ToOffset(offset).ToString("yyyyMMddHHmmss", System.Globalization.CultureInfo.InvariantCulture);
        byte[] pdf = Encoding.Latin1.GetBytes(text[..modified] + date + text[(modified + date.Length)..]);
        byte[] attributes = AttributesFor(pdf);
        if (evidence)
        {
            string name = Sha(attributes);
            File.WriteAllBytes(Path.Combine(directory, name + ".pdf"), pdf);
            File.WriteAllBytes(Path.Combine(directory, name + ".attrs"), attributes);
        }

        JsonNode claims = hub.Claims(Certificate);
        claims["document"]!["document_sha256"] = document ?? First.DocumentSha256;
        claims["consent"]!["document"]!["document_sha256"] = document ?? First.DocumentSha256;
        claims["signed_attributes_digest_b64"] = Convert.ToBase64String(SHA256.HashData(attributes));
        Installation.Rehash(claims);
        change?.Invoke(claims);
        session ??= Session();
        var pipeline = new Pipeline();
        using var record = new MemoryStream();
        var signer = new PilotSigner(
            new Bounds(session, () => hub.Trust, () => Machine, Stored, clock, Closed), session, () => hub.Trust, directory, pipeline,
            new HostLog(record), clock, VerificationPolicy.Default);
        return (signer.Execute("r", hub.Command(claims), TestContext.Current.CancellationToken), pipeline.Calls);
    }

    [Fact]
    public void The_authorized_and_bound_document_reaches_the_pipeline()
    {
        (SigningResult result, int calls) = Sign();
        Assert.Equal((ErrorCodes.ConsentDeclined, 1), (result.Code, calls));
    }

    [Theory]
    [InlineData(-60)]
    [InlineData(60)]
    public void A_signing_time_away_from_now_never_reaches_the_pipeline(int minutes)
    {
        (SigningResult result, int calls) = Sign(age: TimeSpan.FromMinutes(minutes));
        Assert.Equal((ErrorCodes.DriverUnavailable, 0), (result.Code, calls));
    }

    [Fact]
    public void Another_document_never_reaches_the_pipeline()
    {
        (SigningResult result, int calls) = Sign(document: new string('0', 64));
        Assert.Equal((ErrorCodes.DriverUnavailable, 0), (result.Code, calls));
    }

    [Fact]
    public void Without_evidence_of_the_binding_nothing_reaches_the_pipeline()
    {
        (SigningResult result, int calls) = Sign(evidence: false);
        Assert.Equal((ErrorCodes.DriverUnavailable, 0), (result.Code, calls));
    }

    [Fact]
    public void An_authorization_that_outlives_the_session_never_reaches_the_pipeline()
    {
        PilotSession session = Session() with { ExpiresAt = clock.Now + TimeSpan.FromSeconds(60) };
        (SigningResult result, int calls) = Sign(session: session);
        Assert.Equal((ErrorCodes.DriverUnavailable, 0), (result.Code, calls));
    }

    [Fact]
    public void An_authorization_that_does_not_verify_is_refused_with_its_own_code()
    {
        (SigningResult result, int calls) = Sign(change: claims => claims["exp"] = Vectors.Now - 120);
        Assert.Equal(0, calls);
        Assert.NotNull(result.Code);
        Assert.NotEqual(ErrorCodes.DriverUnavailable, result.Code);
    }

    // ---- composition and distribution

    [Fact]
    public void It_composes_the_real_parts_and_stays_out_of_the_product()
    {
        string desktop = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        string folder = Path.Combine(desktop, "tests", "SignPort.PilotHost");
        string host = File.ReadAllText(Path.Combine(folder, "Program.cs"));
        string restrictions = File.ReadAllText(Path.Combine(folder, "PilotRestrictions.cs"));
        foreach (string composed in (string[])[
            "SigningServices.Create(", "new WpfConsentPrompt(", "new WpfSelectionPrompt(", "new WpfTrustRemovalPrompt(",
            "new PilotSigner(", "new PinnedSelection(", "new PinnedPrompt(", "TrustProvisioner.CreateHandler", "inventory: InventoryAccess.Refused",
            "\"SignPort-Pilot\"", "sha => catalog.Find(sha)?.Der"])
        {
            Assert.Contains(composed, host, StringComparison.Ordinal);
        }

        foreach (string replaced in (string[])[
            "IConsentPrompt", "IAuthorizationConsumer", "ISigningKey", "new SigningPipeline", "Pkcs11", "OperationalSigning",
            "SocketsHttpHandler", "ServerCertificateCustomValidationCallback", "RemoteCertificateValidationCallback",
            "ConnectCallback", "DangerousAcceptAny", "GetEnvironmentVariable"])
        {
            Assert.DoesNotContain(replaced, host + restrictions, StringComparison.Ordinal);
        }

        // A dump would hold the secret of "authorize": the check comes before every command, not only before a browser's session.
        int dumps = host.IndexOf("if (CrashReporting.RuntimeDumpConfigured())", StringComparison.Ordinal);
        Assert.True(dumps > 0 && dumps < host.IndexOf("if (!CallerPolicy.IsBrowserLaunch(arguments))", StringComparison.Ordinal));

        // The line pilot.ps1 reads to know whether a real certificate may be used.
        Assert.Contains("public static string AuthorizedCommitment => \"", restrictions, StringComparison.Ordinal);
        string script = File.ReadAllText(Path.Combine(folder, "register-pilot-host.ps1"));
        Assert.Contains("[ValidateRange(1, 4)][int]$Hours = 2", script, StringComparison.Ordinal);
        Assert.Contains("org.signport.pilot", script, StringComparison.Ordinal);

        foreach (string file in Directory.EnumerateFiles(Path.Combine(desktop, "src"), "*", SearchOption.AllDirectories))
        {
            string text = File.ReadAllText(file);
            Assert.DoesNotContain("PilotHost", text, StringComparison.Ordinal);
            Assert.DoesNotContain("org.signport.pilot", text, StringComparison.OrdinalIgnoreCase);
        }
    }
}
