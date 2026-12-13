// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using SignPort.Contracts;
using SignPort.Cryptography;
using SignPort.Security;

namespace SignPort.Core.Tests;

public sealed class CertificateTests
{
    private const string Person = "TITULAR SINTETICO DE TESTE:12345678901";
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(Vectors.Now);

    [Theory]
    [InlineData(Person, "TITULAR SINTETICO DE TESTE:***")]
    [InlineData("MARIA 123.456.789-09", "MARIA ***")]
    [InlineData("EMPRESA 12.345.678/0001-95 LTDA", "EMPRESA *** LTDA")]
    [InlineData("JOSE:12ABC3450001DE", "JOSE:***")]
    [InlineData("RG 12 345 678 9", "RG ***")]
    [InlineData("ANA ana@example.invalid", "ANA ***")]
    [InlineData("AC TESTE v5", "AC TESTE v5")]
    [InlineData("MA\u202EXE\nTESTE", "MAXETESTE")]
    [InlineData("", "(sem nome comum)")]
    public void Personal_identifiers_are_masked(string name, string expected) => Assert.Equal(expected, CertificateText.Mask(name));

    [Fact]
    public void Only_the_common_name_is_shown()
    {
        var name = new X500DistinguishedName($"CN={Person}, SERIALNUMBER=12345678901, E=a@example.invalid, O=Org");

        Assert.Equal("TITULAR SINTETICO DE TESTE:***", CertificateText.CommonName(name));
        Assert.Equal("(sem nome comum)", CertificateText.CommonName(new X500DistinguishedName("O=Org")));
    }

    [Fact]
    public void The_list_is_eligible_first_stable_and_leaves_expired_ones_out_by_default()
    {
        var store = new Store(
            Issue("CN=old", Rsa(2048), -30, -1),
            Issue("CN=weak", Rsa(1024), -1, 30),
            Issue("CN=future", Rsa(2048), 1, 30),
            Issue("CN=elliptic", Elliptic(), -1, 30),
            Issue("CN=encrypt only", Rsa(2048), -1, 30, X509KeyUsageFlags.KeyEncipherment),
            Issue("CN=shorter", Rsa(2048), -1, 10),
            Issue("CN=longer", Rsa(3072), -1, 20, X509KeyUsageFlags.NonRepudiation));
        var catalog = new CertificateCatalog(store, new Clock(Now));

        var listed = catalog.List(includeExpired: false);

        Assert.Equal(["longer", "shorter"], listed.Take(2).Select(c => c.Subject));
        Assert.All(listed.Take(2), c => Assert.Equal("eligible", c.Eligibility));
        Assert.Equal(
            ["elliptic:unsupported_key", "encrypt only:unsupported_key", "future:not_yet_valid", "weak:unsupported_key"],
            listed.Skip(2).Select(c => $"{c.Subject}:{c.Eligibility}").Order(StringComparer.Ordinal));
        Assert.Equal(("RSA", 3072), (listed[0].KeyAlgorithm, listed[0].KeySizeBits));
        Assert.Equal("EC", listed.Single(c => c.Subject == "elliptic").KeyAlgorithm);
        Assert.Contains(catalog.List(includeExpired: true), c => c.Subject == "old" && c.Eligibility == "expired");
        Assert.Equal(listed.Select(c => c.Sha256), catalog.List(includeExpired: false).Select(c => c.Sha256));
    }

    [Fact]
    public void At_most_one_hundred_certificates_are_listed()
    {
        using var key = RSA.Create(2048);
        var store = new Store([.. Enumerable.Range(0, 101).Select(i => Issue($"CN=c{i}", key, -1, 30))]);

        Assert.Equal(100, new CertificateCatalog(store, new Clock(Now)).List(includeExpired: false).Count);
    }

    /// <summary>List and read answer from public data; neither a key nor a signer is involved.</summary>
    [Fact]
    public void The_dispatcher_lists_and_reads_without_exposing_identifiers_in_the_summary()
    {
        PublicCertificate certificate = Issue($"CN={Person}", Rsa(2048), -1, 30);
        var dispatcher = Dispatcher(new CertificateCatalog(new Store(certificate), new Clock(Now)));

        string list = Handle(dispatcher, "listCertificates", "{}");
        string read = Handle(dispatcher, "readCertificate", $$"""{"certificateSha256":"{{certificate.Sha256}}"}""");

        Assert.DoesNotContain("12345678901", list, StringComparison.Ordinal);
        Assert.Contains(certificate.Sha256, list, StringComparison.Ordinal);
        Assert.Contains("\"hasPrivateKey\":true", list, StringComparison.Ordinal);
        using JsonDocument response = JsonDocument.Parse(read);
        Assert.Equal(certificate.Der, response.RootElement.GetProperty("result").GetProperty("certificateDerB64").GetBytesFromBase64());
        Assert.Contains(
            "CERT_NOT_FOUND",
            Handle(dispatcher, "readCertificate", $$"""{"certificateSha256":"{{new string('a', 64)}}"}"""), StringComparison.Ordinal);
        Assert.Contains("\"listCertificates\",\"readCertificate\"]", Handle(dispatcher, "getVersion", "{}"), StringComparison.Ordinal);
        Assert.Contains("\"keyProviders\":[]", Handle(dispatcher, "getCapabilities", "{}"), StringComparison.Ordinal);
    }

    [Fact]
    public void A_signer_is_reported_and_answers_with_its_result()
    {
        var signer = new Fixed(new SigningResult(null, new byte[256]));
        var dispatcher = new Dispatcher(new HostIdentity("0.1.0-dev", "windows-x64"), new HostLog(Stream.Null), signer: signer);
        string payload = $$"""{"origin":"https://hub.example.invalid","attemptId":"01936f3c-0000-7000-8000-000000000004","signedAttributesDigestB64":"//0rVG4gB7nrYwgVR0XZn5PfJlNXUS9vUn5kzLY9NAc=","digestAlgorithm":"SHA-256","signatureAlgorithm":"RSA_PKCS1_V1_5","certificateSha256":"{{new string('a', 64)}}","authorization":"eyJhbGciOiJFUzI1NiJ9.eyJzeW50aGV0aWMiOnRydWV9.c3ludGhldGljLXNpZ25hdHVyZQ"}""";

        string signed = Handle(dispatcher, "signHash", payload);

        Assert.Contains("\"success\":true", signed, StringComparison.Ordinal);
        Assert.Contains("\"signatureB64\":\"" + Convert.ToBase64String(new byte[256]), signed, StringComparison.Ordinal);
        Assert.Contains("\"signHash\"", Handle(dispatcher, "getVersion", "{}"), StringComparison.Ordinal);
        Assert.Contains("\"CNG\",\"CAPI\"", Handle(dispatcher, "getCapabilities", "{}"), StringComparison.Ordinal);
        signer.Result = new SigningResult("REPLAY", null);
        Assert.Contains("REPLAY", Handle(dispatcher, "signHash", payload), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0x8010006E, "PIN_CANCELLED")]
    [InlineData(0x80090036, "PIN_CANCELLED")]
    [InlineData(0x800704C7, "PIN_CANCELLED")]
    [InlineData(0x8010006C, "PIN_BLOCKED")]
    [InlineData(0x80100069, "TOKEN_REMOVED")]
    [InlineData(0x8010000C, "TOKEN_REMOVED")]
    [InlineData(0x80090008, "UNSUPPORTED_ALGORITHM")]
    [InlineData(0x80090016, "DRIVER_UNAVAILABLE")]
    [InlineData(0x8010006B, "DRIVER_UNAVAILABLE")]
    public void Provider_errors_map_from_numbers_only(uint result, string code) =>
        Assert.Equal(code, ProviderErrors.Code(unchecked((int)result)));

    [Fact]
    public void Consent_shows_the_pinned_issuer_first_and_makes_hidden_characters_visible()
    {
        using var hub = new Installation("a", "kid-a", "01936f3c-0000-7000-8000-0000000000aa");
        System.Text.Json.Nodes.JsonNode claims = hub.Claims(new string('a', 64));
        claims["consent"]!["instance"]!["name"] = "Banco\u202E oculto\u200B\u00A0x";
        using JsonDocument manifest = JsonDocument.Parse(claims["consent"]!.ToJsonString());
        Assert.True(AuthorizationSchemas.TryReadConsent(manifest.RootElement, out ConsentManifest? consent));

        IReadOnlyList<ConsentSection> sections = ConsentText.Sections(new ConsentRequest(hub.Record, consent!, "TITULAR:***", Now));

        Assert.Equal(hub.Issuer, sections[0].Lines[0].Value);
        Assert.Equal(hub.InstanceId, sections[0].Lines[1].Value);
        string all = string.Join('\n', sections.SelectMany(s => s.Lines).Select(l => l.Value));
        Assert.Contains("Banco⟨U+202E⟩ oculto⟨U+200B⟩⟨U+00A0⟩x", all, StringComparison.Ordinal);
        Assert.Contains("TITULAR:***", all, StringComparison.Ordinal);
        Assert.Contains(consent!.DocumentSha256, all, StringComparison.Ordinal);
        Assert.Contains(consent.Purpose, all, StringComparison.Ordinal);
    }

    private static Dispatcher Dispatcher(CertificateCatalog catalog) =>
        new(new HostIdentity("0.1.0-dev", "windows-x64"), new HostLog(Stream.Null), catalog);

    private static string Handle(Dispatcher dispatcher, string action, string payload) =>
        Encoding.UTF8.GetString(dispatcher.Handle(Encoding.UTF8.GetBytes(TestData.Request(action, payload))));

    private static RSA Rsa(int bits) => RSA.Create(bits);

    private static ECDsa Elliptic() => ECDsa.Create(ECCurve.NamedCurves.nistP256);

    private static PublicCertificate Issue(string subject, AsymmetricAlgorithm key, int fromDays, int toDays, X509KeyUsageFlags? usage = null)
    {
        CertificateRequest request = key is RSA rsa
            ? new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest(subject, (ECDsa)key, HashAlgorithmName.SHA256);
        if (usage is { } flags)
        {
            request.CertificateExtensions.Add(new X509KeyUsageExtension(flags, critical: true));
        }

        using X509Certificate2 certificate = request.CreateSelfSigned(Now.AddDays(fromDays), Now.AddDays(toDays));
        return new PublicCertificate(certificate.RawData);
    }

    private sealed class Store(params PublicCertificate[] certificates) : ICertificateStore
    {
        public IReadOnlyList<PublicCertificate> WithPrivateKey() => certificates;

        public IReadOnlyList<byte[]> Chain(PublicCertificate certificate) => [];
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class Fixed(SigningResult result) : ISigner
    {
        public SigningResult Result { get; set; } = result;

        public SigningResult Execute(string requestId, SignHashCommand command, CancellationToken cancel) => Result;
    }
}
