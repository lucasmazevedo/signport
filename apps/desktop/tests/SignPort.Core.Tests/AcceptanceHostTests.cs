// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SignPort.AcceptanceHost;
using SignPort.Contracts;
using SignPort.Core;
using SignPort.Cryptography;

namespace SignPort.Core.Tests;

/// <summary>
/// ADR-0023, option 1B: the synthetic acceptance host only refuses more than the parts it composes. Its restrictions
/// are compiled and run here; its composition is read as text, since the executable is Windows-only.
/// </summary>
public sealed class AcceptanceHostTests
{
    private static readonly byte[] Marked = Certificate($"CN=Teste, OU={SyntheticMarker.OrganizationalUnit}");
    private static readonly byte[] Unmarked = Certificate("CN=Teste, OU=Outra");

    private static byte[] Certificate(string subject)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return certificate.RawData;
    }

    /// <summary>A leaf of the given subject, issued by an authority of the given name.</summary>
    private static byte[] IssuedBy(string issuer, string subject)
    {
        using var authority = RSA.Create(2048);
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var generator = X509SignatureGenerator.CreateForRSA(authority, RSASignaturePadding.Pkcs1);
        using X509Certificate2 certificate = request.Create(
            new X500DistinguishedName(issuer), generator, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), [1]);
        return certificate.RawData;
    }

    [Theory]
    [InlineData("CN=Raiz, OU=SIGNPORT-SYNTHETIC", true)]
    [InlineData("CN=AC Publica", false)]
    public void The_issuer_carries_the_marker_too(string issuer, bool marked) =>
        Assert.Equal(marked, SyntheticMarker.IsOn(IssuedBy(issuer, "CN=Teste, OU=SIGNPORT-SYNTHETIC")));

    private static string Sha(byte[] der) => Convert.ToHexStringLower(SHA256.HashData(der));

    private static Bounds Pinned(byte[] der, bool loopback = true, int minutes = 60) =>
        new(new Campaign(Sha(der), DateTimeOffset.UtcNow.AddMinutes(minutes)), () => loopback, TimeProvider.System);

    private sealed class Offers(params byte[][] certificates) : ISelectionProvider
    {
        public IReadOnlyList<SelectableCertificate> Eligible() =>
            [.. certificates.Select(der => new SelectableCertificate(
                Sha(der), "Teste", "Teste", "***", DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddDays(1), "RSA-2048", der, []))];
    }

    private sealed class Pipeline : ISigner
    {
        public int Calls { get; private set; }

        public SigningResult Execute(string requestId, SignHashCommand command, CancellationToken cancel)
        {
            Calls++;
            return new SigningResult(ErrorCodes.ConsentDeclined, null);
        }
    }

    private static (SigningResult Result, int Calls) Sign(Bounds bounds, byte[]? stored, string certificateSha256)
    {
        var pipeline = new Pipeline();
        using var record = new MemoryStream();
        var signer = new PinnedSigner(bounds, _ => stored, pipeline, new HostLog(record));
        var command = new SignHashCommand("a", "https://localhost", "d", "SHA-256", "RSA_PKCS1_V1_5", certificateSha256, "a.b.c");
        SigningResult result = signer.Execute("r", command, TestContext.Current.CancellationToken);
        return (result, pipeline.Calls);
    }

    [Theory]
    [InlineData("CN=Teste, OU=SIGNPORT-SYNTHETIC", true)]
    [InlineData("CN=Teste, OU=Outra, OU=SIGNPORT-SYNTHETIC", true)]
    [InlineData("CN=Teste, OU=SIGNPORT-SYNTHETIC-X", false)]
    [InlineData("CN=Teste, OU=signport-synthetic", false)]
    [InlineData("CN=SIGNPORT-SYNTHETIC, O=SIGNPORT-SYNTHETIC", false)]
    [InlineData("CN=Teste", false)]
    public void The_marker_is_an_organizational_unit_of_the_subject_and_nothing_else(string subject, bool marked) =>
        Assert.Equal(marked, SyntheticMarker.IsOn(Certificate(subject)));

    [Fact]
    public void Bytes_that_are_no_certificate_carry_no_marker() =>
        Assert.False(SyntheticMarker.IsOn(Encoding.ASCII.GetBytes("OU=SIGNPORT-SYNTHETIC")));

    [Fact]
    public void Only_the_pinned_marked_certificate_is_offered()
    {
        Assert.Equal(Sha(Marked), Assert.Single(new PinnedSelection(Pinned(Marked), new Offers(Unmarked, Marked)).Eligible()).Sha256);
        Assert.Empty(new PinnedSelection(Pinned(Unmarked), new Offers(Unmarked, Marked)).Eligible());
    }

    [Theory]
    [InlineData(false, 60)]
    [InlineData(true, -1)]
    public void Nothing_is_offered_or_signed_with_a_foreign_issuer_or_after_the_campaign(bool loopback, int minutes)
    {
        Bounds bounds = Pinned(Marked, loopback, minutes);

        Assert.Empty(new PinnedSelection(bounds, new Offers(Marked)).Eligible());
        Assert.Equal((ErrorCodes.DriverUnavailable, 0), Refusal(Sign(bounds, Marked, Sha(Marked))));
    }

    [Fact]
    public void The_pipeline_sees_only_the_pinned_marked_certificate()
    {
        Assert.Equal((ErrorCodes.DriverUnavailable, 0), Refusal(Sign(Pinned(Marked), Unmarked, Sha(Unmarked))));
        Assert.Equal((ErrorCodes.DriverUnavailable, 0), Refusal(Sign(Pinned(Unmarked), Unmarked, Sha(Unmarked))));
        Assert.Equal((ErrorCodes.DriverUnavailable, 0), Refusal(Sign(Pinned(Marked), null, Sha(Marked))));
        Assert.Equal((ErrorCodes.ConsentDeclined, 1), Refusal(Sign(Pinned(Marked), Marked, Sha(Marked))));
    }

    private static (string?, int) Refusal((SigningResult Result, int Calls) run) => (run.Result.Code, run.Calls);

    [Theory]
    [InlineData("https://localhost", true)]
    [InlineData("https://localhost:8443", true)]
    [InlineData("http://localhost", false)]
    [InlineData("https://localhost.example.test", false)]
    [InlineData("https://127.0.0.1", false)]
    [InlineData("nonsense", false)]
    public void Only_an_https_localhost_issuer_is_loopback(string issuer, bool allowed) =>
        Assert.Equal(allowed, Bounds.IsLoopbackIssuer(issuer));

    [Theory]
    [InlineData(1, true)]
    [InlineData(23, true)]
    [InlineData(25, false)]
    [InlineData(-1, false)]
    public void A_campaign_lasts_at_most_a_day(int hours, bool loads)
    {
        string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        File.WriteAllText(path, $$"""{"certificateSha256":"{{Sha(Marked)}}","expiresAt":"{{DateTimeOffset.UtcNow.AddHours(hours):yyyy-MM-ddTHH:mm:ssZ}}"}""");
        try
        {
            Assert.Equal(loads, Campaign.Load(path, TimeProvider.System) is not null);
        }
        finally
        {
            File.Delete(path);
        }

        Assert.Null(Campaign.Load(path, TimeProvider.System));
    }

    [Fact]
    public void It_composes_the_real_parts_refuses_the_inventory_and_stays_out_of_the_product()
    {
        string desktop = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        string host = File.ReadAllText(Path.Combine(desktop, "tests", "SignPort.AcceptanceHost", "Program.cs"));
        string restrictions = File.ReadAllText(Path.Combine(desktop, "tests", "SignPort.AcceptanceHost", "AcceptanceRestrictions.cs"));
        foreach (string composed in (string[])[
            "SigningServices.Create(", "new WpfConsentPrompt(", "new WpfSelectionPrompt(", "new WpfTrustRemovalPrompt(",
            "new PinnedSigner(", "new PinnedSelection(", "TrustProvisioner.CreateHandler", "inventory: InventoryAccess.Refused",
            "\"SignPort-SyntheticAcceptance\""])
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

        foreach (string file in Directory.EnumerateFiles(Path.Combine(desktop, "src"), "*", SearchOption.AllDirectories))
        {
            string text = File.ReadAllText(file);
            Assert.DoesNotContain("AcceptanceHost", text, StringComparison.Ordinal);
            Assert.DoesNotContain("syntheticacceptance", text, StringComparison.OrdinalIgnoreCase);
        }
    }
}
