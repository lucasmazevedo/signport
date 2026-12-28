// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Windows.Automation;
using SignPort.Consent;
using SignPort.Contracts;
using SignPort.Core;
using SignPort.Core.Tests;
using SignPort.Cryptography;
using SignPort.Security;

namespace SignPort.Windows.Tests;

/// <summary>
/// The real certificate store, CNG and CAPI software keys, the real consent window and the real consume
/// client against a loopback Hub. Evidence about software keys only (D3 and D4 are not formally accepted).
/// </summary>
[Collection(NativeWindows.Name)]
public sealed class SigningTests
{
    private static readonly byte[] Digest = SHA256.HashData("SignPort synthetic digest"u8);

    [Theory]
    [InlineData("cng")]
    [InlineData("capi")]
    [InlineData("capi-type-1")]
    public void A_software_key_signs_the_digest_as_given(string provider)
    {
        SyntheticKey.RequireUserStore();
        using SyntheticKey synthetic = SyntheticKey.Of(provider);

        using ISigningKey key = new UserStoreSigningKeys().Open(synthetic.Sha256, parentWindow: 0);
        byte[] signature = key.SignHash(Digest);

        Assert.True(synthetic.Verifies(Digest, signature));
        Assert.False(synthetic.Verifies(SHA256.HashData(Digest), signature));
    }

    /// <summary>Otherwise the cases above would say "type 1" and test something else.</summary>
    [Fact]
    public void The_type_1_key_is_recorded_as_an_imported_A1_is()
    {
        SyntheticKey.RequireUserStore();
        using SyntheticKey synthetic = SyntheticKey.CapiType1();

        Assert.Equal((1u, ProviderRecord.Enhanced), synthetic.StoredProvider());
    }

    /// <summary>
    /// Which path signs. The store records a provider; the platform asks CNG for the key first, and only without an
    /// answer the recorded CSP. What signs in <see cref="UserStoreSigningKeys"/> is the object this same call returns.
    /// </summary>
    [Theory]
    [InlineData("cng", "Microsoft Software Key Storage Provider")]
    [InlineData("capi", "Microsoft Enhanced RSA and AES Cryptographic Provider")]
    [InlineData("capi-type-1", ProviderRecord.Enhanced)]
    public void The_key_is_served_through_CNG_whatever_the_store_records(string kind, string provider)
    {
        SyntheticKey.RequireUserStore();
        using SyntheticKey synthetic = SyntheticKey.Of(kind);

        using RSA key = synthetic.OpenFromStore();

        RSACng cng = Assert.IsType<RSACng>(key);
        Assert.Equal(provider, cng.Key.Provider?.Provider);
    }

    /// <summary>So a SHA-256 signature by such a key is evidence of the CNG path: its own CryptoAPI cannot make one.</summary>
    [Fact]
    public void The_type_1_provider_itself_refuses_SHA_256()
    {
        SyntheticKey.RequireUserStore();
        using SyntheticKey synthetic = SyntheticKey.CapiType1();
        using RSACryptoServiceProvider key = synthetic.OpenRecordedCsp();

#pragma warning disable CA5350 // A control: the provider answers and the key is there; only SHA-256 is refused.
        Assert.NotEmpty(key.SignHash(SHA1.HashData(Digest), HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1));
#pragma warning restore CA5350
        CryptographicException refused = Assert.ThrowsAny<CryptographicException>(
            () => key.SignHash(Digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Equal(unchecked((int)0x80090008), refused.HResult); // NTE_BAD_ALGID
    }

    /// <summary>The pipeline passes the consent window as the parent of a provider window.</summary>
    [Theory]
    [InlineData("cng")]
    [InlineData("capi")]
    [InlineData("capi-type-1")]
    public void A_key_opened_with_a_parent_window_still_signs(string provider)
    {
        SyntheticKey.RequireUserStore();
        using SyntheticKey synthetic = SyntheticKey.Of(provider);
        byte[]? signature = null;
        var window = new Thread(() =>
        {
            var parent = new System.Windows.Window();
            nint handle = new System.Windows.Interop.WindowInteropHelper(parent).EnsureHandle();
            using ISigningKey key = new UserStoreSigningKeys().Open(synthetic.Sha256, handle);
            signature = key.SignHash(Digest);
            parent.Close();
        });
        window.SetApartmentState(ApartmentState.STA);
        window.Start();

        Assert.True(window.Join(TimeSpan.FromSeconds(30)));
        Assert.True(synthetic.Verifies(Digest, signature!));
    }

    [Fact]
    public void The_catalog_reads_the_user_store_and_does_not_depend_on_the_key_being_there()
    {
        SyntheticKey.RequireUserStore();
        using SyntheticKey synthetic = SyntheticKey.Cng();
        var catalog = new CertificateCatalog(new UserCertificateStore(), TimeProvider.System);

        synthetic.DeleteKey();

        CertificateSummary listed = Assert.Single(catalog.List(includeExpired: false), c => c.Sha256 == synthetic.Sha256);
        Assert.Equal(("SIGNPORT SINTETICO:***", "eligible", "RSA"), (listed.Subject, listed.Eligibility, listed.KeyAlgorithm));
        Assert.Equal(synthetic.Der, catalog.Find(synthetic.Sha256)!.Der);
        Assert.Empty(catalog.Chain(catalog.Find(synthetic.Sha256)!));
        KeyProviderException absent = Assert.Throws<KeyProviderException>(
            () => new UserStoreSigningKeys().Open(synthetic.Sha256, parentWindow: 0));
        Assert.Equal(ErrorCodes.DriverUnavailable, absent.Code);
    }

    [Fact]
    public void An_unknown_certificate_opens_nothing()
    {
        SyntheticKey.RequireUserStore();

        KeyProviderException missing = Assert.Throws<KeyProviderException>(
            () => new UserStoreSigningKeys().Open(new string('a', 64), parentWindow: 0));

        Assert.Equal(ErrorCodes.CertificateNotFound, missing.Code);
    }

    /// <summary>Using a provider in a host process puts nothing but frames on the browser pipe.</summary>
    [Theory]
    [InlineData("cng")]
    [InlineData("capi")]
    [InlineData("capi-type-1")]
    public void Provider_use_leaves_the_pipe_to_frames(string provider)
    {
        SyntheticKey.RequireUserStore();
        using SyntheticKey synthetic = SyntheticKey.Of(provider);

        var (exit, output, error) = TestData.RunTestHost(TestData.Framed(TestData.Request("getVersion")), "provider", synthetic.Sha256);

        Assert.Equal(HostSession.Ok, exit);
        Assert.Single(TestData.Frames(output));
        Assert.DoesNotContain("SINTETICO", error, StringComparison.Ordinal);
    }

    [Fact]
    public void An_approved_authorization_is_consumed_once_and_signed_once()
    {
        SyntheticKey.RequireUserStore();
        using var world = new World();
        Task<SigningResult> signing = world.Start();

        AutomationElement window = ConsentWindow.Await();
        ConsentWindow.Press(window, WpfConsentPrompt.ApproveId);
        SigningResult result = Wait(signing);

        Assert.Null(result.Code);
        Assert.True(world.Key.Verifies(world.Digest, result.Signature!));
        Assert.Single(world.Hub.Requests);
        Assert.Equal(1, world.Hub.Connections);
        Assert.False(ConsentWindow.Open());
    }

    [Theory]
    [InlineData("cancel", "CONSENT_DECLINED")]
    [InlineData("close", "CONSENT_DECLINED")]
    [InlineData("disconnect", "NATIVE_DISCONNECTED")]
    [InlineData("expiry", "AUTHORIZATION_EXPIRED")]
    public void Anything_but_an_approval_signs_nothing_and_contacts_nobody(string how, string code)
    {
        SyntheticKey.RequireUserStore();
        using var world = new World(lifetime: how == "expiry" ? 8 : 90);
        using var disconnected = new CancellationTokenSource();
        Task<SigningResult> signing = world.Start(disconnected.Token);

        AutomationElement window = ConsentWindow.Await();
        switch (how)
        {
            case "cancel":
                ConsentWindow.Press(window, WpfConsentPrompt.CancelId);
                break;
            case "close":
                ConsentWindow.Close(window);
                break;
            case "disconnect":
                disconnected.Cancel();
                break;
        }

        Assert.Equal(code, Wait(signing).Code);
        Assert.Empty(world.Hub.Requests);
        Assert.False(ConsentWindow.Open());
    }

    [Fact]
    public void Approval_is_not_possible_at_once()
    {
        SyntheticKey.RequireUserStore();
        using var world = new World();
        var shown = Stopwatch.StartNew();
        Task<SigningResult> signing = world.Start();

        AutomationElement window = ConsentWindow.Await();
        bool enabledAtOnce = ConsentWindow.Enabled(window, WpfConsentPrompt.ApproveId);
        bool early = shown.Elapsed < WpfConsentPrompt.EnableDelay;
        ConsentWindow.Press(window, WpfConsentPrompt.CancelId);

        Assert.Equal("CONSENT_DECLINED", Wait(signing).Code);
        Assert.False(early && enabledAtOnce);
    }

    /// <summary>Closing the window after approving takes the approval back while nothing is signed yet.</summary>
    [Fact]
    public void Closing_the_window_during_consumption_signs_nothing()
    {
        SyntheticKey.RequireUserStore();
        using var world = new World();
        using var asked = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        Func<Stream, Exchange, CancellationToken, Task> consumed = world.Hub.Answer;
        world.Hub.Answer = async (stream, exchange, stop) =>
        {
            asked.Set();
            release.Wait(stop);
            await consumed(stream, exchange, stop);
        };
        Task<SigningResult> signing = world.Start();
        AutomationElement window = ConsentWindow.Await();
        ConsentWindow.Press(window, WpfConsentPrompt.ApproveId);
        Assert.True(asked.Wait(30_000, TestContext.Current.CancellationToken));

        ConsentWindow.Close(window);
        Thread.Sleep(500);
        release.Set();

        Assert.Equal("CONSENT_DECLINED", Wait(signing).Code);
        Assert.Single(world.Hub.Requests);
    }

    private static SigningResult Wait(Task<SigningResult> signing)
    {
        Assert.True(signing.Wait(TimeSpan.FromSeconds(60)), "The pipeline did not finish.");
        return signing.Result;
    }

    /// <summary>One installation, one certificate, a Hub that confirms, a trust store on disk.</summary>
    private sealed class World : IDisposable
    {
        private readonly Installation installation = new("a", "kid-a", "01936f3c-0000-7000-8000-0000000000aa");
        private readonly string directory = Path.Combine(Path.GetTempPath(), $"signport-signing-{Guid.NewGuid():N}");
        private readonly SignHashCommand command;
        private readonly SigningPipeline pipeline;

        public World(long lifetime = 90)
        {
            var trust = new TrustStore(directory);
            trust.Update(_ => installation.Trust);
            JsonNode claims = installation.Claims(Key.Sha256);
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            claims["iat"] = now;
            claims["nbf"] = now;
            claims["exp"] = now + lifetime;
            Digest = Convert.FromBase64String((string)claims["signed_attributes_digest_b64"]!);
            command = installation.Command(claims);
            string attempt = (string)claims["attempt_id"]!;
            string jti = (string)claims["jti"]!;
            Hub.Answer = (stream, _, stop) => WireHub.Reply(
                stream, 200,
                $$"""{"authorization_id":"01936f3c-0000-7000-8000-0000000000cc","attempt_id":"{{attempt}}","jti":"{{jti}}","status":"consumed","consumed_at":"2026-12-13T12:00:00Z"}""",
                stop);
            pipeline = SigningServices.Create(
                trust, SigningServices.Providers(), new WpfConsentPrompt(0, TimeProvider.System), new HostLog(Stream.Null), Hub.Transport,
                @"Local\SignPort.Test." + Guid.NewGuid().ToString("N"));
        }

        public SyntheticKey Key { get; } = SyntheticKey.Cng();

        public WireHub Hub { get; } = new();

        public byte[] Digest { get; }

        public Task<SigningResult> Start(CancellationToken cancel = default) =>
            Task.Run(() => pipeline.Execute(TestData.RequestId, command, cancel), CancellationToken.None);

        public void Dispose()
        {
            Key.Dispose();
            Hub.Dispose();
            installation.Dispose();
            Directory.Delete(directory, recursive: true);
        }
    }
}
