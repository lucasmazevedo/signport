// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SignPort.Contracts;
using SignPort.Cryptography;
using SignPort.Security;

namespace SignPort.Core.Tests;

/// <summary>The pipeline with scripted consent, consumer and software keys that count every use.</summary>
public sealed partial class PipelineTests : IDisposable
{
    private const string InstanceA = "01936f3c-0000-7000-8000-0000000000aa";
    private const string Sentinel = "SENTINEL-9f3c";
    private readonly Installation hub = new("a", "kid-a", InstanceA);
    private readonly Scripted world = new();
    private readonly MemoryStream log = new();

    public void Dispose()
    {
        hub.Dispose();
        world.Dispose();
    }

    [Fact]
    public void An_approved_request_opens_and_signs_exactly_once()
    {
        JsonNode claims = Claims();

        SigningResult result = Execute(hub.Command(claims));

        Assert.Null(result.Code);
        Assert.True(world.Rsa.VerifyHash(
            Convert.FromBase64String((string)claims["signed_attributes_digest_b64"]!), result.Signature!,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Equal((1, 1, 1, 1), (world.Consents, world.Consumes, world.Opens, world.Signs));
        Assert.Equal(new Uri(hub.Issuer + "/api/v1/local/authorizations/consume"), world.Endpoint);
        Assert.Equal((string)claims["consent"]!["document"]!["title"]!, world.Shown!.DocumentTitle);
        Assert.Equal("Synthetic", world.CertificateName);
        Assert.Equal((42, 1), (world.Parent, world.Dismissed));
        Assert.Equal(TimeSpan.FromSeconds(90), world.Waited);
    }

    /// <summary>A trusted Hub naming another in its manifest is still shown under its own pinned issuer.</summary>
    [Fact]
    public void Consent_is_given_the_record_that_verified_the_signature()
    {
        using var other = new Installation("b", "kid-b", "01936f3c-0000-7000-8000-0000000000bb");
        JsonNode claims = Claims();
        claims["origin"] = other.Issuer;
        claims["consent"]!["instance"]!["origin"] = other.Issuer;
        claims["consent"]!["instance"]!["name"] = "B";
        Installation.Rehash(claims);
        var trust = new TrustSnapshot([hub.Record, other.Record]);

        Assert.Null(Pipeline(() => trust).Execute(TestData.RequestId, hub.Command(claims)).Code);
        Assert.Equal(hub.Issuer, world.Installation!.Issuer);
        Assert.Equal(new Uri(hub.Issuer + "/api/v1/local/authorizations/consume"), world.Endpoint);
    }

    [Theory]
    [InlineData("removed")]
    [InlineData("unreadable")]
    public void Trust_withdrawn_while_the_window_is_open_consumes_nothing(string change)
    {
        bool withdrawn = false;
        world.OnConsent = () => withdrawn = true;
        Func<TrustSnapshot> trust = () => !withdrawn ? hub.Trust
            : change == "removed" ? TrustSnapshot.Empty : throw new TrustStoreException(Sentinel);

        SigningResult result = Pipeline(trust).Execute(TestData.RequestId, hub.Command(Claims()));

        Assert.Equal("INSTANCE_UNTRUSTED", result.Code);
        Assert.Equal((1, 0, 0, 0), (world.Consents, world.Consumes, world.Opens, world.Signs));
    }

    /// <summary>The end of the browser pipe or a closed window stops the operation wherever it is.</summary>
    [Theory]
    [InlineData("disconnect during consent", "NATIVE_DISCONNECTED", 0, 0)]
    [InlineData("disconnect during consume", "NATIVE_DISCONNECTED", 1, 0)]
    [InlineData("disconnect during key open", "NATIVE_DISCONNECTED", 1, 1)]
    [InlineData("withdrawn during consent", "CONSENT_DECLINED", 0, 0)]
    [InlineData("withdrawn during consume", "CONSENT_DECLINED", 1, 0)]
    [InlineData("withdrawn during key open", "CONSENT_DECLINED", 1, 1)]
    public void An_abandoned_operation_never_signs(string when, string code, int consumes, int opens)
    {
        using var disconnected = new CancellationTokenSource();
        Action abandon = when.StartsWith("disconnect", StringComparison.Ordinal) ? disconnected.Cancel : () => world.Withdrawn = true;
        if (when.EndsWith("consent", StringComparison.Ordinal))
        {
            world.OnConsent = abandon;
        }
        else if (when.EndsWith("consume", StringComparison.Ordinal))
        {
            world.OnConsume = abandon;
        }
        else
        {
            world.OnOpen = abandon;
        }

        SigningResult result = Pipeline(() => hub.Trust).Execute(TestData.RequestId, hub.Command(Claims()), disconnected.Token);

        Assert.Equal(code, result.Code);
        Assert.Equal((consumes, opens, 0), (world.Consumes, world.Opens, world.Signs));
        Assert.Equal(opens, world.Closed);
    }

    [Theory]
    [InlineData(false, "CONSENT_DECLINED")]
    [InlineData(true, "NATIVE_DISCONNECTED")]
    public void A_signature_made_while_the_operation_was_abandoned_is_discarded(bool disconnect, string code)
    {
        using var disconnected = new CancellationTokenSource();
        Func<byte[], byte[]> sign = world.Sign;
        world.Sign = digest =>
        {
            byte[] signature = sign(digest);
            if (disconnect)
            {
                disconnected.Cancel();
            }
            else
            {
                world.Withdrawn = true;
            }

            return signature;
        };

        SigningResult result = Pipeline(() => hub.Trust).Execute(TestData.RequestId, hub.Command(Claims()), disconnected.Token);

        Assert.Equal((code, null), (result.Code, result.Signature));
        Assert.Equal((1, 1, 1), (world.Consumes, world.Opens, world.Signs));
    }

    [Fact]
    public void Without_the_turn_no_window_opens_and_nothing_is_consumed()
    {
        world.TurnAvailable = false;

        Assert.Equal("AUTHORIZATION_EXPIRED", Execute(hub.Command(Claims())).Code);
        Assert.Equal((0, 0, 0, 0), (world.Consents, world.Consumes, world.Opens, world.Signs));
    }

    /// <summary>For example a PKCS#11 token that would need an application-supplied PIN.</summary>
    [Fact]
    public void A_certificate_no_provider_can_sign_with_is_refused_before_consent()
    {
        world.Unusable = "DRIVER_UNAVAILABLE";

        Assert.Equal("DRIVER_UNAVAILABLE", Execute(hub.Command(Claims())).Code);
        Assert.Equal((0, 0, 0, 0), (world.Consents, world.Consumes, world.Opens, world.Signs));
    }

    [Fact]
    public void A_window_closed_by_the_expiry_answers_expired()
    {
        world.Approve = false;
        world.OnConsent = () => world.Now = world.Now.AddSeconds(90);

        Assert.Equal("AUTHORIZATION_EXPIRED", Execute(hub.Command(Claims())).Code);
        Assert.Equal((0, 0, 0), (world.Consumes, world.Opens, world.Signs));
    }

    [Fact]
    public void A_window_that_fails_denies()
    {
        world.OnConsent = () => throw new InvalidOperationException(Sentinel);
        JsonNode claims = Claims();
        SignHashCommand command = hub.Command(claims);

        Assert.Equal("INTERNAL_ERROR", Execute(command).Code);
        Assert.Equal((0, 0, 0), (world.Consumes, world.Opens, world.Signs));
        AssertSanitized(claims, command);
    }

    [Theory]
    [InlineData("PIN_CANCELLED", true)]
    [InlineData("TOKEN_REMOVED", true)]
    [InlineData("DRIVER_UNAVAILABLE", true)]
    [InlineData("PIN_BLOCKED", false)]
    [InlineData("TOKEN_REMOVED", false)]
    [InlineData("UNSUPPORTED_ALGORITHM", false)]
    public void A_provider_failure_keeps_its_code_and_is_not_retried(string code, bool atOpen)
    {
        var failure = new KeyProviderException(code, new CryptographicException(Sentinel));
        if (atOpen)
        {
            world.OnOpen = () => throw failure;
        }
        else
        {
            world.Sign = _ => throw failure;
        }

        JsonNode claims = Claims();
        SignHashCommand command = hub.Command(claims);

        Assert.Equal(code, Execute(command).Code);
        Assert.Equal((1, 1, atOpen ? 0 : 1), (world.Consumes, world.Opens, world.Signs));
        AssertSanitized(claims, command);
    }

    [Fact]
    public void The_log_accepts_no_free_text()
    {
        new HostLog(log).Write(HostEvent.Failure, Sentinel + " message", "rid " + Sentinel);

        Assert.Equal("ev=1005 outcome=INVALID_OUTCOME\n", Encoding.UTF8.GetString(log.ToArray()));
    }

    /// <summary>Every refusal of the Protocol vectors, replayed through the whole pipeline.</summary>
    [Theory]
    [InlineData("authorization-jws.vectors.json")]
    [InlineData("authorization-jws-strict.vectors.json")]
    public void No_refused_vector_reaches_consent_consume_or_key(string file)
    {
        foreach (var vector in Vectors.Cases(file).Where(c => c.Expect != "valid"))
        {
            world.Now = DateTimeOffset.FromUnixTimeSeconds(vector.Now);

            SigningResult result = Pipeline(() => vector.Trust, vector.Policy).Execute(TestData.RequestId, vector.Command);

            Assert.True(result.Code == vector.Expect, $"{vector.Name}: {result.Code}");
        }

        Assert.Equal((0, 0, 0, 0), (world.Consents, world.Consumes, world.Opens, world.Signs));
    }

    [Theory]
    [InlineData("untrusted", "INSTANCE_UNTRUSTED")]
    [InlineData("store", "INSTANCE_UNTRUSTED")]
    [InlineData("origin", "ORIGIN_DENIED")]
    [InlineData("expired", "AUTHORIZATION_EXPIRED")]
    [InlineData("signature", "AUTHORIZATION_INVALID")]
    [InlineData("absent certificate", "CERT_NOT_FOUND")]
    [InlineData("other certificate", "CERT_NOT_FOUND")]
    [InlineData("elliptic certificate", "UNSUPPORTED_ALGORITHM")]
    [InlineData("small key", "UNSUPPORTED_ALGORITHM")]
    public void A_request_refused_before_consent_shows_nothing(string denial, string code)
    {
        switch (denial)
        {
            case "elliptic certificate": world.Certificate = Scripted.EllipticCertificate(); break;
            case "small key": world.Certificate = Scripted.RsaCertificate(1024); break;
        }

        JsonNode claims = Claims();
        SignHashCommand command = hub.Command(claims);
        Func<TrustSnapshot> trust = () => hub.Trust;
        switch (denial)
        {
            case "untrusted": trust = () => TrustSnapshot.Empty; break;
            case "store": trust = () => throw new TrustStoreException(Sentinel); break;
            case "origin": command = command with { Origin = "https://evil.example.invalid" }; break;
            case "expired": world.Now = world.Now.AddHours(1); break;
            case "signature": command = command with { Authorization = command.Authorization[..^4] + "AAAA" }; break;
            case "absent certificate": world.Certificate = null; break;
            case "other certificate": world.Certificate = Scripted.RsaCertificate(2048); break;
            default: break;
        }

        SigningResult result = Pipeline(trust).Execute(TestData.RequestId, command);

        Assert.Equal(code, result.Code);
        Assert.Equal((0, 0, 0, 0), (world.Consents, world.Consumes, world.Opens, world.Signs));
        AssertSanitized(claims, command);
    }

    [Fact]
    public void A_declined_consent_consumes_nothing()
    {
        world.Approve = false;

        Assert.Equal("CONSENT_DECLINED", Execute(hub.Command(Claims())).Code);
        Assert.Equal((1, 0, 0, 0), (world.Consents, world.Consumes, world.Opens, world.Signs));
    }

    [Fact]
    public void An_approval_given_after_the_expiry_consumes_nothing()
    {
        world.OnConsent = () => world.Now = world.Now.AddSeconds(120);

        Assert.Equal("AUTHORIZATION_EXPIRED", Execute(hub.Command(Claims())).Code);
        Assert.Equal((1, 0, 0, 0), (world.Consents, world.Consumes, world.Opens, world.Signs));
    }

    [Theory]
    [InlineData(ConsumeOutcome.Invalid, "AUTHORIZATION_INVALID")]
    [InlineData(ConsumeOutcome.Replay, "REPLAY")]
    [InlineData(ConsumeOutcome.Revoked, "AUTHORIZATION_REVOKED")]
    [InlineData(ConsumeOutcome.Expired, "AUTHORIZATION_EXPIRED")]
    [InlineData(ConsumeOutcome.Failed, "AUTHORIZATION_CONSUME_FAILED")]
    [InlineData((ConsumeOutcome)99, "AUTHORIZATION_CONSUME_FAILED")]
    public void Only_a_confirmed_consumption_continues(ConsumeOutcome outcome, string code)
    {
        world.Outcome = outcome;

        Assert.Equal(code, Execute(hub.Command(Claims())).Code);
        Assert.Equal((1, 0, 0), (world.Consumes, world.Opens, world.Signs));
    }

    [Theory]
    [InlineData("consume throws", "AUTHORIZATION_CONSUME_FAILED", 0)]
    [InlineData("consume late", "AUTHORIZATION_CONSUME_FAILED", 0)]
    [InlineData("certificate replaced", "CERT_NOT_FOUND", 0)]
    [InlineData("certificate removed", "CERT_NOT_FOUND", 0)]
    [InlineData("check late", "AUTHORIZATION_CONSUME_FAILED", 0)]
    [InlineData("expired after consume", "AUTHORIZATION_EXPIRED", 0)]
    [InlineData("key opened late", "AUTHORIZATION_CONSUME_FAILED", 1)]
    public void A_change_around_consumption_stops_before_signing(string change, string code, int opens)
    {
        switch (change)
        {
            case "consume throws": world.OnConsume = () => throw new InvalidOperationException(Sentinel); break;
            case "consume late": world.OnConsume = () => world.Elapse(11); break;
            case "certificate replaced":
                world.OnConsume = () => world.Certificate = Scripted.RsaCertificate(2048);
                break;
            case "certificate removed": world.OnConsume = () => world.Certificate = null; break;
            case "check late": world.OnConsume = () => world.OnFind = () => world.Elapse(6); break;
            case "expired after consume": world.OnConsume = () => world.Now = world.Now.AddSeconds(200); break;
            default: world.OnOpen = () => world.Elapse(6); break;
        }

        JsonNode claims = Claims();
        SignHashCommand command = hub.Command(claims);

        Assert.Equal(code, Execute(command).Code);
        Assert.Equal((1, opens, 0), (world.Consumes, world.Opens, world.Signs));
        Assert.Equal(opens, world.Closed);
        AssertSanitized(claims, command);
    }

    [Theory]
    [InlineData("throws")]
    [InlineData("wrong signature")]
    public void A_failing_key_is_used_once_and_its_message_is_not_logged(string failure)
    {
        world.Sign = failure == "throws"
            ? _ => throw new CryptographicException(Sentinel)
            : digest => new byte[256];
        JsonNode claims = Claims();
        SignHashCommand command = hub.Command(claims);

        SigningResult result = Execute(command);

        Assert.Equal("INTERNAL_ERROR", result.Code);
        Assert.Null(result.Signature);
        Assert.Equal((1, 1, 1), (world.Opens, world.Signs, world.Closed));
        AssertSanitized(claims, command);
    }

    [Fact]
    public void A_successful_request_logs_identifiers_only()
    {
        JsonNode claims = Claims();
        SignHashCommand command = hub.Command(claims);

        Assert.True(Execute(command).Succeeded);
        AssertSanitized(claims, command);
        Assert.Equal(nameof(SignHashCommand), command.ToString());
    }

    private JsonNode Claims() => hub.Claims(Convert.ToHexStringLower(SHA256.HashData(world.Certificate!.Der)));

    private SigningResult Execute(SignHashCommand command) => Pipeline(() => hub.Trust).Execute(TestData.RequestId, command);

    private SigningPipeline Pipeline(Func<TrustSnapshot> trust, VerificationPolicy? policy = null) =>
        new(trust, world, world, world, world, world.Turn, world, policy ?? VerificationPolicy.Default, new HostLog(log));

    /// <summary>Records hold event id, outcome, request id, exception types and HResults, nothing else.</summary>
    private void AssertSanitized(JsonNode claims, SignHashCommand command)
    {
        string text = Encoding.UTF8.GetString(log.ToArray());
        string[] secrets =
        [
            Sentinel, .. command.Authorization.Split('.'), command.SignedAttributesDigestB64, command.CertificateSha256,
            (string)claims["jti"]!, (string)claims["attempt_id"]!, (string)claims["consent"]!["document"]!["title"]!,
            (string)claims["consent"]!["certificate"]!["subject"]!, (string)claims["consent"]!["signer"]!["display_name"]!, hub.Issuer,
        ];

        Assert.NotEmpty(text);
        Assert.All(secrets, secret => Assert.DoesNotContain(secret, text, StringComparison.Ordinal));
        Assert.All(text.Split('\n', StringSplitOptions.RemoveEmptyEntries), line => Assert.Matches(Record(), line.TrimEnd('\r')));
    }

    [GeneratedRegex(@"^ev=1[0-9]{3} outcome=[A-Z_]+( rid=[0-9a-f-]{36})?( ex=[\w.+`]+ hr=0x[0-9A-F]{8})*$")]
    private static partial Regex Record();

    private sealed class Scripted : TimeProvider, ICertificateCatalog, IConsentPrompt, IAuthorizationConsumer, ISigningKeys, IDisposable
    {
        private long ticks;

        public Scripted()
        {
            Certificate = Issue(new CertificateRequest("CN=Synthetic", Rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            Sign = digest => Rsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }

        public RSA Rsa { get; } = RSA.Create(2048);

        public TrustedInstance? Installation { get; private set; }

        public static PublicCertificate RsaCertificate(int bits)
        {
            using var key = RSA.Create(bits);
            return Issue(new CertificateRequest("CN=Other", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }

        public static PublicCertificate EllipticCertificate()
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            return Issue(new CertificateRequest("CN=Elliptic", key, HashAlgorithmName.SHA256));
        }

        private static PublicCertificate Issue(CertificateRequest request)
        {
            using X509Certificate2 certificate = request.CreateSelfSigned(
                DateTimeOffset.FromUnixTimeSeconds(Vectors.Now).AddDays(-1), DateTimeOffset.FromUnixTimeSeconds(Vectors.Now).AddDays(1));
            return new PublicCertificate(certificate.RawData);
        }

        public DateTimeOffset Now { get; set; } = DateTimeOffset.FromUnixTimeSeconds(Vectors.Now);

        public PublicCertificate? Certificate { get; set; }

        public bool Approve { get; set; } = true;

        public string? Unusable { get; set; }

        public string? Refusal(string certificateSha256) => Unusable;

        public ConsumeOutcome Outcome { get; set; } = ConsumeOutcome.Consumed;

        public Func<byte[], byte[]> Sign { get; set; }

        public Action? OnConsent { get; set; }

        public Action? OnConsume { get; set; }

        public Action? OnFind { get; set; }

        public Action? OnOpen { get; set; }

        public int Consents { get; private set; }

        public int Consumes { get; private set; }

        public int Opens { get; private set; }

        public int Signs { get; private set; }

        public int Closed { get; private set; }

        public ConsentManifest? Shown { get; private set; }

        public string? CertificateName { get; private set; }

        public bool Withdrawn { get; set; }

        public bool TurnAvailable { get; set; } = true;

        public TimeSpan Waited { get; private set; }

        public nint Parent { get; private set; }

        public int Dismissed { get; set; }

        public Uri? Endpoint { get; private set; }

        public override long TimestampFrequency => 1;

        public override long GetTimestamp() => ticks;

        public override DateTimeOffset GetUtcNow() => Now;

        public void Elapse(int seconds) => ticks += seconds;

        public void Dispose() => Rsa.Dispose();

        public PublicCertificate? Find(string sha256)
        {
            OnFind?.Invoke();
            return Certificate;
        }

        public IConsentSession? Confirm(ConsentRequest request, CancellationToken cancel)
        {
            Consents++;
            Installation = request.Installation;
            Shown = request.Manifest;
            CertificateName = request.CertificateName;
            OnConsent?.Invoke();
            return Approve ? new Approval(this) : null;
        }

        public IDisposable? Turn(TimeSpan wait, CancellationToken cancel)
        {
            Waited = wait;
            return TurnAvailable ? new Approval(null) : null;
        }

        public ConsumeOutcome Consume(Uri endpoint, SignHashCommand command, AuthorizationClaims claims, CancellationToken cancel)
        {
            Consumes++;
            Endpoint = endpoint;
            OnConsume?.Invoke();
            return Outcome;
        }

        public ISigningKey Open(string certificateSha256, nint parentWindow)
        {
            Opens++;
            Parent = parentWindow;
            OnOpen?.Invoke();
            return new Key(this);
        }

        private sealed class Approval(Scripted? world) : IConsentSession
        {
            public nint WindowHandle => world is null ? 0 : 42;

            public bool Withdrawn => world is not null && world.Withdrawn;

            public void Dispose()
            {
                if (world is not null)
                {
                    world.Dismissed++;
                }
            }
        }

        private sealed class Key(Scripted world) : ISigningKey
        {
            public byte[] SignHash(byte[] sha256Digest)
            {
                world.Signs++;
                return world.Sign(sha256Digest);
            }

            public void Dispose() => world.Closed++;
        }
    }
}
