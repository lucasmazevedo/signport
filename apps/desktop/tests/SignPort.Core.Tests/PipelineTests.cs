// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SignPort.Contracts;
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
            case "other certificate": world.Certificate = world.Certificate! with { Sha256 = new string('a', 64) }; break;
            case "elliptic certificate":
                using (var other = ECDsa.Create(ECCurve.NamedCurves.nistP256))
                {
                    world.Certificate = world.Certificate! with { SubjectPublicKeyInfo = other.ExportSubjectPublicKeyInfo() };
                }

                break;
            default:
                using (var weak = RSA.Create(1024))
                {
                    world.Certificate = world.Certificate! with { SubjectPublicKeyInfo = weak.ExportSubjectPublicKeyInfo() };
                }

                break;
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
                world.OnConsume = () =>
                {
                    using var other = RSA.Create(2048);
                    world.Certificate = world.Certificate! with { SubjectPublicKeyInfo = other.ExportSubjectPublicKeyInfo() };
                };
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

    private JsonNode Claims() => hub.Claims(world.Certificate!.Sha256);

    private SigningResult Execute(SignHashCommand command) => Pipeline(() => hub.Trust).Execute(TestData.RequestId, command);

    private SigningPipeline Pipeline(Func<TrustSnapshot> trust, VerificationPolicy? policy = null) =>
        new(trust, world, world, world, world, world, policy ?? VerificationPolicy.Default, new HostLog(log));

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
            Certificate = new PublicCertificate(
                "0d3c61a18544a97916ff01682072bba0f6ca447cd04e4b64c67075795529a35c", Rsa.ExportSubjectPublicKeyInfo());
            Sign = digest => Rsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }

        public RSA Rsa { get; } = RSA.Create(2048);

        public DateTimeOffset Now { get; set; } = DateTimeOffset.FromUnixTimeSeconds(Vectors.Now);

        public PublicCertificate? Certificate { get; set; }

        public bool Approve { get; set; } = true;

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

        public bool Confirm(ConsentManifest consent, DateTimeOffset expiresAt)
        {
            Consents++;
            Shown = consent;
            OnConsent?.Invoke();
            return Approve;
        }

        public ConsumeOutcome Consume(Uri endpoint, SignHashCommand command, AuthorizationClaims claims)
        {
            Consumes++;
            Endpoint = endpoint;
            OnConsume?.Invoke();
            return Outcome;
        }

        public ISigningKey Open(string certificateSha256)
        {
            Opens++;
            OnOpen?.Invoke();
            return new Key(this);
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
