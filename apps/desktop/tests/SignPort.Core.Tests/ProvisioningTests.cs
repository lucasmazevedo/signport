// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core.Tests;

public sealed class ProvisioningTests : IDisposable
{
    private const string InstanceA = "01936f3c-0000-7000-8000-0000000000aa";
    private const string InstanceB = "01936f3c-0000-7000-8000-0000000000bb";
    private readonly string directory = Path.Combine(Path.GetTempPath(), "signport-trust-" + Guid.NewGuid().ToString("N"));
    private readonly Installation a = new("a", "kid-a", InstanceA);
    private readonly Installation b = new("b", "kid-b", InstanceB);
    private readonly FakeHubs hubs = new();
    private readonly TrustStore store;
    private readonly MemoryStream log = new();

    public ProvisioningTests()
    {
        store = new TrustStore(directory);
        hubs.Publish(a);
        hubs.Publish(b);
    }

    public void Dispose()
    {
        a.Dispose();
        b.Dispose();
        if (Directory.Exists(directory))
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    /// <summary>The literal the Hub command of D6 must print for the same key.</summary>
    [Fact]
    public void The_thumbprint_of_the_fixture_key_is_the_published_literal()
    {
        JsonNode jwk = Vectors.Load("authorization-jws.vectors.json")["trust"]!["jwks"]!["keys"]![0]!;

        Assert.Equal("ltsY7Pky6NFQknrS3VNuMHbMkODJg7uRiWy_8ojRCtM", Es256.Thumbprint(Vectors.Jwk(jwk)));
    }

    [Fact]
    public async Task A_matching_installation_is_stored_after_two_requests_to_its_issuer()
    {
        Assert.Equal(0, await Add(a));

        TrustedInstance stored = Assert.Single(store.Load().Instances);
        Assert.Equal((a.InstanceId, a.Issuer), (stored.InstanceId, stored.Issuer));
        Assert.Equal(a.Jwk, Assert.Single(stored.Keys));

        // jwks_uri of the identity document points elsewhere and is not followed.
        Assert.Equal([a.Issuer + "/api/v1/instance", a.Issuer + "/.well-known/jwks.json"], hubs.Requests);
        Assert.All(hubs.Versions, v => Assert.Equal((HttpVersion.Version11, HttpVersionPolicy.RequestVersionExact), v));
    }

    [Theory]
    [InlineData("issuer")]
    [InlineData("instance_id")]
    [InlineData("thumbprint")]
    [InlineData("kid")]
    [InlineData("protocol")]
    [InlineData("second key")]
    public async Task A_mismatch_writes_nothing(string mismatch)
    {
        string kid = a.Jwk.Kid;
        string thumbprint = Es256.Thumbprint(a.Jwk);
        string[] extra = [];
        switch (mismatch)
        {
            case "issuer": hubs.Identity(a.Issuer)["issuer"] = b.Issuer; break;
            case "instance_id": hubs.Identity(a.Issuer)["instance_id"] = b.InstanceId; break;
            case "thumbprint": thumbprint = Es256.Thumbprint(b.Jwk); break;
            case "kid": kid = "other"; break;
            case "protocol": hubs.Identity(a.Issuer)["native_protocols"] = new JsonArray(2); break;
            default: extra = ["--key", "missing=" + thumbprint]; break;
        }

        int exit = await Run(["trust", "add", "--issuer", a.Issuer, "--instance-id", a.InstanceId, "--key", $"{kid}={thumbprint}", .. extra]);

        Assert.Equal(1, exit);
        Assert.False(File.Exists(Path.Combine(directory, "trust.json")));
    }

    [Theory]
    [InlineData("redirect")]
    [InlineData("status")]
    [InlineData("content type")]
    [InlineData("too large")]
    [InlineData("duplicate member")]
    [InlineData("schema")]
    [InlineData("transport")]
    [InlineData("keys")]
    public async Task A_response_outside_the_profile_writes_nothing(string fault)
    {
        hubs.Fault = fault;

        Assert.Equal(1, await Add(a));
        Assert.False(File.Exists(Path.Combine(directory, "trust.json")));
        Assert.Contains("outcome=FETCH_FAILED", Log(), StringComparison.Ordinal);
        Assert.DoesNotContain("sentinel", Log(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("http://a.example.invalid")]
    [InlineData("https://a.example.invalid/")]
    [InlineData("https://a.example.invalid/path")]
    [InlineData("https://user@a.example.invalid")]
    [InlineData("https://A.example.invalid")]
    public async Task Only_a_canonical_https_origin_is_contacted(string issuer)
    {
        Assert.Equal(1, await Run(["trust", "add", "--issuer", issuer, "--instance-id", InstanceA, "--key", $"kid-a={Es256.Thumbprint(a.Jwk)}"]));
        Assert.Empty(hubs.Requests);
    }

    [Fact]
    public async Task Rotation_adds_a_confirmed_key_and_removal_takes_keys_away()
    {
        using var next = new Installation("a", "kid-a2", InstanceA);
        Assert.Equal(0, await Add(a));
        hubs.Publish(a, next);

        Assert.Equal(0, await Run(["trust", "add-key", "--instance-id", InstanceA, "--key", $"kid-a2={Es256.Thumbprint(next.Jwk)}"]));
        Assert.Equal(["kid-a", "kid-a2"], Assert.Single(store.Load().Instances).Keys.Select(k => k.Kid));

        Assert.Equal(0, await Run(["trust", "remove-key", "--instance-id", InstanceA, "--key", "kid-a"]));
        Assert.Equal("kid-a2", Assert.Single(Assert.Single(store.Load().Instances).Keys).Kid);

        Assert.Equal(1, await Run(["trust", "remove-key", "--instance-id", InstanceA, "--key", "kid-a"]));
        Assert.Equal(0, await Run(["trust", "remove-key", "--instance-id", InstanceA, "--key", "kid-a2"]));
        Assert.Empty(store.Load().Instances);
        Assert.Equal(1, await Run(["trust", "remove", "--instance-id", InstanceA]));
    }

    [Fact]
    public async Task A_pinned_key_id_is_never_replaced_or_shared()
    {
        using var replaced = new Installation("a", "kid-a", InstanceA);
        using var copied = new Installation("b", "kid-a", InstanceB);
        Assert.Equal(0, await Add(a));
        byte[] before = File.ReadAllBytes(Path.Combine(directory, "trust.json"));

        hubs.Publish(replaced);
        Assert.Equal(1, await Run(["trust", "add-key", "--instance-id", InstanceA, "--key", $"kid-a={Es256.Thumbprint(replaced.Jwk)}"]));
        hubs.Publish(copied);
        Assert.Equal(1, await Add(copied));

        Assert.Equal(before, File.ReadAllBytes(Path.Combine(directory, "trust.json")));
        Assert.Contains("outcome=CONFLICT", Log(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_known_installation_or_issuer_is_not_replaced()
    {
        using var moved = new Installation("a", "kid-new", InstanceB);
        Assert.Equal(0, await Add(a));
        hubs.Publish(moved);

        Assert.Equal(1, await Add(moved));
        Assert.Equal(1, await Add(a));
        Assert.Equal(a.InstanceId, Assert.Single(store.Load().Instances).InstanceId);

        Assert.Equal(0, await Run(["trust", "remove", "--instance-id", InstanceA]));
        Assert.Equal(0, await Add(moved));
    }

    [Fact]
    public async Task Adding_a_key_to_an_unknown_installation_contacts_nothing()
    {
        Assert.Equal(1, await Run(["trust", "add-key", "--instance-id", InstanceA, "--key", $"kid-a={Es256.Thumbprint(a.Jwk)}"]));
        Assert.Empty(hubs.Requests);
    }

    [Theory]
    [InlineData("trust")]
    [InlineData("trust", "accept")]
    [InlineData("trust", "add", "--issuer", "https://a.example.invalid")]
    [InlineData("trust", "add", "--issuer")]
    [InlineData("trust", "remove", "--instance-id", InstanceA, "--force", "yes")]
    [InlineData("trust", "add", "--jwks", "https://a.example.invalid/keys", "--instance-id", InstanceA, "--key", "k=t")]
    public async Task Anything_else_is_a_usage_error(params string[] arguments)
    {
        Assert.Equal(64, await Run(arguments));
        Assert.Empty(hubs.Requests);
        Assert.False(Directory.Exists(directory));
    }

    [Fact]
    public async Task List_shows_the_pinned_public_identifiers()
    {
        await Add(a);
        var output = new StringWriter();

        Assert.Equal(0, await TrustCommandLine.RunAsync(["trust", "list"], store, hubs.Transport, output, new HostLog(log)));

        Assert.Contains($"{a.InstanceId} {a.Issuer}", output.ToString(), StringComparison.Ordinal);
        Assert.Contains($"kid-a {Es256.Thumbprint(a.Jwk)}", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void The_real_transport_follows_no_redirect_and_keeps_platform_tls_validation()
    {
        using SocketsHttpHandler handler = TrustProvisioner.CreateHandler();

        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseCookies);
        Assert.Null(handler.Credentials);
        Assert.Null(handler.DefaultProxyCredentials);
        Assert.Null(handler.SslOptions.RemoteCertificateValidationCallback);
        Assert.Equal(System.Security.Cryptography.X509Certificates.X509RevocationMode.Online, handler.SslOptions.CertificateRevocationCheckMode);
    }

    private Task<int> Add(Installation hub) => Run(
        ["trust", "add", "--issuer", hub.Issuer, "--instance-id", hub.InstanceId, "--key", $"{hub.Jwk.Kid}={Es256.Thumbprint(hub.Jwk)}"]);

    private Task<int> Run(string[] arguments) =>
        TrustCommandLine.RunAsync(arguments, store, hubs.Transport, TextWriter.Null, new HostLog(log));

    private string Log() => Encoding.UTF8.GetString(log.ToArray());

    /// <summary>In-memory installations; records every request the provisioner makes.</summary>
    private sealed class FakeHubs
    {
        private readonly Dictionary<string, (JsonObject Identity, Installation[] Keys)> published = [];

        public List<string> Requests { get; } = [];

        public List<(Version, HttpVersionPolicy)> Versions { get; } = [];

        public string? Fault { get; set; }

        public Func<HttpMessageHandler> Transport => () => new Handler(this);

        public JsonObject Identity(string issuer) => published[issuer].Identity;

        public void Publish(params Installation[] keys)
        {
            Installation first = keys[0];
            var identity = new JsonObject
            {
                ["instance_id"] = first.InstanceId,
                ["issuer"] = first.Issuer,
                ["name"] = "Synthetic",
                ["hub_version"] = "0.1.0",
                ["api_versions"] = new JsonArray("v1"),
                ["native_protocols"] = new JsonArray(1),
                ["authorization_audience"] = "org.signport.nativehost",
                ["jwks_uri"] = "https://elsewhere.example.invalid/keys",
                ["source_code_url"] = "https://source.example.invalid/signport",
            };
            published[first.Issuer] = (identity, keys);
        }

        private HttpResponseMessage Answer(HttpRequestMessage request)
        {
            Requests.Add(request.RequestUri!.AbsoluteUri);
            Versions.Add((request.Version, request.VersionPolicy));
            var (identity, keys) = published[request.RequestUri.GetLeftPart(UriPartial.Authority)];
            bool jwks = request.RequestUri.AbsolutePath == "/.well-known/jwks.json";
            string body = jwks
                ? new JsonObject
                {
                    ["keys"] = new JsonArray([.. keys.Select(k => (JsonNode)new JsonObject
                    {
                        ["kty"] = "EC",
                        ["crv"] = "P-256",
                        ["x"] = k.Jwk.X,
                        ["y"] = k.Jwk.Y,
                        ["kid"] = k.Jwk.Kid,
                        ["use"] = "sig",
                        ["alg"] = "ES256",
                    })]),
                }.ToJsonString()
                : identity.ToJsonString();
            var status = HttpStatusCode.OK;
            string type = "application/json";
            switch (Fault)
            {
                case "redirect": status = HttpStatusCode.Found; break;
                case "status": status = HttpStatusCode.ServiceUnavailable; break;
                case "content type": type = "text/html"; break;
                case "too large": body += new string(' ', 16_385); break;
                case "duplicate member" when !jwks: body = body.Insert(1, "\"issuer\":\"https://sentinel.example.invalid\","); break;
                case "schema" when !jwks: body = body.Insert(1, "\"sentinel\":1,"); break;
                case "transport": throw new HttpRequestException("sentinel");
                case "keys" when jwks: body = """{"keys":[]}"""; break;
                default: break;
            }

            return new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, type) };
        }

        private sealed class Handler(FakeHubs hubs) : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
                Task.FromResult(hubs.Answer(request));
        }
    }
}
