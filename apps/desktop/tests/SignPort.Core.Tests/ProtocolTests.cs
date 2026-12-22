// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core.Tests;

public sealed class ProtocolTests
{
    private static readonly HostIdentity Identity = new("0.1.0-dev", "windows-x64");

    private const string SignHashPayload = """
        {"origin":"https://hub.example.invalid","attemptId":"01936f3c-0000-7000-8000-000000000004","signedAttributesDigestB64":"//0rVG4gB7nrYwgVR0XZn5PfJlNXUS9vUn5kzLY9NAc=","digestAlgorithm":"SHA-256","signatureAlgorithm":"RSA_PKCS1_V1_5","certificateSha256":"0d3c61a18544a97916ff01682072bba0f6ca447cd04e4b64c67075795529a35c","authorization":"eyJhbGciOiJFUzI1NiJ9.eyJzeW50aGV0aWMiOnRydWV9.c3ludGhldGljLXNpZ25hdHVyZS1ub3QtdmFsaWQ"}
        """;

    public static TheoryData<string, string, bool> Fixtures() => ToTheory(Cases("request.cases.json"));

    public static TheoryData<string, string, bool> Protocol2Fixtures() => ToTheory(Cases("protocol-2", "request.cases.json"));

    private static TheoryData<string, string, bool> ToTheory(List<(string Name, string Json, bool Valid)> cases)
    {
        var data = new TheoryData<string, string, bool>();
        foreach ((string name, string json, bool valid) in cases)
        {
            data.Add(name, json, valid);
        }

        return data;
    }

    private static List<(string Name, string Json, bool Valid)> Cases(params string[] path)
    {
        var data = new List<(string Name, string Json, bool Valid)>();
        JsonNode file = JsonNode.Parse(File.ReadAllText(Path.Combine(
            [TestData.RepositoryRoot, "packages", "protocol", "fixtures", "v1", "native", .. path])))!;
        JsonArray valid = file["valid"]!.AsArray();
        foreach (JsonNode? entry in valid)
        {
            data.Add(((string)entry!["name"]!, entry["data"]!.ToJsonString(), true));
        }

        foreach (JsonNode? entry in file["invalid"]!.AsArray())
        {
            JsonNode document = entry!["data"]?.DeepClone() ?? valid[(int)entry["base"]!]!["data"]!.DeepClone();
            foreach (JsonNode? operation in entry["patch"]?.AsArray() ?? [])
            {
                Apply(document, operation!);
            }

            data.Add(((string)entry["name"]!, document.ToJsonString(), false));
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Fixtures))]
    public void Validator_agrees_with_the_protocol_fixtures(string name, string json, bool valid)
    {
        using JsonDocument document = JsonDocument.Parse(json);

        Assert.True(RequestValidator.IsValid(document.RootElement) == valid, name);
    }

    [Theory]
    [MemberData(nameof(Protocol2Fixtures))]
    public void Protocol_2_validator_agrees_with_the_protocol_fixtures(string name, string json, bool valid)
    {
        using JsonDocument document = JsonDocument.Parse(json);

        Assert.True(RequestValidator2.IsValid(document.RootElement) == valid, name);
    }

    /// <summary>Each protocol refuses the other's requests: the version is part of what is validated.</summary>
    [Fact]
    public void Each_protocol_refuses_the_other_protocols_requests()
    {
        foreach ((string name, string json, bool valid) in Cases("protocol-2", "request.cases.json"))
        {
            using JsonDocument document = JsonDocument.Parse(json);
            // The protocol 2 negative case "protocol 1" is a protocol 1 request: the only one protocol 1 may accept.
            bool first = document.RootElement.TryGetProperty("protocol", out JsonElement number)
                && number.ValueKind == JsonValueKind.Number && number.GetRawText() == "1";
            if (!first)
            {
                Assert.False(RequestValidator.IsValid(document.RootElement), name);
            }
            if (valid)
            {
                // The same request as protocol 1: valid exactly when its action is a protocol 1 action.
                using JsonDocument asFirst = JsonDocument.Parse(json.Replace("\"protocol\":2", "\"protocol\":1", StringComparison.Ordinal));
                bool trustAction = document.RootElement.GetProperty("action").GetString() is Actions.GetTrustStatus or Actions.RemoveTrust or Actions.SelectCertificate;
                Assert.True(RequestValidator.IsValid(asFirst.RootElement) == !trustAction, name);
            }
        }

        foreach ((string name, string json, bool _) in Cases("request.cases.json"))
        {
            using JsonDocument document = JsonDocument.Parse(json);
            Assert.False(RequestValidator2.IsValid(document.RootElement), name);
        }
    }

    /// <summary>
    /// A host with the trust actions answers every protocol 1 request exactly as a protocol 1 host does, except
    /// that it lists protocol 2 among its supported versions (plan P3 §6.5: an existing client picks 1).
    /// </summary>
    [Fact]
    public void A_dual_version_host_answers_protocol_1_as_before()
    {
        using var world = new TrustWorld();
        var single = new Dispatcher(Identity, new HostLog(Stream.Null));
        Dispatcher dual = world.Dispatcher();
        foreach ((string name, string request) in Protocol1Cases())
        {
            string before = Encoding.UTF8.GetString(single.Handle(Encoding.UTF8.GetBytes(request)));
            string after = Encoding.UTF8.GetString(dual.Handle(Encoding.UTF8.GetBytes(request)));
            string expected = name == "versionUnsupported"
                // Protocol 2 is supported on a dual host, and getVersion is not a protocol 2 action.
                ? """{"protocol":2,"requestId":"01936f3c-0000-7000-8000-00000000000b","success":false,"error":{"code":"INVALID_MESSAGE","message":"The message is not valid.","retryable":false}}"""
                : before.Replace("\"supportedProtocolVersions\":[1]", "\"supportedProtocolVersions\":[1,2]", StringComparison.Ordinal);
            Assert.Equal(expected, after);
        }
    }

    /// <summary>
    /// selectCertificate (ADR-0021) is validated for conformance with the contract. A host that does not compose the selection
    /// service answers a valid request DRIVER_UNAVAILABLE and never lists it; SelectionDispatcherTests covers the serving host.
    /// Nothing is enumerated or disclosed.
    /// </summary>
    [Fact]
    public void A_valid_selectCertificate_request_is_unavailable_and_never_listed()
    {
        using var world = new TrustWorld();
        Dispatcher dual = world.Dispatcher();
        foreach (string payload in new[]
        {
            """{"origin":"https://app.example.invalid","purpose":"identify"}""",
            """{"origin":"https://app.example.invalid","purpose":"select-signing-certificate","authorization":"eyJhbGciOiJFUzI1NiJ9.eyJzeW50aGV0aWMiOnRydWV9.c3ludGhldGljLXNpZ25hdHVyZS1ub3QtdmFsaWQ"}""",
        })
        {
            AssertUnavailable(dual, payload);
        }
    }

    private static void AssertUnavailable(Dispatcher dual, string payload)
    {
        string request = """{"protocol":2,"requestId":"01936f3c-0000-7000-8000-00000000000b","action":"selectCertificate","payload":""" + payload + "}";
        string capabilities = """{"protocol":2,"requestId":"01936f3c-0000-7000-8000-00000000000b","action":"getCapabilities","payload":{}}""";

        string answer = Encoding.UTF8.GetString(dual.Handle(Encoding.UTF8.GetBytes(request)));
        string listed = Encoding.UTF8.GetString(dual.Handle(Encoding.UTF8.GetBytes(capabilities)));

        Assert.Contains("\"code\":\"DRIVER_UNAVAILABLE\"", answer, StringComparison.Ordinal);
        Assert.DoesNotContain("selectCertificate", listed, StringComparison.Ordinal);
    }

    /// <summary>
    /// An unexpected failure while serving a request is answered in the protocol of that request: 2 only for a
    /// well-formed protocol 2 request to a host that supports it, so a client pinned to 2 can read it; 1 otherwise.
    /// </summary>
    [Theory]
    [InlineData("2", true, 2)]
    [InlineData("1", true, 1)]
    [InlineData("1", false, 1)]
    public void An_unexpected_failure_is_answered_in_the_protocol_of_the_request(string requested, bool dualVersionHost, int answered)
    {
        using var world = new TrustWorld();
        var dispatcher = new Dispatcher(
            Identity, new HostLog(Stream.Null), signer: new ThrowingSigner(), trust: dualVersionHost ? world.Actions() : null);

        string response = Encoding.UTF8.GetString(
            dispatcher.Handle(Encoding.UTF8.GetBytes(TestData.Request("signHash", SignHashPayload, protocol: requested))));

        using JsonDocument document = JsonDocument.Parse(response);
        JsonElement root = document.RootElement;
        Assert.Equal(answered, root.GetProperty("protocol").GetInt32());
        Assert.Equal("01936f3c-0000-7000-8000-00000000000b", root.GetProperty("requestId").GetString());
        Assert.False(root.GetProperty("success").GetBoolean());
        Assert.Equal(ErrorCodes.InternalError, root.GetProperty("error").GetProperty("code").GetString());
        Assert.DoesNotContain("ThrowingSigner", response, StringComparison.Ordinal);
    }

    private sealed class ThrowingSigner : ISigner
    {
        public SigningResult Execute(string requestId, SignHashCommand command, CancellationToken cancel) =>
            throw new InvalidOperationException("ThrowingSigner");
    }

    /// <summary>
    /// The exact responses of this build. tests/validate-golden.mjs validates the same file against the
    /// protocol schemas, so the two together show that the host output conforms.
    /// </summary>
    [Fact]
    public void Responses_match_the_golden_file()
    {
        (string Name, string Request)[] cases = Protocol1Cases();
        var dispatcher = new Dispatcher(Identity, new HostLog(Stream.Null));

        string actual = string.Concat(cases.Select(c =>
            $$"""{"name":"{{c.Name}}","response":{{Encoding.UTF8.GetString(dispatcher.Handle(Encoding.UTF8.GetBytes(c.Request)))}}}""" + "\n"));

        string golden = Path.Combine(TestData.RepositoryRoot, "apps", "desktop", "tests", "golden", "responses.jsonl");
        Assert.Equal(File.ReadAllText(golden), actual);
    }

    /// <summary>
    /// The exact protocol 2 behaviour of a host with the trust actions, recorded in its own golden file;
    /// tests/validate-golden.mjs checks it against the protocol 1 and protocol 2 schemas.
    /// </summary>
    [Fact]
    public void Protocol_2_responses_match_the_golden_file()
    {
        using var world = new TrustWorld();
        world.Trust();
        string issuer = world.Installation.Issuer;
        string instance = world.Installation.InstanceId;
        string status = $$"""{"issuer":"{{issuer}}"}""";
        string removal = $$"""{"issuer":"{{issuer}}","instanceId":"{{instance}}"}""";
        (string Name, string Request)[] cases =
        [
            ("getVersion", TestData.Request("getVersion")),
            ("getCapabilities", TestData.Request("getCapabilities", protocol: "2")),
            ("getTrustStatus", TestData.Request("getTrustStatus", status, protocol: "2")),
            ("getTrustStatus", TestData.Request("getTrustStatus", """{"issuer":"https://other.example.invalid"}""", protocol: "2")),
            ("removeTrust", TestData.Request("removeTrust", $$"""{"issuer":"https://other.example.invalid","instanceId":"{{instance}}"}""", protocol: "2")),
            ("removeTrust", TestData.Request("removeTrust", removal, protocol: "2")),
            ("removeTrust", TestData.Request("removeTrust", removal, protocol: "2")),
            ("getTrustStatus", TestData.Request("getTrustStatus", status, protocol: "2")),
            ("removeTrust", TestData.Request("removeTrust", removal, protocol: "2")),
            ("listCertificates", TestData.Request("listCertificates", protocol: "2")),
            ("signHash", TestData.Request("signHash", SignHashPayload, protocol: "2")),
            ("selectCertificateUnavailable", TestData.Request("selectCertificate", """{"origin":"https://hub.example.invalid","purpose":"identify"}""", protocol: "2")),
            ("getVersionInProtocol2", TestData.Request("getVersion", protocol: "2")),
            ("trustActionInProtocol1", TestData.Request("getTrustStatus", status)),
            ("unknownAction", TestData.Request("addTrust", status, protocol: "2")),
            ("keyInRemoval", TestData.Request("removeTrust", removal.Replace("}", ",\"kid\":\"kid-a\"}", StringComparison.Ordinal), protocol: "2")),
            ("noRequestIdInProtocol2", """{"protocol":2,"requestId":"not-a-uuid","action":"getCapabilities","payload":{}}"""),
            ("noRequestIdInProtocol2", """{"protocol":2,"action":"getCapabilities","payload":{}}"""),
            ("versionUnsupported", TestData.Request("getCapabilities", protocol: "3")),
        ];
        // The first confirmed removal is declined in the window, the second confirmed.
        world.Answers.Enqueue(false);
        world.Answers.Enqueue(true);
        Dispatcher dispatcher = world.Dispatcher();

        string actual = string.Concat(cases.Select(c =>
            $$"""{"name":"{{c.Name}}","response":{{Encoding.UTF8.GetString(dispatcher.Handle(Encoding.UTF8.GetBytes(c.Request)))}}}""" + "\n"));

        string golden = Path.Combine(TestData.RepositoryRoot, "apps", "desktop", "tests", "golden", "responses.protocol-2.jsonl");
        Assert.Equal(File.ReadAllText(golden), actual);
        Assert.Empty(world.Answers);
        Assert.Empty(world.Store.Load().Instances);
    }

    private static (string Name, string Request)[] Protocol1Cases() =>
    [
        ("getVersion", TestData.Request("getVersion")),
        ("getCapabilities", TestData.Request("getCapabilities")),
        ("listCertificates", TestData.Request("listCertificates")),
        ("readCertificate", TestData.Request("readCertificate", $$"""{"certificateSha256":"{{new string('a', 64)}}"}""")),
        ("signHash", TestData.Request("signHash", SignHashPayload)),
        ("versionUnsupported", TestData.Request("getVersion", protocol: "2")),
        ("unknownAction", TestData.Request("signBatch")),
        ("unparsable", "{"),
        ("trailingLineFeedInId", TestData.Request("getVersion").Replace("00000000000b\"", "00000000000b\\n\"", StringComparison.Ordinal)),
    ];

    private static void Apply(JsonNode document, JsonNode operation)
    {
        string[] path = ((string)operation["path"]!)[1..].Split('/');
        JsonObject parent = path[..^1].Aggregate(document, (node, name) => node[name]!).AsObject();
        if ((string)operation["op"]! == "remove")
        {
            Assert.True(parent.Remove(path[^1]));
        }
        else
        {
            parent[path[^1]] = operation["value"]?.DeepClone();
        }
    }

    /// <summary>A host with the trust actions over a temporary store; its window answers from a queue.</summary>
    private sealed class TrustWorld : IDisposable, ITrustRemovalPrompt
    {
        private readonly string directory = Path.Combine(Path.GetTempPath(), "signport-protocol-2-" + Guid.NewGuid().ToString("N"));

        public Installation Installation { get; } = new("a", "kid-a", "01936f3c-0000-7000-8000-0000000000aa");

        public Queue<bool> Answers { get; } = new();

        public TrustStore Store => new(directory);

        public void Trust() => Store.Update(_ => Installation.Trust);

        public TrustActions Actions() => new(Store, this, new HostLog(Stream.Null));

        public Dispatcher Dispatcher() => new(Identity, new HostLog(Stream.Null), trust: Actions());

        public bool Confirm(TrustRemovalRequest request, CancellationToken cancel) => Answers.Dequeue();

        public void Dispose()
        {
            Installation.Dispose();
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }
}
