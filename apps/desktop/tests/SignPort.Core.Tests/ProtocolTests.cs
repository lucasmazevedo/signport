// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SignPort.Contracts;

namespace SignPort.Core.Tests;

public sealed class ProtocolTests
{
    private static readonly HostIdentity Identity = new("0.1.0-dev", "windows-x64");

    public static TheoryData<string, string, bool> Fixtures()
    {
        var data = new TheoryData<string, string, bool>();
        JsonNode file = JsonNode.Parse(File.ReadAllText(Path.Combine(
            TestData.RepositoryRoot, "packages", "protocol", "fixtures", "v1", "native", "request.cases.json")))!;
        JsonArray valid = file["valid"]!.AsArray();
        foreach (JsonNode? entry in valid)
        {
            data.Add((string)entry!["name"]!, entry["data"]!.ToJsonString(), true);
        }

        foreach (JsonNode? entry in file["invalid"]!.AsArray())
        {
            JsonNode document = entry!["data"]?.DeepClone() ?? valid[(int)entry["base"]!]!["data"]!.DeepClone();
            foreach (JsonNode? operation in entry["patch"]?.AsArray() ?? [])
            {
                Apply(document, operation!);
            }

            data.Add((string)entry["name"]!, document.ToJsonString(), false);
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

    /// <summary>
    /// The exact responses of this build. tests/validate-golden.mjs validates the same file against the
    /// protocol schemas, so the two together show that the host output conforms.
    /// </summary>
    [Fact]
    public void Responses_match_the_golden_file()
    {
        const string SignHash = """
            {"origin":"https://hub.example.invalid","attemptId":"01936f3c-0000-7000-8000-000000000004","signedAttributesDigestB64":"//0rVG4gB7nrYwgVR0XZn5PfJlNXUS9vUn5kzLY9NAc=","digestAlgorithm":"SHA-256","signatureAlgorithm":"RSA_PKCS1_V1_5","certificateSha256":"0d3c61a18544a97916ff01682072bba0f6ca447cd04e4b64c67075795529a35c","authorization":"eyJhbGciOiJFUzI1NiJ9.eyJzeW50aGV0aWMiOnRydWV9.c3ludGhldGljLXNpZ25hdHVyZS1ub3QtdmFsaWQ"}
            """;
        (string Name, string Request)[] cases =
        [
            ("getVersion", TestData.Request("getVersion")),
            ("getCapabilities", TestData.Request("getCapabilities")),
            ("listCertificates", TestData.Request("listCertificates")),
            ("readCertificate", TestData.Request("readCertificate", $$"""{"certificateSha256":"{{new string('a', 64)}}"}""")),
            ("signHash", TestData.Request("signHash", SignHash)),
            ("versionUnsupported", TestData.Request("getVersion", protocol: "2")),
            ("unknownAction", TestData.Request("signBatch")),
            ("unparsable", "{"),
            ("trailingLineFeedInId", TestData.Request("getVersion").Replace("00000000000b\"", "00000000000b\\n\"", StringComparison.Ordinal)),
        ];
        var dispatcher = new Dispatcher(Identity, new HostLog(Stream.Null));

        string actual = string.Concat(cases.Select(c =>
            $$"""{"name":"{{c.Name}}","response":{{Encoding.UTF8.GetString(dispatcher.Handle(Encoding.UTF8.GetBytes(c.Request)))}}}""" + "\n"));

        string golden = Path.Combine(TestData.RepositoryRoot, "apps", "desktop", "tests", "golden", "responses.jsonl");
        Assert.Equal(File.ReadAllText(golden), actual);
    }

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
}
