// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SignPort.Contracts;

namespace SignPort.Core.Tests;

public sealed class SchemaParityTests
{
    private static readonly Dictionary<string, Func<JsonElement, bool>> Validators = new()
    {
        ["jws-header"] = v => AuthorizationSchemas.TryReadHeader(v, out _),
        ["claims"] = v => AuthorizationSchemas.TryReadClaims(v, out _),
        ["consent-manifest"] = v => AuthorizationSchemas.TryReadConsent(v, out _),
        ["jwks"] = v => AuthorizationSchemas.TryReadJwks(v, out _),
        ["selection-jws-header"] = v => SelectionSchemas.TryReadHeader(v, out _),
        ["selection-claims"] = v => SelectionSchemas.TryReadClaims(v, out _),
        ["instance"] = v => AuthorizationSchemas.TryReadInstance(v, out _),
    };

    [Theory]
    [InlineData("jws-header")]
    [InlineData("claims")]
    [InlineData("consent-manifest")]
    [InlineData("jwks")]
    [InlineData("instance")]
    [InlineData("selection-jws-header")]
    [InlineData("selection-claims")]
    public void Validators_agree_with_the_protocol_fixtures(string schema)
    {
        JsonNode file = JsonNode.Parse(Vectors.Fixture("authorization", schema + ".cases.json"))!;
        JsonArray valid = file["valid"]!.AsArray();
        foreach (JsonNode? entry in valid)
        {
            Assert.True(Accepts(schema, entry!["data"]!), (string)entry["name"]!);
        }

        Assert.NotEmpty(file["invalid"]!.AsArray());
        foreach (JsonNode? entry in file["invalid"]!.AsArray())
        {
            JsonNode document = entry!["data"]?.DeepClone() ?? valid[(int)entry["base"]!]!["data"]!.DeepClone();
            foreach (JsonNode? operation in entry["patch"]?.AsArray() ?? [])
            {
                Apply(document, operation!);
            }

            Assert.False(Accepts(schema, document), (string)entry["name"]!);
        }
    }

    [Theory]
    [InlineData("common", "Uuid")]
    [InlineData("common", "Timestamp")]
    [InlineData("common", "Sha256Hex")]
    [InlineData("common", "Sha256Base64")]
    [InlineData("common", "CompactJws")]
    [InlineData("common", "HttpsOrigin")]
    [InlineData("common", "HttpsUrl")]
    [InlineData("common", "SemVer")]
    [InlineData("authorization/jwks", "KeyId")]
    [InlineData("authorization/jwks", "Base64UrlCoordinate")]
    public void Patterns_are_those_of_the_schemas(string file, string definition)
    {
        JsonNode schema = JsonNode.Parse(File.ReadAllText(Path.Combine(
            TestData.RepositoryRoot, "packages", "protocol", "schemas", "v1", file + ".schema.json")))!;
        string expected = (string)schema["$defs"]![definition]!["pattern"]!;
        string method = definition == "Base64UrlCoordinate" ? "Coordinate" : definition;
        var regex = (Regex)typeof(Patterns).GetMethod(method)!.Invoke(null, null)!;

        Assert.Equal(expected[..^1] + @"\z", regex.ToString());
    }

    private static bool Accepts(string schema, JsonNode document)
    {
        using JsonDocument parsed = JsonDocument.Parse(document.ToJsonString());
        return Validators[schema](parsed.RootElement);
    }

    private static void Apply(JsonNode document, JsonNode operation)
    {
        string[] path = ((string)operation["path"]!)[1..].Split('/');
        JsonNode parent = path[..^1].Aggregate(
            document, (node, name) => node is JsonArray items ? items[int.Parse(name, System.Globalization.CultureInfo.InvariantCulture)]! : node[name]!);
        string last = path[^1];
        bool remove = (string)operation["op"]! == "remove";
        JsonNode? value = operation["value"]?.DeepClone();
        if (parent is JsonArray array)
        {
            if (remove)
            {
                array.RemoveAt(int.Parse(last, System.Globalization.CultureInfo.InvariantCulture));
            }
            else if (last == "-")
            {
                array.Add(value);
            }
            else
            {
                array[int.Parse(last, System.Globalization.CultureInfo.InvariantCulture)] = value;
            }
        }
        else if (remove)
        {
            Assert.True(parent.AsObject().Remove(last));
        }
        else
        {
            parent[last] = value;
        }
    }
}
