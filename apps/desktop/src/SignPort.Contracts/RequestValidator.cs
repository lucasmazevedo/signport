// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SignPort.Contracts;

/// <summary>
/// Hand-written closed validator of native/request.schema.json. Parity is tested against
/// fixtures/v1/native/request.cases.json. Patterns are those of common.schema.json, anchored with \z so
/// that a trailing line feed never passes.
/// </summary>
public static partial class RequestValidator
{
    private const RegexOptions Options = RegexOptions.CultureInvariant | RegexOptions.NonBacktracking;

    public static bool IsValid(JsonElement request) =>
        Closed(request, ["protocol", "requestId", "action", "payload"], [])
        && request.GetProperty("protocol") is { ValueKind: JsonValueKind.Number } protocol
        && protocol.TryGetInt32(out int version) && version == Protocol.Version
        && IsUuid(request.GetProperty("requestId"))
        && request.GetProperty("action") is { ValueKind: JsonValueKind.String } action
        && IsValidPayload(action.GetString()!, request.GetProperty("payload"));

    public static bool IsUuid(JsonElement value) => Matches(value, Uuid());

    private static bool IsValidPayload(string action, JsonElement payload) => action switch
    {
        Actions.GetVersion or Actions.GetCapabilities => Closed(payload, [], []),
        Actions.ListCertificates => Closed(payload, [], ["includeExpired"])
            && (!payload.TryGetProperty("includeExpired", out JsonElement include)
                || include.ValueKind is JsonValueKind.True or JsonValueKind.False),
        Actions.ReadCertificate => Closed(payload, ["certificateSha256"], [])
            && Matches(payload.GetProperty("certificateSha256"), Sha256Hex()),
        Actions.SignHash => Closed(
                payload,
                ["attemptId", "origin", "signedAttributesDigestB64", "digestAlgorithm", "signatureAlgorithm", "certificateSha256", "authorization"],
                [])
            && IsUuid(payload.GetProperty("attemptId"))
            && Matches(payload.GetProperty("origin"), HttpsOrigin(), maxLength: 255)
            && Matches(payload.GetProperty("signedAttributesDigestB64"), Sha256Base64())
            && IsConstant(payload.GetProperty("digestAlgorithm"), "SHA-256")
            && IsConstant(payload.GetProperty("signatureAlgorithm"), "RSA_PKCS1_V1_5")
            && Matches(payload.GetProperty("certificateSha256"), Sha256Hex())
            && Matches(payload.GetProperty("authorization"), CompactJws(), maxLength: 8192, minLength: 16),
        _ => false,
    };

    /// <summary>An object with every required member and nothing outside required and optional.</summary>
    private static bool Closed(JsonElement value, ReadOnlySpan<string> required, ReadOnlySpan<string> optional)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        int found = 0;
        foreach (JsonProperty member in value.EnumerateObject())
        {
            if (required.Contains(member.Name))
            {
                found++;
            }
            else if (!optional.Contains(member.Name))
            {
                return false;
            }
        }

        return found == required.Length;
    }

    private static bool IsConstant(JsonElement value, string expected) =>
        value.ValueKind == JsonValueKind.String && value.ValueEquals(expected);

    private static bool Matches(JsonElement value, Regex pattern, int maxLength = 128, int minLength = 1) =>
        value.ValueKind == JsonValueKind.String
        && value.GetString() is { } text
        && text.Length >= minLength && text.Length <= maxLength
        && pattern.IsMatch(text);

    [GeneratedRegex(@"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z", Options)]
    private static partial Regex Uuid();

    [GeneratedRegex(@"^[0-9a-f]{64}\z", Options)]
    private static partial Regex Sha256Hex();

    [GeneratedRegex(@"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=\z", Options)]
    private static partial Regex Sha256Base64();

    [GeneratedRegex(@"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z", Options)]
    private static partial Regex CompactJws();

    [GeneratedRegex(@"^https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?::(?:[1-9]|[1-9][0-9]|[1-35-9][0-9]{2}|4[0-35-9][0-9]|44[0-24-9]|[1-9][0-9]{3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?\z", Options)]
    private static partial Regex HttpsOrigin();
}
