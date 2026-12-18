// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using static SignPort.Contracts.Shape;

namespace SignPort.Contracts;

/// <summary>
/// Hand-written closed validator of native/request.schema.json. Parity is tested against
/// fixtures/v1/native/request.cases.json.
/// </summary>
public static class RequestValidator
{
    public static bool IsValid(JsonElement request) =>
        Closed(request, ["protocol", "requestId", "action", "payload"], [])
        && request.GetProperty("protocol") is { ValueKind: JsonValueKind.Number } protocol
        && protocol.TryGetInt32(out int version) && version == Protocol.Version
        && IsUuid(request.GetProperty("requestId"))
        && request.GetProperty("action") is { ValueKind: JsonValueKind.String } action
        && IsValidPayload(action.GetString()!, request.GetProperty("payload"));

    public static bool IsUuid(JsonElement value) => Matches(value, Patterns.Uuid());

    /// <summary>The protocol 1 payload of an action; also used by protocol 2 for the actions it keeps.</summary>
    internal static bool IsValidPayload(string action, JsonElement payload) => action switch
    {
        Actions.GetVersion or Actions.GetCapabilities => Closed(payload, [], []),
        Actions.ListCertificates => Closed(payload, [], ["includeExpired"])
            && (!payload.TryGetProperty("includeExpired", out JsonElement include)
                || include.ValueKind is JsonValueKind.True or JsonValueKind.False),
        Actions.ReadCertificate => Closed(payload, ["certificateSha256"], [])
            && Matches(payload.GetProperty("certificateSha256"), Patterns.Sha256Hex()),
        Actions.SignHash => Closed(
                payload,
                ["attemptId", "origin", "signedAttributesDigestB64", "digestAlgorithm", "signatureAlgorithm", "certificateSha256", "authorization"],
                [])
            && IsUuid(payload.GetProperty("attemptId"))
            && Matches(payload.GetProperty("origin"), Patterns.HttpsOrigin(), maxLength: 255)
            && Matches(payload.GetProperty("signedAttributesDigestB64"), Patterns.Sha256Base64())
            && Constant(payload.GetProperty("digestAlgorithm"), "SHA-256")
            && Constant(payload.GetProperty("signatureAlgorithm"), "RSA_PKCS1_V1_5")
            && Matches(payload.GetProperty("certificateSha256"), Patterns.Sha256Hex())
            && Matches(payload.GetProperty("authorization"), Patterns.CompactJws(), maxLength: 8192, minLength: 16),
        _ => false,
    };
}
