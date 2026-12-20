// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using static SignPort.Contracts.Shape;

namespace SignPort.Contracts;

/// <summary>
/// Hand-written closed validator of native/protocol-2/request.schema.json. Parity is tested against
/// fixtures/v1/native/protocol-2/request.cases.json. Protocol 1 keeps its own validator, unchanged.
/// </summary>
public static class RequestValidator2
{
    public static bool IsValid(JsonElement request) =>
        Closed(request, ["protocol", "requestId", "action", "payload"], [])
        && request.GetProperty("protocol") is { ValueKind: JsonValueKind.Number } protocol
        && protocol.TryGetInt32(out int version) && version == Protocol.TrustVersion
        && RequestValidator.IsUuid(request.GetProperty("requestId"))
        && request.GetProperty("action") is { ValueKind: JsonValueKind.String } action
        && IsValidPayload(action.GetString()!, request.GetProperty("payload"));

    private static bool IsValidPayload(string action, JsonElement payload) => action switch
    {
        // getVersion is negotiation and exists only in protocol 1: it falls to the refusal below.
        Actions.GetCapabilities or Actions.ListCertificates or Actions.ReadCertificate or Actions.SignHash =>
            RequestValidator.IsValidPayload(action, payload),
        Actions.GetTrustStatus => Closed(payload, ["issuer"], [])
            && Matches(payload.GetProperty("issuer"), Patterns.HttpsOrigin(), maxLength: 255),
        Actions.RemoveTrust => Closed(payload, ["issuer", "instanceId"], [])
            && Matches(payload.GetProperty("issuer"), Patterns.HttpsOrigin(), maxLength: 255)
            && RequestValidator.IsUuid(payload.GetProperty("instanceId")),
        Actions.SelectCertificate => Closed(payload, ["origin", "purpose"], [])
            && Matches(payload.GetProperty("origin"), Patterns.HttpsOrigin(), maxLength: 255)
            && payload.GetProperty("purpose") is { ValueKind: JsonValueKind.String } purpose
            && purpose.GetString() == "identify",
        _ => false,
    };
}
