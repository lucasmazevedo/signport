// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core;

/// <summary>What the composition root knows about this build.</summary>
public sealed record HostIdentity(string ApplicationVersion, string Platform);

/// <summary>
/// One request, one response. Order: strict JSON, protocol number, closed schema, action. No key
/// provider exists yet, so every action that would need a certificate or a key is refused.
/// </summary>
public sealed class Dispatcher(HostIdentity identity, HostLog log)
{
    public byte[] Handle(ReadOnlyMemory<byte> message)
    {
        string? requestId = null;
        try
        {
            if (!StrictJson.TryParse(message, Protocol.MaxJsonDepth, out JsonElement request)
                || request.ValueKind != JsonValueKind.Object)
            {
                return Refuse(null, ErrorCodes.InvalidMessage);
            }

            requestId = RequestIdOf(request);
            if (request.TryGetProperty("protocol", out JsonElement protocol)
                && protocol.ValueKind == JsonValueKind.Number
                && !(protocol.TryGetInt32(out int version) && version == Protocol.Version))
            {
                return Refuse(requestId, ErrorCodes.VersionUnsupported);
            }

            if (!RequestValidator.IsValid(request))
            {
                return Refuse(requestId, ErrorCodes.InvalidMessage);
            }

            return Execute(requestId!, request.GetProperty("action").GetString()!);
        }
#pragma warning disable CA1031 // The boundary of a request: anything unexpected becomes one fixed answer.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            log.Write(HostEvent.Failure, ErrorCodes.InternalError, requestId, exception);
            return Responses.Failure(requestId, ErrorCodes.InternalError);
        }
    }

    /// <summary>The request id of an otherwise unusable request, only if it is a canonical UUID.</summary>
    public static string? RequestIdOf(JsonElement request) =>
        request.ValueKind == JsonValueKind.Object
        && request.TryGetProperty("requestId", out JsonElement value)
        && RequestValidator.IsUuid(value)
            ? value.GetString()
            : null;

    private byte[] Execute(string requestId, string action)
    {
        switch (action)
        {
            case Actions.GetVersion:
                log.Write(HostEvent.Request, "OK", requestId);
                return Responses.Success(requestId, writer =>
                {
                    writer.WriteString("applicationVersion", identity.ApplicationVersion);
                    writer.WriteStartArray("supportedProtocolVersions");
                    writer.WriteNumberValue(Protocol.Version);
                    writer.WriteEndArray();
                    writer.WriteStartArray("capabilities");
                    writer.WriteStringValue(Actions.GetVersion);
                    writer.WriteStringValue(Actions.GetCapabilities);
                    writer.WriteEndArray();
                    writer.WriteString("platform", identity.Platform);
                });
            case Actions.GetCapabilities:
                log.Write(HostEvent.Request, "OK", requestId);
                return Responses.Success(requestId, writer =>
                {
                    writer.WriteStartArray("digestAlgorithms");
                    writer.WriteStringValue("SHA-256");
                    writer.WriteEndArray();
                    writer.WriteStartArray("signatureAlgorithms");
                    writer.WriteStringValue("RSA_PKCS1_V1_5");
                    writer.WriteEndArray();
                    writer.WriteStartArray("keyProviders");
                    writer.WriteEndArray();
                    writer.WriteNumber("maxMessageBytes", Protocol.MaxMessageBytes);
                });
            default:
                return Refuse(requestId, ErrorCodes.DriverUnavailable);
        }
    }

    private byte[] Refuse(string? requestId, string code)
    {
        log.Write(HostEvent.Request, code, requestId);
        return Responses.Failure(requestId, code);
    }
}
