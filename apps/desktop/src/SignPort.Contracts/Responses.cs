// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers;
using System.Text.Json;

namespace SignPort.Contracts;

/// <summary>Writes the closed response envelope of native/response.schema.json.</summary>
public static class Responses
{
    public static byte[] Success(string requestId, Action<Utf8JsonWriter> writeResult) =>
        Envelope(requestId, success: true, writer =>
        {
            writer.WriteStartObject("result");
            writeResult(writer);
            writer.WriteEndObject();
        });

    /// <summary>Messages are fixed texts chosen here; nothing from a request or an exception reaches them.</summary>
    public static byte[] Failure(string? requestId, string code) =>
        Envelope(requestId, success: false, writer =>
        {
            writer.WriteStartObject("error");
            writer.WriteString("code", code);
            writer.WriteString("message", Message(code));
            writer.WriteBoolean("retryable", false);
            if (code == ErrorCodes.VersionUnsupported)
            {
                writer.WriteStartArray("supportedProtocolVersions");
                writer.WriteNumberValue(Protocol.Version);
                writer.WriteEndArray();
            }

            writer.WriteEndObject();
        });

    private static string Message(string code) => code switch
    {
        ErrorCodes.VersionUnsupported => "The protocol version is not supported.",
        ErrorCodes.OriginDenied => "The caller is not an allowed extension.",
        ErrorCodes.InvalidMessage => "The message is not valid.",
        ErrorCodes.DriverUnavailable => "No key provider is available.",
        _ => "The host failed unexpectedly.",
    };

    private static byte[] Envelope(string? requestId, bool success, Action<Utf8JsonWriter> writeBody)
    {
        var buffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteNumber("protocol", Protocol.Version);
            if (requestId is null)
            {
                writer.WriteNull("requestId");
            }
            else
            {
                writer.WriteString("requestId", requestId);
            }

            writer.WriteBoolean("success", success);
            writeBody(writer);
            writer.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }
}
