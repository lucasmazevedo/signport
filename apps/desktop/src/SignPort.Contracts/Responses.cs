// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers;
using System.Text.Json;

namespace SignPort.Contracts;

/// <summary>Writes the closed response envelope of native/response.schema.json.</summary>
public static class Responses
{
    public static byte[] Success(string requestId, Action<Utf8JsonWriter> writeResult, int protocol = Protocol.Version) =>
        Envelope(protocol, requestId, success: true, writer =>
        {
            writer.WriteStartObject("result");
            writeResult(writer);
            writer.WriteEndObject();
        });

    private static readonly int[] OnlyFirst = [Protocol.Version];

    /// <summary>Messages are fixed texts chosen here; nothing from a request or an exception reaches them.</summary>
    public static byte[] Failure(string? requestId, string code) => Failure(requestId, code, Protocol.Version, OnlyFirst);

    /// <summary>
    /// A failure in the given protocol. VERSION_UNSUPPORTED is always a protocol 1 envelope listing the versions
    /// this host supports (SPEC §8.4), whatever protocol was asked for.
    /// </summary>
    public static byte[] Failure(string? requestId, string code, int protocol, IReadOnlyList<int> supported, string? action = null)
    {
        ArgumentNullException.ThrowIfNull(supported);
        return Envelope(code == ErrorCodes.VersionUnsupported ? Protocol.Version : protocol, requestId, success: false, writer =>
        {
            writer.WriteStartObject("error");
            writer.WriteString("code", code);
            writer.WriteString("message", code == ErrorCodes.ConsentDeclined && action == Actions.RemoveTrust
                ? "The removal was not approved."
                : code == ErrorCodes.ConsentDeclined && action == Actions.SelectCertificate
                    ? "The selection was not approved."
                : action is Actions.ListCertificates or Actions.ReadCertificate && code == ErrorCodes.OriginDenied
                    ? "The certificate inventory is not available to a browser."
                    : Message(code));
            writer.WriteBoolean("retryable", false);
            if (code == ErrorCodes.VersionUnsupported)
            {
                writer.WriteStartArray("supportedProtocolVersions");
                foreach (int version in supported)
                {
                    writer.WriteNumberValue(version);
                }

                writer.WriteEndArray();
            }

            writer.WriteEndObject();
        });
    }

    private static string Message(string code) => code switch
    {
        ErrorCodes.VersionUnsupported => "The protocol version is not supported.",
        ErrorCodes.OriginDenied => "The caller is not an allowed extension.",
        ErrorCodes.InvalidMessage => "The message is not valid.",
        ErrorCodes.DriverUnavailable => "No key provider is available.",
        ErrorCodes.InstanceUntrusted => "The installation is not trusted on this computer.",
        ErrorCodes.AuthorizationInvalid => "The authorization is not valid.",
        ErrorCodes.AuthorizationExpired => "The authorization has expired.",
        ErrorCodes.AuthorizationRevoked => "The authorization was revoked.",
        ErrorCodes.Replay => "The authorization was already used.",
        ErrorCodes.AuthorizationConsumeFailed => "The authorization could not be consumed.",
        ErrorCodes.ConsentDeclined => "The signature was not approved.",
        ErrorCodes.CertificateNotFound => "The certificate is not available.",
        ErrorCodes.UnsupportedAlgorithm => "The algorithm or key type is not supported.",
        ErrorCodes.TokenRemoved => "The token or card is not available.",
        ErrorCodes.PinCancelled => "The PIN entry was cancelled.",
        ErrorCodes.PinBlocked => "The PIN is blocked.",
        ErrorCodes.NativeDisconnected => "The operation was abandoned.",
        _ => "The host failed unexpectedly.",
    };

    private static byte[] Envelope(int protocol, string? requestId, bool success, Action<Utf8JsonWriter> writeBody)
    {
        var buffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteNumber("protocol", protocol);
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
