// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Text.Json;
using SignPort.Contracts;
using SignPort.Cryptography;
using SignPort.Security;

namespace SignPort.Core;

/// <summary>What the composition root knows about this build.</summary>
public sealed record HostIdentity(string ApplicationVersion, string Platform);

/// <summary>
/// One request, one response. Order: strict JSON, protocol number, closed schema, action. What the
/// composition root does not provide is refused: without a catalog no certificate is read, without a
/// signer nothing is signed.
/// </summary>
public sealed class Dispatcher(
    HostIdentity identity, HostLog log, CertificateCatalog? certificates = null, ISigner? signer = null, bool pkcs11 = false)
{
    public byte[] Handle(ReadOnlyMemory<byte> message, CancellationToken cancel = default)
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

            return Execute(requestId!, request.GetProperty("action").GetString()!, request.GetProperty("payload"), cancel);
        }
#pragma warning disable CA1031 // The boundary of a request: anything unexpected becomes one fixed answer.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            log.Write(HostEvent.Failure, ErrorCodes.InternalError, requestId, exception);
            return Responses.Failure(requestId, ErrorCodes.InternalError);
        }
        finally
        {
            // A provider may have run on any path, also one that refused or failed; it must not leave the
            // process with its error reporting switched back on.
            CrashReporting.Harden();
        }
    }

    /// <summary>The request id of an otherwise unusable request, only if it is a canonical UUID.</summary>
    public static string? RequestIdOf(JsonElement request) =>
        request.ValueKind == JsonValueKind.Object
        && request.TryGetProperty("requestId", out JsonElement value)
        && RequestValidator.IsUuid(value)
            ? value.GetString()
            : null;

    private byte[] Execute(string requestId, string action, JsonElement payload, CancellationToken cancel)
    {
        switch (action)
        {
            case Actions.GetVersion:
                return Succeed(requestId, writer =>
                {
                    writer.WriteString("applicationVersion", identity.ApplicationVersion);
                    writer.WriteStartArray("supportedProtocolVersions");
                    writer.WriteNumberValue(Protocol.Version);
                    writer.WriteEndArray();
                    writer.WriteStartArray("capabilities");
                    writer.WriteStringValue(Actions.GetVersion);
                    writer.WriteStringValue(Actions.GetCapabilities);
                    if (certificates is not null)
                    {
                        writer.WriteStringValue(Actions.ListCertificates);
                        writer.WriteStringValue(Actions.ReadCertificate);
                    }

                    if (signer is not null)
                    {
                        writer.WriteStringValue(Actions.SignHash);
                    }

                    writer.WriteEndArray();
                    writer.WriteString("platform", identity.Platform);
                });
            case Actions.GetCapabilities:
                return Succeed(requestId, writer =>
                {
                    writer.WriteStartArray("digestAlgorithms");
                    writer.WriteStringValue("SHA-256");
                    writer.WriteEndArray();
                    writer.WriteStartArray("signatureAlgorithms");
                    writer.WriteStringValue("RSA_PKCS1_V1_5");
                    writer.WriteEndArray();
                    writer.WriteStartArray("keyProviders");
                    if (signer is not null)
                    {
                        writer.WriteStringValue("CNG");
                        writer.WriteStringValue("CAPI");
                        if (pkcs11)
                        {
                            writer.WriteStringValue("PKCS11");
                        }

                    }

                    writer.WriteEndArray();
                    writer.WriteNumber("maxMessageBytes", Protocol.MaxMessageBytes);
                });
            case Actions.ListCertificates when certificates is not null:
                bool includeExpired = payload.TryGetProperty("includeExpired", out JsonElement include) && include.GetBoolean();
                IReadOnlyList<CertificateSummary> listed = certificates.List(includeExpired);
                return Succeed(requestId, writer => WriteList(writer, listed));
            case Actions.ReadCertificate when certificates is not null:
                PublicCertificate? certificate = certificates.Find(payload.GetProperty("certificateSha256").GetString()!);
                if (certificate is null)
                {
                    return Refuse(requestId, ErrorCodes.CertificateNotFound);
                }

                IReadOnlyList<byte[]> chain = certificates.Chain(certificate);
                return Succeed(requestId, writer =>
                {
                    writer.WriteString("certificateSha256", certificate.Sha256);
                    writer.WriteBase64String("certificateDerB64", certificate.Der);
                    writer.WriteStartArray("chainDerB64");
                    foreach (byte[] issuer in chain)
                    {
                        writer.WriteBase64StringValue(issuer);
                    }

                    writer.WriteEndArray();
                });
            case Actions.SignHash when signer is not null:
                SignHashCommand command = SignHashCommand.From(payload);
                SigningResult result = signer.Execute(requestId, command, cancel);
                return result.Succeeded
                    ? Responses.Success(requestId, writer =>
                    {
                        writer.WriteString("attemptId", command.AttemptId);
                        writer.WriteString("certificateSha256", command.CertificateSha256);
                        writer.WriteString("signatureAlgorithm", command.SignatureAlgorithm);
                        writer.WriteBase64String("signatureB64", result.Signature);
                    })
                    : Responses.Failure(requestId, result.Code!);
            default:
                return Refuse(requestId, ErrorCodes.DriverUnavailable);
        }
    }

    private static void WriteList(Utf8JsonWriter writer, IReadOnlyList<CertificateSummary> listed)
    {
        writer.WriteStartArray("certificates");
        foreach (CertificateSummary summary in listed)
        {
            writer.WriteStartObject();
            writer.WriteString("certificateSha256", summary.Sha256);
            writer.WriteString("subject", summary.Subject);
            writer.WriteString("issuer", summary.Issuer);
            writer.WriteString("serialNumberHex", summary.SerialNumberHex);
            writer.WriteString("notBefore", Timestamp(summary.NotBefore));
            writer.WriteString("notAfter", Timestamp(summary.NotAfter));
            writer.WriteString("keyAlgorithm", summary.KeyAlgorithm);
            if (summary.KeySizeBits is { } bits)
            {
                writer.WriteNumber("keySizeBits", bits);
            }

            writer.WriteBoolean("hasPrivateKey", true);
            writer.WriteString("eligibility", summary.Eligibility);
            writer.WriteEndObject();
        }

        writer.WriteEndArray();
    }

    private static string Timestamp(DateTime utc) => utc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private byte[] Succeed(string requestId, Action<Utf8JsonWriter> writeResult)
    {
        log.Write(HostEvent.Request, "OK", requestId);
        return Responses.Success(requestId, writeResult);
    }

    private byte[] Refuse(string? requestId, string code)
    {
        log.Write(HostEvent.Request, code, requestId);
        return Responses.Failure(requestId, code);
    }
}
