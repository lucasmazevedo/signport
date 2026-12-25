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
/// Whether the enumeration actions of the legacy certificate inventory are served (ADR-0021, decision O-1). Chosen once by the
/// composition root of each executable, as a constant of that executable: nothing reads it from a file, an argument or the
/// environment, and the distribution host composes <see cref="Refused"/>.
/// </summary>
public enum InventoryAccess
{
    /// <summary>Served when a catalog is composed: the test host, the probes and the separate hardware acceptance host.</summary>
    Served = 0,

    /// <summary>
    /// Refused to the caller of this host: not listed in any capability list, and answered ORIGIN_DENIED in every protocol version
    /// that has them. A page asks for a selection instead; the Desktop's own code keeps using the catalog.
    /// </summary>
    Refused,
}

/// <summary>
/// One request, one response. Order: strict JSON, protocol number, closed schema, action. What the
/// composition root does not provide is refused: without a catalog no certificate is read, without a
/// signer nothing is signed.
/// </summary>
public sealed class Dispatcher(
    HostIdentity identity,
    HostLog log,
    CertificateCatalog? certificates = null,
    ISigner? signer = null,
    bool pkcs11 = false,
    TrustActions? trust = null,
    SelectionService? selection = null,
    InventoryAccess inventory = InventoryAccess.Served)
{
    /// <summary>
    /// selectCertificate exists in protocol 2 only, and only where the service was composed together with the trust actions (one
    /// store, one protocol 2). Without it the action is refused as unavailable and nothing falls back to enumerating certificates.
    /// </summary>
    private bool Selects => trust is not null && selection is not null;

    /// <summary>A host that refuses the inventory has no catalog to serve it from: both at once is a composition error.</summary>
    private readonly bool inventoryRefused = RefusesInventory(inventory, certificates);

    private static bool RefusesInventory(InventoryAccess inventory, CertificateCatalog? catalog)
    {
        if (inventory != InventoryAccess.Refused)
        {
            return false;
        }

        return catalog is null ? true : throw new ArgumentException("A host that refuses the inventory composes no catalog.", nameof(catalog));
    }

    /// <summary>Protocol 2 exists only where the trust actions were composed; otherwise the host is protocol 1 only.</summary>
    private int[] Supported => trust is null ? [Protocol.Version] : [Protocol.Version, Protocol.TrustVersion];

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
            int version = Protocol.Version;
            if (request.TryGetProperty("protocol", out JsonElement protocol)
                && protocol.ValueKind == JsonValueKind.Number
                && !(protocol.TryGetInt32(out version) && Supported.Contains(version)))
            {
                return Refuse(requestId, ErrorCodes.VersionUnsupported);
            }

            // Each protocol has its own closed validator: an action of one is invalid in the other.
            if (!(version == Protocol.TrustVersion ? RequestValidator2.IsValid(request) : RequestValidator.IsValid(request)))
            {
                // A protocol 2 envelope always carries a request id; without a usable one the refusal is protocol 1.
                return Refuse(requestId, ErrorCodes.InvalidMessage, requestId is null ? Protocol.Version : version);
            }

            return Execute(version, requestId!, request.GetProperty("action").GetString()!, request.GetProperty("payload"), cancel);
        }
#pragma warning disable CA1031 // The boundary of a request: anything unexpected becomes one fixed answer.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            log.Write(HostEvent.Failure, ErrorCodes.InternalError, requestId, exception);
            return Responses.Failure(requestId, ErrorCodes.InternalError, ProtocolOf(message), Supported);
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

    /// <summary>
    /// The protocol of an answer to a message that failed while being served: 2 only for a well-formed protocol 2
    /// request of a host that supports it, so a client pinned to 2 can read it; otherwise 1.
    /// </summary>
    private int ProtocolOf(ReadOnlyMemory<byte> message) =>
        trust is not null
        && StrictJson.TryParse(message, Protocol.MaxJsonDepth, out JsonElement request)
        && RequestValidator2.IsValid(request)
            ? Protocol.TrustVersion
            : Protocol.Version;

    private byte[] Execute(int protocol, string requestId, string action, JsonElement payload, CancellationToken cancel)
    {
        switch (action)
        {
            case Actions.GetVersion:
                // Protocol 1 only (the protocol 2 validator refuses it), in its frozen shape: the capabilities stay
                // the protocol 1 actions; a client that selects 2 reads the protocol 2 list with getCapabilities.
                return Succeed(protocol, requestId, writer =>
                {
                    writer.WriteString("applicationVersion", identity.ApplicationVersion);
                    writer.WriteStartArray("supportedProtocolVersions");
                    foreach (int supported in Supported)
                    {
                        writer.WriteNumberValue(supported);
                    }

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
                return Succeed(protocol, requestId, writer =>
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
                    if (protocol == Protocol.TrustVersion)
                    {
                        // The protocol 2 actions this host accepts; listing one enables nothing by itself.
                        writer.WriteStartArray("capabilities");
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

                        writer.WriteStringValue(Actions.GetTrustStatus);
                        writer.WriteStringValue(Actions.RemoveTrust);
                        if (Selects)
                        {
                            writer.WriteStringValue(Actions.SelectCertificate);
                        }

                        writer.WriteEndArray();
                    }
                });
            case Actions.ListCertificates or Actions.ReadCertificate when inventoryRefused:
                return Refuse(requestId, ErrorCodes.OriginDenied, protocol, action);
            case Actions.ListCertificates when certificates is not null:
                bool includeExpired = payload.TryGetProperty("includeExpired", out JsonElement include) && include.GetBoolean();
                IReadOnlyList<CertificateSummary> listed = certificates.List(includeExpired);
                return Succeed(protocol, requestId, writer => WriteList(writer, listed));
            case Actions.ReadCertificate when certificates is not null:
                PublicCertificate? certificate = certificates.Find(payload.GetProperty("certificateSha256").GetString()!);
                if (certificate is null)
                {
                    return Refuse(requestId, ErrorCodes.CertificateNotFound, protocol);
                }

                IReadOnlyList<byte[]> chain = certificates.Chain(certificate);
                return Succeed(protocol, requestId, writer =>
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
                    }, protocol)
                    : Responses.Failure(requestId, result.Code!, protocol, Supported);
            case Actions.GetTrustStatus when trust is not null:
                TrustStatus status = trust.Status(payload.GetProperty("issuer").GetString()!);
                if (status.Code is not null)
                {
                    return Refuse(requestId, status.Code, protocol);
                }

                return Succeed(protocol, requestId, writer =>
                {
                    writer.WriteBoolean("trusted", status.Trusted);
                    if (status.Trusted)
                    {
                        writer.WriteString("instanceId", status.InstanceId);
                    }
                });
            case Actions.RemoveTrust when trust is not null:
                string? refused = trust.Remove(
                    payload.GetProperty("issuer").GetString()!, payload.GetProperty("instanceId").GetString()!, cancel);
                return refused is null
                    ? Succeed(protocol, requestId, writer => writer.WriteBoolean("removed", true))
                    : Refuse(requestId, refused, protocol, Actions.RemoveTrust);
            case Actions.SelectCertificate when Selects && protocol == Protocol.TrustVersion:
                return Select(requestId, payload, protocol, cancel);
            default:
                return Refuse(requestId, ErrorCodes.DriverUnavailable, protocol);
        }
    }

    /// <summary>
    /// The purpose is the one of the closed shape the validator accepted (an authorization is present exactly for
    /// select-signing-certificate); every decision belongs to the service, and its result is copied member by member.
    /// </summary>
    private byte[] Select(string requestId, JsonElement payload, int protocol, CancellationToken cancel)
    {
        bool signing = payload.GetProperty("purpose").GetString() == "select-signing-certificate";
        var command = new SelectionCommand(
            signing ? SelectionPurpose.Signing : SelectionPurpose.Identify,
            payload.GetProperty("origin").GetString()!,
            signing ? payload.GetProperty("authorization").GetString()! : null);
        SelectionOutcome outcome = selection!.Select(command, cancel);
        if (!outcome.Succeeded)
        {
            return Refuse(requestId, outcome.Code!, protocol, Actions.SelectCertificate);
        }

        using JsonDocument result = JsonDocument.Parse(outcome.ResultJson!);
        return Succeed(protocol, requestId, writer =>
        {
            foreach (JsonProperty member in result.RootElement.EnumerateObject())
            {
                member.WriteTo(writer);
            }
        });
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

    private byte[] Succeed(int protocol, string requestId, Action<Utf8JsonWriter> writeResult)
    {
        log.Write(HostEvent.Request, "OK", requestId);
        return Responses.Success(requestId, writeResult, protocol);
    }

    private byte[] Refuse(string? requestId, string code, int protocol = Protocol.Version, string? action = null)
    {
        log.Write(HostEvent.Request, code, requestId);
        return Responses.Failure(requestId, code, protocol, Supported, action);
    }
}
