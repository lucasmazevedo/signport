// SPDX-License-Identifier: GPL-3.0-or-later
namespace SignPort.Contracts;

/// <summary>Constants of Native Messaging protocol 1 (packages/protocol/schemas/v1/native).</summary>
public static class Protocol
{
    public const int Version = 1;

    /// <summary>
    /// Protocol 2 (packages/protocol/schemas/v1/native/protocol-2): protocol 1 plus the two trust actions. Same
    /// framing, limits and errors; negotiation stays in protocol 1.
    /// </summary>
    public const int TrustVersion = 2;

    /// <summary>Largest request or response of protocol 1, checked before any allocation.</summary>
    public const int MaxMessageBytes = 262_144;

    public const int MaxJsonDepth = 8;
}

public static class Actions
{
    public const string GetVersion = "getVersion";
    public const string GetCapabilities = "getCapabilities";
    public const string ListCertificates = "listCertificates";
    public const string ReadCertificate = "readCertificate";
    public const string SignHash = "signHash";

    /// <summary>Protocol 2 only.</summary>
    public const string GetTrustStatus = "getTrustStatus";

    /// <summary>Protocol 2 only.</summary>
    public const string RemoveTrust = "removeTrust";

    /// <summary>
    /// Protocol 2 only (ADR-0021). Its request is validated for conformance with the contract, but this host does not
    /// implement it yet: it never lists it in its capabilities and answers it DRIVER_UNAVAILABLE.
    /// </summary>
    public const string SelectCertificate = "selectCertificate";
}

/// <summary>The codes of errors.schema.json that this host can emit so far.</summary>
public static class ErrorCodes
{
    public const string VersionUnsupported = "VERSION_UNSUPPORTED";
    public const string OriginDenied = "ORIGIN_DENIED";
    public const string InvalidMessage = "INVALID_MESSAGE";
    public const string DriverUnavailable = "DRIVER_UNAVAILABLE";
    public const string InstanceUntrusted = "INSTANCE_UNTRUSTED";
    public const string AuthorizationInvalid = "AUTHORIZATION_INVALID";
    public const string AuthorizationExpired = "AUTHORIZATION_EXPIRED";
    public const string AuthorizationRevoked = "AUTHORIZATION_REVOKED";
    public const string Replay = "REPLAY";
    public const string AuthorizationConsumeFailed = "AUTHORIZATION_CONSUME_FAILED";
    public const string ConsentDeclined = "CONSENT_DECLINED";
    public const string CertificateNotFound = "CERT_NOT_FOUND";
    public const string UnsupportedAlgorithm = "UNSUPPORTED_ALGORITHM";
    public const string TokenRemoved = "TOKEN_REMOVED";
    public const string PinCancelled = "PIN_CANCELLED";
    public const string PinBlocked = "PIN_BLOCKED";
    public const string NativeDisconnected = "NATIVE_DISCONNECTED";
    public const string InternalError = "INTERNAL_ERROR";
}
