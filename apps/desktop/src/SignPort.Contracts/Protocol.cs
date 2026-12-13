// SPDX-License-Identifier: GPL-3.0-or-later
namespace SignPort.Contracts;

/// <summary>Constants of Native Messaging protocol 1 (packages/protocol/schemas/v1/native).</summary>
public static class Protocol
{
    public const int Version = 1;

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
}

/// <summary>The codes of errors.schema.json that this host can emit so far.</summary>
public static class ErrorCodes
{
    public const string VersionUnsupported = "VERSION_UNSUPPORTED";
    public const string OriginDenied = "ORIGIN_DENIED";
    public const string InvalidMessage = "INVALID_MESSAGE";
    public const string DriverUnavailable = "DRIVER_UNAVAILABLE";
    public const string InternalError = "INTERNAL_ERROR";
}
