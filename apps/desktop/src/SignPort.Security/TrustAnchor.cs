// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using SignPort.Contracts;

namespace SignPort.Security;

/// <summary>
/// The high-water record of a format 2 trust store (ADR-0019): which store it belongs to and the highest generation
/// a writer committed. It detects the replacement of the store file by an older copy. It does not stop software of
/// the same OS user that edits both files, nor the restore of the whole directory (ADR-0019, limits of G1).
/// </summary>
/// <param name="StoreId">The identity of the store this record follows.</param>
/// <param name="Generation">The highest generation written to that store.</param>
/// <param name="Migrating">Set while a format 1 store is being migrated; the only state in which an anchor may be completed.</param>
public sealed record TrustAnchor(string StoreId, long Generation, bool Migrating)
{
    internal const int MaxBytes = 1024;

    internal static byte[] Serialize(TrustAnchor anchor)
    {
        ArgumentNullException.ThrowIfNull(anchor);
        var buffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("store_id", anchor.StoreId);
            writer.WriteNumber("generation", anchor.Generation);
            writer.WriteBoolean("migrating", anchor.Migrating);
            writer.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }

    /// <summary>An anchor that is not exactly this shape is inconsistent: nothing in the store is used.</summary>
    internal static TrustAnchor Parse(byte[] content)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (content.Length > MaxBytes
            || !StrictJson.TryParse(content, maxDepth: 4, out JsonElement root)
            || root.ValueKind != JsonValueKind.Object
            || root.EnumerateObject().Count() != 3
            || !root.TryGetProperty("store_id", out JsonElement id) || id.ValueKind != JsonValueKind.String
            || id.GetString() is not { } storeId || !Patterns.Uuid().IsMatch(storeId)
            || !root.TryGetProperty("generation", out JsonElement generation) || generation.ValueKind != JsonValueKind.Number
            || !generation.TryGetInt64(out long number) || number is < 1 or > TrustLimits.MaxGeneration
            || !root.TryGetProperty("migrating", out JsonElement migrating)
            || migrating.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new TrustStoreException(TrustStoreProblem.Inconsistent, "The trust anchor is inconsistent.");
        }

        return new TrustAnchor(storeId, number, migrating.GetBoolean());
    }
}

/// <summary>Limits and identifiers shared by the store formats.</summary>
internal static class TrustLimits
{
    /// <summary>Largest generation that survives a round trip through a JSON number in every reader.</summary>
    public const long MaxGeneration = (1L << 53) - 1;

    /// <summary>A random version 4 UUID from the platform CSPRNG: the identity of a store or of a key pin.</summary>
    public static string NewUuid()
    {
        Span<byte> bytes = stackalloc byte[16];
        RandomNumberGenerator.Fill(bytes);
        bytes[6] = (byte)((bytes[6] & 0x0F) | 0x40);
        bytes[8] = (byte)((bytes[8] & 0x3F) | 0x80);
        return new Guid(bytes, bigEndian: true).ToString("D");
    }
}
