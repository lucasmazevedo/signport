// SPDX-License-Identifier: GPL-3.0-or-later
namespace SignPort.Security;

/// <summary>
/// The trust record an operation was started under: the store, the installation, the pinned keys and the identity of each pin
/// (ADR-0022 point 7). A removal followed by re-enrollment gives the same issuer and instance other pins, so it never matches:
/// nothing is revived. A format 1 store has no identity and never matches.
/// </summary>
public sealed record TrustRecordBinding(string StoreId, TrustedInstance Record)
{
    public static TrustRecordBinding? Of(TrustSnapshot snapshot, TrustedInstance record)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(record);
        return snapshot.Legacy || snapshot.StoreId is null || record.Keys.Count == 0 || record.Keys.Any(k => record.PinIdOf(k.Kid) is null)
            ? null
            : new TrustRecordBinding(snapshot.StoreId, record);
    }

    /// <summary>The same store, exactly this installation, the same keys (id and both coordinates) and the same pins.</summary>
    public bool Holds(TrustSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (snapshot.Legacy || snapshot.StoreId != StoreId)
        {
            return false;
        }

        TrustedInstance[] current = [.. snapshot.Instances.Where(i =>
            string.Equals(i.Issuer, Record.Issuer, StringComparison.Ordinal)
            && string.Equals(i.InstanceId, Record.InstanceId, StringComparison.Ordinal))];
        return current.Length == 1 && current[0].Keys.Count == Record.Keys.Count
            && current[0].Keys.All(key =>
                current[0].PinIdOf(key.Kid) is { } pin && pin == Record.PinIdOf(key.Kid)
                && Record.Keys.Any(other => other.Kid == key.Kid && other.X == key.X && other.Y == key.Y));
    }
}
