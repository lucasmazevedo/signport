// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Text;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core.Tests;

/// <summary>
/// Pin and store identities for snapshots built in memory. Production identities come from the store only; these are
/// fixed functions of their inputs so that a test can compare them.
/// </summary>
internal static class TestIdentity
{
    public const string StoreId = "01936f3c-0000-4000-8000-5555555555aa";

    /// <summary>A version 4 UUID derived from the text, never random: tests need to name a pin.</summary>
    public static string Uuid(string text)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(text));
        hash[6] = (byte)((hash[6] & 0x0F) | 0x40);
        hash[8] = (byte)((hash[8] & 0x3F) | 0x80);
        return new Guid(hash.AsSpan(0, 16), bigEndian: true).ToString("D");
    }

    public static Dictionary<string, string> Pins(string instanceId, IEnumerable<PublicJwk> keys) =>
        keys.ToDictionary(k => k.Kid, k => Uuid(instanceId + "/" + k.Kid), StringComparer.Ordinal);

    /// <summary>Rewrites the store of this directory as format 1 (no identity, no anchor), as a P2 host left it.</summary>
    public static void MakeFormatOne(string directory)
    {
        string path = Path.Combine(directory, "trust.json");
        System.Text.Json.Nodes.JsonNode root = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllBytes(path))!;
        root["version"] = 1;
        root.AsObject().Remove("store_id");
        root.AsObject().Remove("generation");
        foreach (System.Text.Json.Nodes.JsonNode? key in root["instances"]!.AsArray().SelectMany(i => i!["keys"]!.AsArray()))
        {
            key!.AsObject().Remove("pin_id");
        }

        File.WriteAllBytes(path, Encoding.UTF8.GetBytes(root.ToJsonString()));
        File.Delete(Path.Combine(directory, "trust.anchor"));
    }

    /// <summary>The snapshot as a format 2 store would return it: one store, a generation, and a pin for every key.</summary>
    public static TrustSnapshot Identified(this TrustSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        return snapshot with
        {
            StoreId = StoreId,
            Generation = Math.Max(1, snapshot.Generation),
            Instances = [.. snapshot.Instances.Select(i => i.PinIds.Count == i.Keys.Count ? i : i with { PinIds = Pins(i.InstanceId, i.Keys) })],
        };
    }
}

/// <summary>A release gate over an in-memory snapshot, without a lock: for tests of the pipeline that need none.</summary>
internal sealed class SnapshotGate(Func<TrustSnapshot> trust) : IReleaseGate
{
    public ReleaseDecision Decide(TrustBinding binding, CancellationToken cancel)
    {
        try
        {
            return trust().Holds(binding) ? ReleaseDecision.Released : ReleaseDecision.Refused;
        }
        catch (TrustStoreException)
        {
            return ReleaseDecision.Failed;
        }
    }
}
