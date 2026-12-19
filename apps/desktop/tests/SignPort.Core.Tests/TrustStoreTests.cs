// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.Json.Nodes;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core.Tests;

public sealed class TrustStoreTests : IDisposable
{
    private const string InstanceA = "01936f3c-0000-7000-8000-0000000000aa";
    private const string InstanceB = "01936f3c-0000-7000-8000-0000000000bb";
    private readonly string directory = Path.Combine(Path.GetTempPath(), "signport-trust-" + Guid.NewGuid().ToString("N"));

    private string StorePath => Path.Combine(directory, "trust.json");

    public void Dispose()
    {
        if (Directory.Exists(directory))
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void A_missing_store_trusts_nothing()
    {
        Assert.Empty(new TrustStore(directory).Load().Instances);
        Assert.False(Directory.Exists(directory));
    }

    [Fact]
    public void A_relative_directory_is_refused() => Assert.Throws<TrustStoreException>(() => new TrustStore("trust"));

    [Fact]
    public void What_is_written_is_read_back_and_no_temporary_file_stays()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        var store = new TrustStore(directory);

        store.Update(_ => a.Trust);

        TrustedInstance read = Assert.Single(store.Load().Instances);
        Assert.Equal((a.InstanceId, a.Issuer), (read.InstanceId, read.Issuer));
        Assert.Equal(a.Jwk, Assert.Single(read.Keys));
        Assert.Equal(["trust.anchor", "trust.json", "trust.lock"], Directory.GetFiles(directory).Select(Path.GetFileName).Order());
        Assert.DoesNotContain("\"d\"", File.ReadAllText(StorePath), StringComparison.Ordinal);
    }

    public static TheoryData<string> Corruptions() =>
    [
        "empty", "not json", "truncated", "version", "extra member", "duplicate member", "duplicate instance", "duplicate issuer",
        "duplicate kid", "thumbprint", "curve point", "private member", "plain http issuer", "no keys", "too large", "byte order mark",
    ];

    [Theory]
    [MemberData(nameof(Corruptions))]
    public void An_inconsistent_store_is_neither_used_nor_overwritten(string corruption)
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        using var b = new Installation("b", "kid-b", InstanceB);
        var store = new TrustStore(directory);
        store.Update(_ => new TrustSnapshot([a.Record, b.Record]));
        byte[] good = File.ReadAllBytes(StorePath);
        JsonNode root = JsonNode.Parse(good)!;
        JsonNode second = root["instances"]![1]!;
        JsonNode key = second["keys"]![0]!;
        byte[] bad;
        switch (corruption)
        {
            case "empty":
                bad = [];
                break;
            case "not json":
                bad = "trust"u8.ToArray();
                break;
            case "truncated":
                bad = good[..^2];
                break;
            case "duplicate member":
                bad = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(good).Replace("\"version\":2", "\"version\":2,\"version\":2", StringComparison.Ordinal));
                break;
            case "too large":
                bad = [.. good, .. Enumerable.Repeat((byte)' ', 65_536)];
                break;
            case "byte order mark":
                bad = [0xEF, 0xBB, 0xBF, .. good];
                break;
            default:
                switch (corruption)
                {
                    case "version": root["version"] = 3; break;
                    case "extra member": second["note"] = "x"; break;
                    case "duplicate instance": second["instance_id"] = a.InstanceId; break;
                    case "duplicate issuer": second["issuer"] = a.Issuer; break;
                    case "duplicate kid":
                        key["jwk"]!["kid"] = "kid-a";
                        break;
                    case "thumbprint": key["thumbprint"] = new string('A', 43); break;
                    case "curve point":
                        key["jwk"]!["y"] = (string)key["jwk"]!["x"]!;
                        key["thumbprint"] = Es256.Thumbprint(new PublicJwk("kid-b", (string)key["jwk"]!["x"]!, (string)key["jwk"]!["x"]!));
                        break;
                    case "private member": key["jwk"]!["d"] = "AA"; break;
                    case "plain http issuer": second["issuer"] = "http://b.example.invalid"; break;
                    case "no keys": second["keys"] = new JsonArray(); break;
                    default: throw new InvalidOperationException(corruption);
                }

                bad = Encoding.UTF8.GetBytes(root.ToJsonString());
                break;
        }

        File.WriteAllBytes(StorePath, bad);

        Assert.Throws<TrustStoreException>(() => store.Load());
        Assert.Throws<TrustStoreException>(() => store.Update(_ => a.Trust));
        Assert.Equal(bad, File.ReadAllBytes(StorePath));
    }

    [Fact]
    public void An_unreadable_store_fails_closed()
    {
        Directory.CreateDirectory(StorePath);

        Assert.Throws<TrustStoreException>(() => new TrustStore(directory).Load());
    }

    [Fact]
    public void A_change_that_would_be_inconsistent_is_not_written()
    {
        using var a = new Installation("a", "shared", InstanceA);
        using var b = new Installation("b", "shared", InstanceB);
        var store = new TrustStore(directory);
        store.Update(_ => a.Trust);
        byte[] before = File.ReadAllBytes(StorePath);

        Assert.Throws<TrustStoreException>(() => store.Update(current => new TrustSnapshot([.. current.Instances, b.Record])));
        Assert.Equal(before, File.ReadAllBytes(StorePath));
    }

    /// <summary>Separate processes write at once while this one reads: no lost update, no partial read.</summary>
    [Fact]
    public async Task Concurrent_writers_lose_nothing_and_readers_see_whole_versions()
    {
        const int Writers = 8;
        var store = new TrustStore(directory);
        Task<(int ExitCode, byte[] Output, string Error)>[] writers =
            [.. Enumerable.Range(1, Writers).Select(i => Task.Run(() => TestData.RunTestHost(
                [], "trust-write", directory, i.ToString(System.Globalization.CultureInfo.InvariantCulture))))];

        int seen = 0;
        while (!writers.All(w => w.IsCompleted))
        {
            int count = store.Load().Instances.Count;
            Assert.InRange(count, seen, Writers);
            seen = count;
            await Task.Delay(5, TestContext.Current.CancellationToken);
        }

        foreach (var (exit, _, error) in await Task.WhenAll(writers))
        {
            Assert.True(exit == 0, error);
        }

        Assert.Equal(Writers, store.Load().Instances.Select(i => i.InstanceId).Distinct().Count());
    }
}
