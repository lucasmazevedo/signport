// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.Json.Nodes;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core.Tests;

/// <summary>The operator verbs of ADR-0019: <c>trust migrate</c> (signing turn, then store lock) and <c>trust recover</c>.</summary>
public sealed class TrustMigrationCommandTests : IDisposable
{
    private const string InstanceA = "01936f3c-0000-7000-8000-0000000000aa";
    private static readonly TimeSpan Patient = TimeSpan.FromSeconds(30);
    private readonly string directory = Path.Combine(Path.GetTempPath(), "signport-migrate-" + Guid.NewGuid().ToString("N"));
    private readonly Installation a = new("a", "kid-a", InstanceA);
    private readonly TrustStore store;
    private readonly MemoryStream log = new();

    public TrustMigrationCommandTests()
    {
        store = new TrustStore(directory, new TrustStoreTiming(6000, TimeSpan.FromMilliseconds(5)));
        store.Update(_ => a.Trust);
    }

    private string StorePath => Path.Combine(directory, "trust.json");

    private string AnchorPath => Path.Combine(directory, "trust.anchor");

    private string LockPath => Path.Combine(directory, "trust.lock");

    public void Dispose()
    {
        a.Dispose();
        if (Directory.Exists(directory))
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private void MakeFormat1()
    {
        JsonNode root = JsonNode.Parse(File.ReadAllBytes(StorePath))!;
        root["version"] = 1;
        root.AsObject().Remove("store_id");
        root.AsObject().Remove("generation");
        foreach (JsonNode? key in root["instances"]!.AsArray().SelectMany(i => i!["keys"]!.AsArray()))
        {
            key!.AsObject().Remove("pin_id");
        }

        File.WriteAllBytes(StorePath, Encoding.UTF8.GetBytes(root.ToJsonString()));
        File.Delete(AnchorPath);
    }

    private async Task<(int Exit, string Text)> Run(OperationTurn? turn, params string[] arguments)
    {
        var output = new StringWriter();
        int exit = await TrustCommandLine.RunAsync(["trust", .. arguments], store, () => throw new InvalidOperationException("no network"), output, new HostLog(log), turn);
        return (exit, output.ToString());
    }

    private sealed class Held : IDisposable
    {
        public void Dispose()
        {
        }
    }

    private string[] Snapshot() => [.. Directory.GetFiles(directory).Order().Select(f => Path.GetFileName(f) + ":" + Convert.ToHexString(File.ReadAllBytes(f)))];

    [Fact]
    public async Task Migration_takes_the_signing_turn_before_it_asks_for_the_store_lock()
    {
        MakeFormat1();
        using var held = new FileStream(LockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        using var taken = new ManualResetEventSlim();
        OperationTurn turn = (wait, cancel) =>
        {
            taken.Set();
            return new Held();
        };
        Task<(int Exit, string Text)> run = Task.Run(() => Run(turn, "migrate"), TestContext.Current.CancellationToken);

        Assert.True(taken.Wait(Patient, TestContext.Current.CancellationToken), "the turn must not wait for the store lock");
        await Assert.ThrowsAsync<TimeoutException>(() => run.WaitAsync(TimeSpan.FromMilliseconds(300), TestContext.Current.CancellationToken));
        Assert.True(store.Load().Legacy);
        held.Dispose();

        (int exit, string text) = await run.WaitAsync(Patient, TestContext.Current.CancellationToken);
        Assert.Equal(TrustCommandLine.Ok, exit);
        Assert.False(store.Load().Legacy);
        Assert.Contains("does not bound completion or delivery", text, StringComparison.Ordinal);
        Assert.Contains("this logon session only", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_turn_that_is_not_obtained_refuses_and_changes_nothing()
    {
        MakeFormat1();
        string[] before = Snapshot();
        TimeSpan? asked = null;
        OperationTurn busy = (wait, cancel) =>
        {
            asked = wait;
            return null;
        };

        (int exit, string text) = await Run(busy, "migrate", "--wait", "7");

        Assert.Equal(TrustCommandLine.Failed, exit);
        Assert.Equal(TimeSpan.FromSeconds(7), asked);
        Assert.Contains("Nothing was changed", text, StringComparison.Ordinal);
        Assert.Equal(before, Snapshot());
        Assert.True(store.Load().Legacy);
    }

    [Fact]
    public async Task The_default_wait_for_the_turn_is_thirty_seconds()
    {
        TimeSpan? asked = null;

        (int exit, _) = await Run((wait, cancel) =>
        {
            asked = wait;
            return new Held();
        }, "migrate");

        Assert.Equal(TrustCommandLine.Ok, exit);
        Assert.Equal(TimeSpan.FromSeconds(30), asked);
    }

    [Theory]
    [InlineData("--wait 0")]
    [InlineData("--wait 601")]
    [InlineData("--wait x")]
    [InlineData("--wait")]
    [InlineData("now")]
    [InlineData("--wait 5 extra")]
    public async Task A_malformed_migration_command_changes_nothing(string extra)
    {
        MakeFormat1();
        string[] before = Snapshot();

        (int exit, _) = await Run((wait, cancel) => new Held(), ["migrate", .. extra.Split(' ')]);

        Assert.Equal(TrustCommandLine.Usage, exit);
        Assert.Equal(before, Snapshot());
    }

    [Fact]
    public async Task Migrating_a_store_that_does_not_match_its_anchor_refuses_and_points_to_recovery()
    {
        store.Update(c => c);
        File.Delete(AnchorPath);
        string[] before = Snapshot();

        (int exit, string text) = await Run((wait, cancel) => new Held(), "migrate");

        Assert.Equal(TrustCommandLine.Failed, exit);
        Assert.Contains("trust recover --confirm", text, StringComparison.Ordinal);
        Assert.Equal(before, Snapshot());
    }

    [Fact]
    public async Task A_migration_that_fails_while_writing_says_the_store_may_be_partly_migrated()
    {
        MakeFormat1();
        var impatient = new TrustStore(directory, new TrustStoreTiming(3, TimeSpan.FromMilliseconds(5)));
        using var held = new FileStream(LockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        var output = new StringWriter();

        int exit = await TrustCommandLine.RunAsync(
            ["trust", "migrate"], impatient, () => throw new InvalidOperationException("no network"), output, new HostLog(log), (wait, cancel) => new Held());

        Assert.Equal(TrustCommandLine.Failed, exit);
        Assert.Contains("Run trust migrate again", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("was not changed", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Recovery_needs_the_explicit_confirmation()
    {
        string[] before = Snapshot();

        (int exit, string text) = await Run(null, "recover");

        Assert.Equal(TrustCommandLine.Usage, exit);
        Assert.Contains("DELETES", text, StringComparison.Ordinal);
        Assert.Equal(before, Snapshot());
    }

    [Fact]
    public async Task Recovery_starts_again_with_an_empty_store_and_says_nothing_was_restored()
    {
        File.WriteAllText(StorePath, "not a store");

        (int exit, string text) = await Run(null, "recover", "--confirm");

        Assert.Equal(TrustCommandLine.Ok, exit);
        Assert.Contains("Nothing was restored", text, StringComparison.Ordinal);
        Assert.Empty(store.Load().Instances);
    }

    [Fact]
    public async Task The_list_says_that_a_format_1_store_signs_nothing()
    {
        MakeFormat1();

        (int exit, string text) = await Run(null, "list");

        Assert.Equal(TrustCommandLine.Ok, exit);
        Assert.Contains("Run trust migrate", text, StringComparison.Ordinal);
        Assert.Contains($"{a.InstanceId} {a.Issuer}", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_store_that_does_not_match_its_anchor_is_reported_with_the_way_out()
    {
        store.Update(c => c);
        File.Delete(AnchorPath);

        (int exit, string text) = await Run(null, "remove", "--instance-id", InstanceA);

        Assert.Equal(TrustCommandLine.Failed, exit);
        Assert.Contains("trust recover --confirm", text, StringComparison.Ordinal);
    }
}
