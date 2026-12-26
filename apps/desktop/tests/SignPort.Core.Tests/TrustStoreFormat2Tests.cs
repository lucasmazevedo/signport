// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core.Tests;

/// <summary>
/// Trust store format 2 (ADR-0019): identity, generation, anchor, explicit migration, explicit recovery, old formats
/// and storage failures. Every ordering below comes from a barrier or from the lock, never from a sleep.
/// </summary>
public sealed class TrustStoreFormat2Tests : IDisposable
{
    private const string InstanceA = "01936f3c-0000-7000-8000-0000000000aa";
    private const string InstanceB = "01936f3c-0000-7000-8000-0000000000bb";
    private static readonly TrustStoreTiming Fast = new(3, TimeSpan.FromMilliseconds(5));
    private readonly string directory = Path.Combine(Path.GetTempPath(), "signport-format2-" + Guid.NewGuid().ToString("N"));

    private string StorePath => Path.Combine(directory, "trust.json");

    private string AnchorPath => Path.Combine(directory, "trust.anchor");

    private string LockPath => Path.Combine(directory, "trust.lock");

    public void Dispose()
    {
        if (Directory.Exists(directory))
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private TrustStore Store(Action? betweenReads = null) => new(directory, Fast, betweenReads);

    private static byte[] FormatOne(byte[] second)
    {
        JsonNode root = JsonNode.Parse(second)!;
        root["version"] = 1;
        ((JsonObject)root).Remove("store_id");
        ((JsonObject)root).Remove("generation");
        foreach (JsonNode? instance in root["instances"]!.AsArray())
        {
            foreach (JsonNode? key in instance!["keys"]!.AsArray())
            {
                key!.AsObject().Remove("pin_id");
            }
        }

        return Encoding.UTF8.GetBytes(root.ToJsonString());
    }

    private void WriteAnchor(string storeId, long generation, bool migrating = false) =>
        File.WriteAllText(AnchorPath, $$"""{"store_id":"{{storeId}}","generation":{{generation}},"migrating":{{(migrating ? "true" : "false")}}}""");

    private string StoreId() => (string)JsonNode.Parse(File.ReadAllBytes(StorePath))!["store_id"]!;

    [Fact]
    public void A_new_store_is_format_2_with_its_anchor()
    {
        using var a = new Installation("a", "kid-a", InstanceA);

        Store().Update(_ => a.Trust);

        JsonNode store = JsonNode.Parse(File.ReadAllBytes(StorePath))!;
        Assert.Equal(2, (int)store["version"]!);
        Assert.Equal(1L, (long)store["generation"]!);
        string storeId = (string)store["store_id"]!;
        Assert.Matches(Patterns.Uuid(), storeId);
        JsonNode anchor = JsonNode.Parse(File.ReadAllBytes(AnchorPath))!;
        Assert.Equal((storeId, 1L, false), ((string)anchor["store_id"]!, (long)anchor["generation"]!, (bool)anchor["migrating"]!));
        TrustSnapshot read = Store().Load();
        Assert.False(read.Legacy);
        Assert.Equal((storeId, 1L), (read.StoreId, read.Generation));
        string pin = Assert.IsType<string>(Assert.Single(read.Instances).PinIdOf("kid-a"));
        Assert.Matches(Patterns.Uuid(), pin);
        Assert.DoesNotContain("\"d\"", File.ReadAllText(StorePath), StringComparison.Ordinal);
    }

    [Fact]
    public void Every_write_raises_the_generation_and_a_pin_follows_its_key_until_the_key_is_removed()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        using var b = new Installation("b", "kid-b", InstanceB);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        string pinA = store.Load().Instances.Single().PinIdOf("kid-a")!;

        store.Update(current => new TrustSnapshot([.. current.Instances, b.Record]));
        TrustSnapshot two = store.Load();
        string pinB = two.Instances.Single(i => i.InstanceId == InstanceB).PinIdOf("kid-b")!;
        Assert.Equal(2L, two.Generation);
        Assert.Equal(pinA, two.Instances.Single(i => i.InstanceId == InstanceA).PinIdOf("kid-a"));

        store.Update(current => new TrustSnapshot([.. current.Instances.Where(i => i.InstanceId != InstanceB)]));
        store.Update(current => new TrustSnapshot([.. current.Instances, b.Record]));

        TrustSnapshot enrolledAgain = store.Load();
        Assert.Equal(4L, enrolledAgain.Generation);
        Assert.Equal(pinA, enrolledAgain.Instances.Single(i => i.InstanceId == InstanceA).PinIdOf("kid-a"));
        Assert.NotEqual(pinB, enrolledAgain.Instances.Single(i => i.InstanceId == InstanceB).PinIdOf("kid-b"));
    }

    [Fact]
    public void A_pin_set_by_a_change_is_ignored_and_a_rotation_keeps_the_pin_of_the_old_key()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        using var spare = new Installation("spare", "kid-spare", InstanceB);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        string pinA = store.Load().Instances.Single().PinIdOf("kid-a")!;
        const string Forged = "01936f3c-0000-4000-8000-ffffffffffff";

        store.Update(current => new TrustSnapshot([current.Instances.Single() with
        {
            Keys = [a.Jwk, spare.Jwk],
            PinIds = new Dictionary<string, string> { ["kid-a"] = Forged, ["kid-spare"] = Forged },
        }]));

        TrustedInstance rotated = store.Load().Instances.Single();
        Assert.Equal(pinA, rotated.PinIdOf("kid-a"));
        Assert.NotNull(rotated.PinIdOf("kid-spare"));
        Assert.NotEqual(Forged, rotated.PinIdOf("kid-spare"));
        Assert.NotEqual(rotated.PinIdOf("kid-a"), rotated.PinIdOf("kid-spare"));
    }

    [Fact]
    public void A_key_id_pinned_again_with_other_key_material_gets_a_new_pin()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        using var other = new Installation("other", "kid-other", InstanceB);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        string pin = store.Load().Instances.Single().PinIdOf("kid-a")!;

        store.Update(current => new TrustSnapshot([current.Instances.Single() with { Keys = [other.Jwk with { Kid = "kid-a" }] }]));

        Assert.NotEqual(pin, store.Load().Instances.Single().PinIdOf("kid-a"));
    }

    [Fact]
    public void A_binding_holds_until_its_pin_is_gone_and_never_again_after_re_enrollment()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        TrustSnapshot first = store.Load();
        TrustBinding binding = first.BindingFor(first.Instances.Single(), a.Jwk);
        Assert.True(binding.IsComplete);
        Assert.True(first.Holds(binding));

        store.Update(_ => TrustSnapshot.Empty);
        Assert.False(store.Load().Holds(binding));
        store.Update(_ => a.Trust);

        TrustSnapshot again = store.Load();
        Assert.False(again.Holds(binding));
        Assert.False(binding.SameAs(again.BindingFor(again.Instances.Single(), a.Jwk)));
    }

    [Fact]
    public void A_format_1_store_is_read_and_written_as_format_1_and_carries_no_identity()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        using var b = new Installation("b", "kid-b", InstanceB);
        TrustStore store = Store();
        store.Update(_ => new TrustSnapshot([a.Record, b.Record]));
        File.WriteAllBytes(StorePath, FormatOne(File.ReadAllBytes(StorePath)));
        File.Delete(AnchorPath);

        TrustSnapshot legacy = store.Load();

        Assert.True(legacy.Legacy);
        Assert.Null(legacy.StoreId);
        Assert.Equal(2, legacy.Instances.Count);
        Assert.False(legacy.Holds(new TrustBinding("x", InstanceA, a.Issuer, "y")));
        store.Update(current => new TrustSnapshot([.. current.Instances.Where(i => i.InstanceId != InstanceB)]));
        JsonNode written = JsonNode.Parse(File.ReadAllBytes(StorePath))!;
        Assert.Equal(1, (int)written["version"]!);
        Assert.Null(written["store_id"]);
        Assert.False(File.Exists(AnchorPath));
        Assert.True(store.Load().Legacy);
    }

    /// <summary>
    /// A frozen copy of the format 1 reader of the build before ADR-0019 (TrustStore.Parse at `ea417f4`), as far as acceptance
    /// goes: the closed shape, the version and the per-key checks. It is why an old host or an old operator command fails
    /// closed on a format 2 file, and why <c>Update</c> of an old build (it loads before it writes) cannot overwrite one.
    /// </summary>
    private static bool FormatOneReaderAccepts(byte[] content)
    {
        static bool IsObject(JsonNode? value, params string[] members) =>
            value is JsonObject obj && obj.Count == members.Length && members.All(m => obj.ContainsKey(m));

        if (content.Length > 65_536 || !StrictJson.TryParse(content, maxDepth: 8, out _))
        {
            return false;
        }

        JsonNode root = JsonNode.Parse(content)!;
        if (!IsObject(root, "version", "instances") || (int?)root["version"] != 1 || root["instances"] is not JsonArray instances || instances.Count > 32)
        {
            return false;
        }

        foreach (JsonNode? instance in instances)
        {
            if (!IsObject(instance, "instance_id", "issuer", "keys") || instance!["keys"] is not JsonArray keys || keys.Count is < 1 or > 10)
            {
                return false;
            }

            foreach (JsonNode? key in keys)
            {
                if (!IsObject(key, "jwk", "thumbprint"))
                {
                    return false;
                }
            }
        }

        return true;
    }

    [Fact]
    public void An_old_host_reads_format_1_and_refuses_format_2_and_its_lock_is_the_same_file()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        byte[] second = File.ReadAllBytes(StorePath);

        Assert.False(FormatOneReaderAccepts(second));
        Assert.True(FormatOneReaderAccepts(FormatOne(second)));
        // Every writer, old or new, serializes on the same lock file, and the migration keeps it.
        Assert.True(File.Exists(LockPath));
        Assert.Equal(MigrationOutcome.AlreadyCurrent, store.Migrate());
        Assert.True(File.Exists(LockPath));
    }

    [Fact]
    public async Task A_writer_of_an_older_build_that_holds_the_same_lock_is_waited_for()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        TrustStore patient = new(directory, new TrustStoreTiming(4000, TimeSpan.FromMilliseconds(5)));
        patient.Update(_ => a.Trust);
        using var older = new FileStream(LockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        Task update = Task.Run(() => patient.Update(current => current), TestContext.Current.CancellationToken);

        await Assert.ThrowsAsync<TimeoutException>(() => update.WaitAsync(TimeSpan.FromMilliseconds(300), TestContext.Current.CancellationToken));
        older.Dispose();

        await update.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.Equal(2L, patient.Load().Generation);
    }

    public static TheoryData<string> Mismatches() =>
        ["anchor missing", "other store id", "store behind its anchor", "store missing beside an anchor", "format 1 beside a plain anchor", "torn anchor", "anchor with an extra member", "anchor generation zero"];

    [Theory]
    [MemberData(nameof(Mismatches))]
    public void A_store_that_does_not_match_its_anchor_is_neither_used_nor_overwritten(string state)
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        store.Update(current => current);
        string id = StoreId();
        switch (state)
        {
            case "anchor missing": File.Delete(AnchorPath); break;
            case "other store id": WriteAnchor("01936f3c-0000-4000-8000-000000000001", 2); break;
            case "store behind its anchor": WriteAnchor(id, 3); break;
            case "store missing beside an anchor": File.Delete(StorePath); break;
            case "format 1 beside a plain anchor": File.WriteAllBytes(StorePath, FormatOne(File.ReadAllBytes(StorePath))); break;
            case "torn anchor": File.WriteAllText(AnchorPath, """{"store_id":"01936f3c"""); break;
            case "anchor with an extra member": File.WriteAllText(AnchorPath, $$"""{"store_id":"{{id}}","generation":2,"migrating":false,"x":1}"""); break;
            default: WriteAnchor(id, 0); break;
        }

        byte[]? before = File.Exists(StorePath) ? File.ReadAllBytes(StorePath) : null;

        TrustStoreException thrown = Assert.Throws<TrustStoreException>(() => store.Load());
        // Writers and the gate already hold the lock: they must never wait for it again (that would be Busy, hiding the real problem).
        TrustStoreException updated = Assert.Throws<TrustStoreException>(() => store.Update(_ => a.Trust));
        TrustStoreException gated = Assert.Throws<TrustStoreException>(() => store.Authorize(_ => true, TimeSpan.FromSeconds(5), CancellationToken.None));
        Assert.NotEqual(TrustStoreProblem.Busy, thrown.Problem);
        Assert.Equal(thrown.Problem, updated.Problem);
        Assert.Equal(thrown.Problem, gated.Problem);
        Assert.True(thrown.Problem is TrustStoreProblem.Rollback or TrustStoreProblem.Inconsistent);
        if (before is not null)
        {
            Assert.Equal(before, File.ReadAllBytes(StorePath));
        }
        else
        {
            Assert.False(File.Exists(StorePath));
        }
    }

    [Fact]
    public void A_store_ahead_of_its_anchor_and_a_format_1_store_beside_a_migration_mark_are_used()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        store.Update(current => current);
        store.Update(current => current);
        WriteAnchor(StoreId(), 1);

        Assert.Equal(3L, store.Load().Generation);

        File.WriteAllBytes(StorePath, FormatOne(File.ReadAllBytes(StorePath)));
        WriteAnchor("01936f3c-0000-4000-8000-000000000002", 1, migrating: true);
        Assert.True(store.Load().Legacy);
    }

    /// <summary>A reader takes no lock unless the pair stays apart; the anchor is read first, so a write between its two reads never looks like a rollback.</summary>
    [Fact]
    public void A_write_between_the_two_reads_of_a_reader_is_not_taken_for_a_rollback()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        Store().Update(_ => a.Trust);
        int writes = 0;
        TrustStore reader = Store(() =>
        {
            if (writes++ == 0)
            {
                Store().Update(current => current);
            }
        });

        TrustSnapshot read = reader.Load();

        Assert.Equal(1, writes);
        Assert.Equal(2L, read.Generation);
    }

    /// <summary>
    /// A writer renames the store and then the anchor. A reader that meets the pair apart on both of its reads cannot tell that
    /// from a rollback, so it waits for the writer lock, which the writer holds for the whole pair, and reads again. The writer
    /// here finishes right after the reader's second read (no sleep: the test seam of the reader finishes it).
    /// </summary>
    [Fact]
    public void A_reader_that_meets_a_writer_between_its_two_renames_waits_for_the_writer_instead_of_refusing()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        Store().Update(_ => a.Trust);
        // Moved aside and back, not rewritten: the file keeps its owner and access list.
        File.Move(AnchorPath, AnchorPath + ".aside");
        using var writer = new FileStream(LockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        int passes = 0;
        bool lockedDuringLastRead = false;
        TrustStore reader = Store(() =>
        {
            if (++passes == 2)
            {
                File.Move(AnchorPath + ".aside", AnchorPath);
                writer.Dispose();
            }
            else if (passes == 3)
            {
                // The last read is made while the reader itself holds the lock: nobody else can open it.
                lockedDuringLastRead = Assert.Throws<IOException>(() => new FileStream(LockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) is not null;
            }
        });

        TrustSnapshot read = reader.Load();

        Assert.Equal(3, passes);
        Assert.True(lockedDuringLastRead);
        Assert.Equal(1L, read.Generation);
    }

    /// <summary>The lock changes nothing for a store that really is apart: it is still refused, and nothing is used.</summary>
    [Fact]
    public void A_real_mismatch_is_still_refused_after_the_wait_for_the_writer()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        Store().Update(_ => a.Trust);
        File.Delete(AnchorPath);

        TrustStoreException thrown = Assert.Throws<TrustStoreException>(() => Store().Load());

        Assert.Equal(TrustStoreProblem.Rollback, thrown.Problem);
    }

    /// <summary>A writer that never lets go does not hang the reader: the wait is bounded by the store's own timing.</summary>
    [Fact]
    public void A_reader_does_not_wait_for_ever_for_a_writer_that_never_finishes()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        Store().Update(_ => a.Trust);
        File.Delete(AnchorPath);
        using var held = new FileStream(LockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        TrustStoreException thrown = Assert.Throws<TrustStoreException>(() => Store().Load());

        Assert.Equal(TrustStoreProblem.Busy, thrown.Problem);
    }

    /// <summary>A migration, a recovery or a write may change both files between a reader's two reads: the pair is read once more.</summary>
    [Fact]
    public void A_migration_between_the_two_reads_of_a_reader_is_not_taken_for_a_rollback()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        Store().Update(_ => a.Trust);
        File.WriteAllBytes(StorePath, FormatOne(File.ReadAllBytes(StorePath)));
        File.Delete(AnchorPath);
        int passes = 0;
        TrustStore reader = Store(() =>
        {
            if (passes++ == 0)
            {
                Store().Migrate();
            }
        });

        TrustSnapshot read = reader.Load();

        Assert.Equal(2, passes);
        Assert.False(read.Legacy);
    }

    public static TheoryData<string> Format2Corruptions() =>
    [
        "duplicate pin id", "pin id not a uuid", "pin id missing", "generation zero", "generation too large", "generation fractional",
        "store id malformed", "extra root member", "extra key member",
    ];

    [Theory]
    [MemberData(nameof(Format2Corruptions))]
    public void A_format_2_store_that_breaks_its_own_rules_is_neither_used_nor_overwritten(string corruption)
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        using var b = new Installation("b", "kid-b", InstanceB);
        TrustStore store = Store();
        store.Update(_ => new TrustSnapshot([a.Record, b.Record]));
        JsonNode root = JsonNode.Parse(File.ReadAllBytes(StorePath))!;
        JsonNode first = root["instances"]![0]!["keys"]![0]!;
        JsonNode second = root["instances"]![1]!["keys"]![0]!;
        switch (corruption)
        {
            case "duplicate pin id": second["pin_id"] = (string)first["pin_id"]!; break;
            case "pin id not a uuid": second["pin_id"] = "not-a-uuid"; break;
            case "pin id missing": second.AsObject().Remove("pin_id"); break;
            case "generation zero": root["generation"] = 0; break;
            case "generation too large": root["generation"] = 9_007_199_254_740_992L; break;
            case "generation fractional": root["generation"] = 1.5; break;
            case "store id malformed": root["store_id"] = "xyz"; break;
            case "extra root member": root["note"] = 1; break;
            default: second["note"] = 1; break;
        }

        byte[] bad = Encoding.UTF8.GetBytes(root.ToJsonString());
        File.WriteAllBytes(StorePath, bad);

        // The file itself breaks the rules of the format, so it is refused as inconsistent, before it is compared with its anchor
        // (a generation of zero would also be behind the anchor: only the kind of refusal tells the two apart).
        Assert.Equal(TrustStoreProblem.Inconsistent, Assert.Throws<TrustStoreException>(() => store.Load()).Problem);
        Assert.Throws<TrustStoreException>(() => store.Update(_ => a.Trust));
        Assert.Equal(bad, File.ReadAllBytes(StorePath));
    }

    [Fact]
    public void Without_a_data_directory_the_gate_sees_an_empty_store_and_creates_nothing()
    {
        int seen = -1;

        bool released = Store().Authorize(snapshot =>
        {
            seen = snapshot.Instances.Count;
            return false;
        }, TimeSpan.FromSeconds(5), CancellationToken.None);

        Assert.False(released);
        Assert.Equal(0, seen);
        Assert.False(Directory.Exists(directory));
    }

    /// <summary>The store is committed once it is renamed; an anchor that cannot be written after that is not a failed write.</summary>
    [Fact]
    public void A_committed_write_is_not_reported_as_failed_when_only_the_anchor_cannot_be_written()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("An open handle blocks the replacement of a file only on Windows");
        }

        using var a = new Installation("a", "kid-a", InstanceA);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        using (new FileStream(AnchorPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            store.Update(_ => TrustSnapshot.Empty);
        }

        TrustSnapshot read = store.Load();
        Assert.Empty(read.Instances);
        Assert.Equal(2L, read.Generation);
        Assert.Equal(1L, (long)JsonNode.Parse(File.ReadAllBytes(AnchorPath))!["generation"]!);
    }

    [Fact]
    public void Migration_turns_format_1_into_format_2_with_the_same_keys_and_new_pins()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        using var b = new Installation("b", "kid-b", InstanceB);
        TrustStore store = Store();
        store.Update(_ => new TrustSnapshot([a.Record, b.Record]));
        File.WriteAllBytes(StorePath, FormatOne(File.ReadAllBytes(StorePath)));
        File.Delete(AnchorPath);

        Assert.Equal(MigrationOutcome.Migrated, store.Migrate());

        TrustSnapshot migrated = store.Load();
        Assert.False(migrated.Legacy);
        Assert.Equal(1L, migrated.Generation);
        Assert.Equal(
            [(InstanceA, a.Issuer, "kid-a"), (InstanceB, b.Issuer, "kid-b")],
            migrated.Instances.OrderBy(i => i.InstanceId, StringComparer.Ordinal).Select(i => (i.InstanceId, i.Issuer, i.Keys.Single().Kid)));
        Assert.All(migrated.Instances, i => Assert.NotNull(i.PinIdOf(i.Keys.Single().Kid)));
        Assert.Equal(["trust.anchor", "trust.json", "trust.lock"], Directory.GetFiles(directory).Select(Path.GetFileName).Order());
        Assert.Equal(MigrationOutcome.AlreadyCurrent, store.Migrate());
        Assert.False((bool)JsonNode.Parse(File.ReadAllBytes(AnchorPath))!["migrating"]!);
    }

    [Fact]
    public void Migrating_nothing_changes_nothing()
    {
        Assert.Equal(MigrationOutcome.NothingToMigrate, Store().Migrate());
        Assert.False(File.Exists(StorePath));
        Assert.False(File.Exists(AnchorPath));
    }

    private sealed class SimulatedCrash : Exception
    {
    }

    [Theory]
    [InlineData("anchor-marked", true, MigrationOutcome.Migrated)]
    [InlineData("store-replaced", false, MigrationOutcome.Completed)]
    [InlineData("anchor-final", false, MigrationOutcome.AlreadyCurrent)]
    public void A_migration_interrupted_at_any_step_is_usable_and_finishes_without_restoring_anything(string crashAfter, bool stillFormat1, MigrationOutcome onRetry)
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        File.WriteAllBytes(StorePath, FormatOne(File.ReadAllBytes(StorePath)));
        File.Delete(AnchorPath);
        string stray = StorePath + ".0123456789abcdef0123456789abcdef.tmp";
        File.WriteAllText(stray, "a copy that must not stay");

        Assert.Throws<SimulatedCrash>(() => store.Migrate(step =>
        {
            if (step == crashAfter)
            {
                throw new SimulatedCrash();
            }
        }));

        TrustSnapshot meanwhile = store.Load();
        Assert.Equal(stillFormat1, meanwhile.Legacy);
        Assert.Equal(a.Jwk, meanwhile.Instances.Single().Keys.Single());
        Assert.Equal(onRetry, store.Migrate());
        Assert.False(store.Load().Legacy);
        Assert.False((bool)JsonNode.Parse(File.ReadAllBytes(AnchorPath))!["migrating"]!);
        Assert.False(File.Exists(stray));
    }

    [Fact]
    public void A_format_2_store_whose_anchor_was_lost_is_not_completed_from_the_store()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        store.Update(current => current);
        File.Delete(AnchorPath);

        TrustStoreException thrown = Assert.Throws<TrustStoreException>(() => store.Migrate());

        Assert.Equal(TrustStoreProblem.Rollback, thrown.Problem);
        Assert.False(File.Exists(AnchorPath));
    }

    [Fact]
    public void A_format_1_store_beside_an_anchor_that_is_not_a_migration_is_refused_by_the_migration()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        File.WriteAllBytes(StorePath, FormatOne(File.ReadAllBytes(StorePath)));

        Assert.Equal(TrustStoreProblem.Rollback, Assert.Throws<TrustStoreException>(() => store.Migrate()).Problem);
    }

    [Theory]
    [InlineData("rolled back")]
    [InlineData("garbage")]
    [InlineData("anchor lost")]
    public void Recovery_replaces_an_unusable_store_with_an_empty_one_and_restores_nothing(string state)
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        byte[] oldStore = File.ReadAllBytes(StorePath);
        store.Update(current => new TrustSnapshot([]));
        store.Update(current => current);
        switch (state)
        {
            case "rolled back": File.WriteAllBytes(StorePath, oldStore); break;
            case "garbage": File.WriteAllText(StorePath, "not a store"); break;
            default: File.Delete(AnchorPath); break;
        }

        File.WriteAllText(StorePath + ".0123456789abcdef0123456789abcdef.tmp", "stray");
        File.WriteAllText(AnchorPath + ".0123456789abcdef0123456789abcdef.tmp", "stray");
        const long Floor = 3;

        store.Recover();

        TrustSnapshot empty = store.Load();
        Assert.Empty(empty.Instances);
        Assert.False(empty.Legacy);
        Assert.True(empty.Generation > Floor);
        Assert.Equal(["trust.anchor", "trust.json", "trust.lock"], Directory.GetFiles(directory).Select(Path.GetFileName).Order());
        Assert.DoesNotContain("kid-a", File.ReadAllText(StorePath), StringComparison.Ordinal);
    }

    [Fact]
    public void A_writer_removes_the_stray_temporary_files_of_a_dead_writer_under_the_lock()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        string[] strays = [StorePath + ".aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.tmp", AnchorPath + ".bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.tmp"];
        foreach (string stray in strays)
        {
            File.WriteAllText(stray, "a copy of the store");
        }

        store.Update(current => current);

        Assert.All(strays, stray => Assert.False(File.Exists(stray)));
    }

    [Fact]
    public void A_busy_lock_surfaces_as_an_error_and_changes_nothing()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        byte[] before = File.ReadAllBytes(StorePath);
        using var held = new FileStream(LockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        Assert.ThrowsAny<IOException>(() => store.Update(_ => TrustSnapshot.Empty));
        Assert.ThrowsAny<IOException>(() => store.Migrate());
        Assert.ThrowsAny<IOException>(() => store.Recover());

        held.Dispose();
        Assert.Equal(before, File.ReadAllBytes(StorePath));
    }

    [Theory]
    [InlineData("store")]
    [InlineData("anchor")]
    public void A_file_that_cannot_be_read_stops_every_use_and_every_write(string unreadable)
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        string path = unreadable == "store" ? StorePath : AnchorPath;
        File.Delete(path);
        Directory.CreateDirectory(path);

        Assert.Equal(TrustStoreProblem.Unreadable, Assert.Throws<TrustStoreException>(() => store.Load()).Problem);
        Assert.Throws<TrustStoreException>(() => store.Update(_ => TrustSnapshot.Empty));
        Assert.Throws<TrustStoreException>(() => store.Authorize(_ => true, TimeSpan.FromSeconds(5), CancellationToken.None));
    }

    [Fact]
    public void The_gate_deadline_bounds_the_wait_for_a_busy_lock()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        using var held = new FileStream(LockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        var clock = Stopwatch.StartNew();

        TrustStoreException thrown = Assert.Throws<TrustStoreException>(() => store.Authorize(_ => true, TimeSpan.FromMilliseconds(150), CancellationToken.None));

        Assert.Equal(TrustStoreProblem.Busy, thrown.Problem);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), "the wait was not bounded by the deadline");
    }

    [Fact]
    public void A_lock_held_by_another_process_is_released_when_that_process_dies()
    {
        using var a = new Installation("a", "kid-a", InstanceA);
        TrustStore store = Store();
        store.Update(_ => a.Trust);
        string dotnet = Environment.GetEnvironmentVariable("DOTNET_ROOT") is { } root
            ? Path.Combine(root, OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet")
            : "dotnet";
        var start = new ProcessStartInfo(dotnet) { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
        start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "SignPort.TestHost.dll"));
        start.ArgumentList.Add("trust-lock");
        start.ArgumentList.Add(directory);
        using Process holder = Process.Start(start)!;
        try
        {
            Assert.Equal("locked", holder.StandardOutput.ReadLine());
            Assert.Throws<TrustStoreException>(() => store.Authorize(_ => true, TimeSpan.FromMilliseconds(200), CancellationToken.None));
            Assert.Throws<IOException>(() => store.Update(current => current));
        }
        finally
        {
            holder.Kill(entireProcessTree: true);
            Assert.True(holder.WaitForExit(30_000));
        }

        Assert.True(store.Authorize(snapshot => snapshot.Instances.Count == 1, TimeSpan.FromSeconds(30), CancellationToken.None));
    }
}
