// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core.Tests;

/// <summary>
/// Guarantee G1 of ADR-0019, with the real trust store, the real lock and the real release gate under the real
/// pipeline: a removal committed before the release decision prevents the release of a result bound to the removed
/// pin. Where a removal lands is chosen by running it inside a stage of the pipeline; where two threads meet, by
/// barriers. Nothing orders anything by sleeping.
/// </summary>
public sealed class RevocationTests : IDisposable
{
    private const string InstanceA = "01936f3c-0000-7000-8000-0000000000aa";
    private const string InstanceB = "01936f3c-0000-7000-8000-0000000000bb";
    private static readonly TimeSpan Patient = TimeSpan.FromSeconds(30);
    private readonly string directory = Path.Combine(Path.GetTempPath(), "signport-revocation-" + Guid.NewGuid().ToString("N"));
    private readonly Installation hub = new("a", "kid-a", InstanceA);
    private readonly Scripted world = new();
    private readonly MemoryStream log = new();
    private readonly TrustStore store;

    public RevocationTests()
    {
        // Patient: a writer that meets the lock of a gate or of another writer waits for it, as in the product.
        store = new TrustStore(directory, new TrustStoreTiming(6000, TimeSpan.FromMilliseconds(5)));
        store.Update(_ => hub.Trust);
    }

    private string StorePath => Path.Combine(directory, "trust.json");

    private string AnchorPath => Path.Combine(directory, "trust.anchor");

    private string LockPath => Path.Combine(directory, "trust.lock");

    public void Dispose()
    {
        hub.Dispose();
        world.Dispose();
        if (Directory.Exists(directory))
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private JsonNode Claims() => hub.Claims(Convert.ToHexStringLower(SHA256.HashData(world.Certificate!.Der)));

    private SigningResult Execute(IReleaseGate? gate = null, CancellationToken cancel = default) =>
        Pipeline(gate).Execute(TestData.RequestId, hub.Command(Claims()), cancel);

    private SigningPipeline Pipeline(IReleaseGate? gate = null) =>
        new(store.Load, world, world, world, world, world.Turn, world, VerificationPolicy.Default, new HostLog(log), gate ?? new TrustReleaseGate(store, Patient));

    private void Remove() => store.Update(c => new TrustSnapshot([.. c.Instances.Where(i => i.InstanceId != InstanceA)]));

    private void EnrollAgain() => store.Update(c => new TrustSnapshot([.. c.Instances, hub.Record]));

    private void Arm(string stage, Action action)
    {
        switch (stage)
        {
            case "before consent": action(); break;
            case "during consent": world.OnConsent = action; break;
            case "during consumption": world.OnConsume = action; break;
            case "after consumption":
                int finds = 0;
                world.OnFind = () =>
                {
                    // The first look is before the turn; the second is after the consumption, before the key.
                    if (++finds == 2)
                    {
                        action();
                    }
                };
                break;
            case "during key opening": world.OnOpen = action; break;
            case "during SignHash": world.OnSign = action; break;
            case "after SignHash": world.OnSigned = action; break;
            default: throw new InvalidOperationException(stage);
        }
    }

    /// <summary>How far each stage got: consents, consumptions, key openings, signatures. The signature is produced and thrown away where it exists.</summary>
    private static (int Consents, int Consumes, int Opens, int Signs) Reached(string stage) => stage switch
    {
        "before consent" => (0, 0, 0, 0),
        "during consent" => (1, 0, 0, 0),
        "during consumption" or "after consumption" => (1, 1, 0, 0),
        "during key opening" => (1, 1, 1, 0),
        _ => (1, 1, 1, 1),
    };

    private string LogText() => Encoding.UTF8.GetString(log.ToArray());

    private (int, int, int, int) Counts() => (world.Consents, world.Consumes, world.Opens, world.Signs);

    public static TheoryData<string, string> Revocations()
    {
        var data = new TheoryData<string, string>();
        foreach (string stage in (string[])["before consent", "during consent", "during consumption", "after consumption", "during key opening", "during SignHash", "after SignHash"])
        {
            data.Add("removed", stage);
            if (stage != "before consent")
            {
                data.Add("removed and enrolled again", stage);
            }
        }

        return data;
    }

    [Fact]
    public void An_operation_nobody_revoked_is_released_once()
    {
        SigningResult result = Execute();

        Assert.Null(result.Code);
        Assert.NotNull(result.Signature);
        Assert.Equal((1, 1, 1, 1), Counts());
    }

    [Theory]
    [MemberData(nameof(Revocations))]
    public void A_removal_committed_before_the_release_decision_releases_nothing(string change, string stage)
    {
        Arm(stage, change == "removed" ? Remove : () =>
        {
            Remove();
            EnrollAgain();
        });

        SigningResult result = Execute();

        Assert.Equal(ErrorCodes.InstanceUntrusted, result.Code);
        Assert.Null(result.Signature);
        Assert.Equal(Reached(stage), Counts());
        Assert.True(world.Consumes <= 1, "an authorization is consumed at most once");
        Assert.Equal(world.Opens, world.Closed);
        Assert.DoesNotContain("ev=1008", LogText(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("another installation added")]
    [InlineData("another installation added and removed")]
    [InlineData("a second key pinned for the same installation")]
    public void A_change_that_leaves_the_pin_alone_does_not_stop_the_operation(string change)
    {
        using var other = new Installation("b", "kid-b", InstanceB);
        world.OnSign = () =>
        {
            switch (change)
            {
                case "another installation added":
                    store.Update(c => new TrustSnapshot([.. c.Instances, other.Record]));
                    break;
                case "another installation added and removed":
                    store.Update(c => new TrustSnapshot([.. c.Instances, other.Record]));
                    store.Update(c => new TrustSnapshot([.. c.Instances.Where(i => i.InstanceId != InstanceB)]));
                    break;
                default:
                    store.Update(c => new TrustSnapshot([c.Instances.Single() with { Keys = [hub.Jwk, other.Jwk] }]));
                    break;
            }
        };

        SigningResult result = Execute();

        Assert.Null(result.Code);
        Assert.NotNull(result.Signature);
        Assert.True(store.Load().Generation > 1);
    }

    /// <summary>
    /// The PIN is typed inside SignHash, and the authorization was consumed before the key was opened: the gate applies
    /// neither the five-second signing deadline nor the expiry (decision M8).
    /// </summary>
    [Fact]
    public void A_signature_that_took_longer_than_the_signing_deadline_and_the_expiry_is_still_released()
    {
        world.OnSign = () =>
        {
            world.Elapse(120);
            world.Now = world.Now.AddHours(1);
        };

        SigningResult result = Execute();

        Assert.Null(result.Code);
        Assert.NotNull(result.Signature);
    }

    [Fact]
    public void A_consumed_authorization_stays_consumed_when_its_result_is_discarded()
    {
        world.OnConsume = Remove;
        JsonNode claims = Claims();
        SignHashCommand command = hub.Command(claims);

        SigningResult first = Pipeline().Execute(TestData.RequestId, command);

        Assert.Equal(ErrorCodes.InstanceUntrusted, first.Code);
        Assert.Equal(1, world.Consumes);
        EnrollAgain();
        world.OnConsume = null;
        world.Outcome = ConsumeOutcome.Replay;

        SigningResult second = Pipeline().Execute(TestData.RequestId, command);

        Assert.Equal(ErrorCodes.Replay, second.Code);
        Assert.Equal((2, 0, 0), (world.Consumes, world.Opens, world.Signs));
    }

    [Fact]
    public async Task A_removal_waits_for_a_gate_that_holds_the_lock_and_cannot_recall_its_decision()
    {
        using var inside = new ManualResetEventSlim();
        using var proceed = new ManualResetEventSlim();
        var gate = new TrustReleaseGate(store, Patient, _ =>
        {
            inside.Set();
            Assert.True(proceed.Wait(Patient));
        });
        Task<SigningResult> run = Task.Run(() => Execute(gate), TestContext.Current.CancellationToken);
        Assert.True(inside.Wait(Patient, TestContext.Current.CancellationToken));
        Task removal = Task.Run(Remove, TestContext.Current.CancellationToken);

        await Assert.ThrowsAsync<TimeoutException>(() => removal.WaitAsync(TimeSpan.FromMilliseconds(300), TestContext.Current.CancellationToken));
        proceed.Set();

        SigningResult result = await run.WaitAsync(Patient, TestContext.Current.CancellationToken);
        await removal.WaitAsync(Patient, TestContext.Current.CancellationToken);
        Assert.Null(result.Code);
        Assert.NotNull(result.Signature);
        Assert.Empty(store.Load().Instances);
    }

    [Fact]
    public async Task A_gate_that_has_to_wait_for_a_removal_holding_the_lock_sees_the_removal()
    {
        using var holding = new ManualResetEventSlim();
        using var commit = new ManualResetEventSlim();
        using var atGate = new ManualResetEventSlim();
        Task removal = Task.Run(
            () => store.Update(c =>
            {
                holding.Set();
                Assert.True(commit.Wait(Patient));
                return new TrustSnapshot([.. c.Instances.Where(i => i.InstanceId != InstanceA)]);
            }),
            TestContext.Current.CancellationToken);
        Assert.True(holding.Wait(Patient, TestContext.Current.CancellationToken));
        var gate = new Observed(new TrustReleaseGate(store, Patient), atGate.Set);
        Task<SigningResult> run = Task.Run(() => Execute(gate), TestContext.Current.CancellationToken);
        Assert.True(atGate.Wait(Patient, TestContext.Current.CancellationToken));

        commit.Set();

        await removal.WaitAsync(Patient, TestContext.Current.CancellationToken);
        SigningResult result = await run.WaitAsync(Patient, TestContext.Current.CancellationToken);
        Assert.Equal(ErrorCodes.InstanceUntrusted, result.Code);
        Assert.Null(result.Signature);
        Assert.Equal(1, world.Signs);
    }

    [Fact]
    public async Task Cancellation_while_the_gate_waits_for_the_lock_ends_the_operation_without_a_result()
    {
        using var held = new FileStream(LockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        using var atGate = new ManualResetEventSlim();
        using var disconnected = new CancellationTokenSource();
        var gate = new Observed(new TrustReleaseGate(store, Patient), atGate.Set);
        Task<SigningResult> run = Task.Run(() => Execute(gate, disconnected.Token), TestContext.Current.CancellationToken);
        Assert.True(atGate.Wait(Patient, TestContext.Current.CancellationToken));

        await disconnected.CancelAsync();

        SigningResult result = await run.WaitAsync(Patient, TestContext.Current.CancellationToken);
        Assert.Equal(ErrorCodes.NativeDisconnected, result.Code);
        Assert.Null(result.Signature);
    }

    [Fact]
    public void A_gate_that_cannot_get_the_lock_before_its_deadline_releases_nothing()
    {
        using var held = new FileStream(LockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        SigningResult result = Execute(new TrustReleaseGate(store, TimeSpan.FromMilliseconds(200)));

        Assert.Equal(ErrorCodes.InstanceUntrusted, result.Code);
        Assert.Null(result.Signature);
        Assert.Equal(1, world.Signs);
        Assert.Contains("ev=1008", LogText(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("garbage", "during key opening")]
    [InlineData("garbage", "during SignHash")]
    [InlineData("rolled back", "during SignHash")]
    [InlineData("anchor deleted", "during SignHash")]
    [InlineData("store deleted", "during SignHash")]
    public void A_store_that_stops_being_consistent_releases_nothing_even_if_it_still_holds_the_pin(string damage, string stage)
    {
        store.Update(c => c);
        byte[] older = File.ReadAllBytes(StorePath);
        store.Update(c => c);
        Arm(stage, () =>
        {
            switch (damage)
            {
                case "garbage": File.WriteAllText(StorePath, "not a store"); break;
                case "rolled back": File.WriteAllBytes(StorePath, older); break;
                case "anchor deleted": File.Delete(AnchorPath); break;
                default: File.Delete(StorePath); break;
            }
        });

        SigningResult result = Execute();

        Assert.Equal(ErrorCodes.InstanceUntrusted, result.Code);
        Assert.Null(result.Signature);
    }

    [Fact]
    public void A_format_1_store_signs_nothing()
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

        SigningResult result = Execute();

        Assert.Equal(ErrorCodes.InstanceUntrusted, result.Code);
        Assert.Equal((0, 0, 0, 0), Counts());
    }

    [Fact]
    public void After_a_migration_the_operations_of_the_new_format_are_released_as_before()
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
        Assert.Equal(MigrationOutcome.Migrated, store.Migrate());

        SigningResult result = Execute();

        Assert.Null(result.Code);
        Assert.NotNull(result.Signature);
    }

    /// <summary>A gate that tells the test when the pipeline reached it, and then decides as the real one does.</summary>
    private sealed class Observed(IReleaseGate inner, Action reached) : IReleaseGate
    {
        public ReleaseDecision Decide(TrustBinding binding, CancellationToken cancel)
        {
            reached();
            return inner.Decide(binding, cancel);
        }
    }
}
