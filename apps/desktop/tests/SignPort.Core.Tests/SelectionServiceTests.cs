// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using System.Text.Json.Nodes;
using SignPort.Contracts;
using SignPort.Core;
using SignPort.Cryptography;
using SignPort.Security;

namespace SignPort.Core.Tests;

/// <summary>
/// The isolated selection service (ADR-0021, ADR-0022 stage 3) with a synthetic certificate provider, a scripted window and a
/// real trust store in a temporary directory. Nothing touches the maintainer's certificates, no key is opened and no window
/// appears. Every ordering comes from a seam, a barrier or the lock, never from a sleep.
/// </summary>
public sealed class SelectionServiceTests : IDisposable
{
    private const string InstanceA = "01936f3c-0000-7000-8000-0000000000aa";
    private static readonly TrustStoreTiming Fast = new(3, TimeSpan.FromMilliseconds(5));
    private readonly string directory = Path.Combine(Path.GetTempPath(), "signport-selection-" + Guid.NewGuid().ToString("N"));
    private readonly Installation hub = new("a", "kid-a", InstanceA);
    private readonly FixedTime time = new(DateTimeOffset.FromUnixTimeSeconds(Vectors.Now));

    private static readonly SelectableCertificate Leaf = new(
        new string('a', 64), "TITULAR SINTETICO", "EMISSOR SINTETICO", "e-CPF ***.***.789-**", new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc),
        new DateTime(2027, 6, 30, 0, 0, 0, DateTimeKind.Utc), "RSA", [0x30, 0x03, 0x02, 0x01, 0x01], [[0x30, 0x03, 0x02, 0x01, 0x02]]);

    private static readonly byte[] SmallDer = [0x30, 0x03, 0x02, 0x01, 0x02];

    private static readonly string[] IdentifyMembers = ["expiresOn", "keyAlgorithm", "label", "selectionId"];
    private static readonly string[] SigningMembers = ["certificateDerB64", "chainDerB64", "selectionId"];

    private TrustStore Store() => new(directory, Fast);

    public void Dispose()
    {
        hub.Dispose();
        if (Directory.Exists(directory))
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private TrustStore Trusted()
    {
        TrustStore store = Store();
        store.Update(_ => new TrustSnapshot([hub.Record]));
        return store;
    }

    private SelectionCommand Signing() => new(SelectionPurpose.Signing, hub.Issuer, hub.SignSelection(hub.SelectionClaims()));

    private SelectionCommand Identify() => new(SelectionPurpose.Identify, hub.Issuer, null);

    private SelectionService Service(
        TrustStore store, Func<SelectionRequest, string?>? choose = null, IReadOnlyList<SelectableCertificate>? offers = null,
        OperationTurn? turn = null, Action? beforeGate = null, Action<TrustSnapshot>? underLock = null, TimeSpan? turnWait = null) =>
        new(store, new Provider(offers ?? [Leaf]), new Prompt(choose ?? (_ => Leaf.Sha256)), turn ?? Free, new HostLog(Stream.Null), time, beforeGate, underLock, turnWait);

    private static readonly OperationTurn Free = (_, _) => new Nothing();

    private static HashSet<string> Members(string json)
    {
        using JsonDocument document = JsonDocument.Parse(json);
        return [.. document.RootElement.EnumerateObject().Select(p => p.Name)];
    }

    [Fact]
    public void Identification_returns_the_minimal_closed_answer_and_no_certificate_material()
    {
        SelectionOutcome outcome = Service(Trusted()).Select(Identify(), CancellationToken.None);

        Assert.True(outcome.Succeeded, outcome.Code);
        Assert.Equal(IdentifyMembers, Members(outcome.ResultJson!).Order());
        Assert.DoesNotContain("certificateDerB64", outcome.ResultJson!, StringComparison.Ordinal);
        Assert.DoesNotContain("TITULAR", outcome.ResultJson!, StringComparison.Ordinal);
        Assert.DoesNotContain(Leaf.Sha256, outcome.ResultJson!, StringComparison.Ordinal);
        using JsonDocument parsed = JsonDocument.Parse(outcome.ResultJson!);
        Assert.Equal("2027-06-30", parsed.RootElement.GetProperty("expiresOn").GetString());
        Assert.Equal("e-CPF ***.***.789-**", parsed.RootElement.GetProperty("label").GetString());
    }

    [Fact]
    public void A_signing_selection_returns_only_the_leaf_and_the_intermediates()
    {
        SelectionOutcome outcome = Service(Trusted()).Select(Signing(), CancellationToken.None);

        Assert.True(outcome.Succeeded, outcome.Code);
        Assert.Equal(SigningMembers, Members(outcome.ResultJson!).Order());
        using JsonDocument parsed = JsonDocument.Parse(outcome.ResultJson!);
        Assert.Equal(Convert.ToBase64String(Leaf.Der), parsed.RootElement.GetProperty("certificateDerB64").GetString());
        Assert.Single(parsed.RootElement.GetProperty("chainDerB64").EnumerateArray());
        Assert.DoesNotContain("label", outcome.ResultJson!, StringComparison.Ordinal);
        Assert.DoesNotContain("TITULAR", outcome.ResultJson!, StringComparison.Ordinal);
    }

    [Fact]
    public void A_signing_selection_without_an_authorization_or_with_a_wrong_one_discloses_nothing()
    {
        TrustStore store = Trusted();

        Assert.Equal("INVALID_MESSAGE", Service(store).Select(new SelectionCommand(SelectionPurpose.Signing, hub.Issuer, null), CancellationToken.None).Code);
        // A signing authorization is not a selection authorization.
        string signing = hub.Sign(hub.Claims(new string('b', 64)));
        SelectionOutcome refused = Service(store).Select(new SelectionCommand(SelectionPurpose.Signing, hub.Issuer, signing), CancellationToken.None);
        Assert.Equal("AUTHORIZATION_INVALID", refused.Code);
        Assert.Null(refused.ResultJson);
    }

    [Fact]
    public void An_origin_without_a_trust_record_and_a_store_in_the_old_format_are_refused_before_any_window()
    {
        int windows = 0;
        TrustStore store = Trusted();
        SelectionService service = Service(store, choose: _ => { windows++; return Leaf.Sha256; });

        Assert.Equal("INSTANCE_UNTRUSTED", service.Select(new SelectionCommand(SelectionPurpose.Identify, "https://other.example.invalid", null), CancellationToken.None).Code);
        Assert.Equal(0, windows);
        string legacy = Path.Combine(Path.GetTempPath(), "signport-selection-legacy-" + Guid.NewGuid().ToString("N"));
        try
        {
            // Written over a real store, so that the files keep its owner and access list.
            new TrustStore(legacy).Update(current => current);
            File.WriteAllBytes(Path.Combine(legacy, "trust.json"), FormatOneOf(store));
            File.Delete(Path.Combine(legacy, "trust.anchor"));
            var old = new SelectionService(new TrustStore(legacy, Fast), new Provider([Leaf]), new Prompt(_ => { windows++; return Leaf.Sha256; }), Free, new HostLog(Stream.Null), time);
            Assert.Equal("INSTANCE_UNTRUSTED", old.Select(Identify(), CancellationToken.None).Code);
            Assert.Equal(0, windows);
        }
        finally
        {
            Directory.Delete(legacy, recursive: true);
        }
    }

    private byte[] FormatOneOf(TrustStore store)
    {
        JsonNode root = JsonNode.Parse(File.ReadAllBytes(Path.Combine(directory, "trust.json")))!;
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

        _ = store;
        return System.Text.Encoding.UTF8.GetBytes(root.ToJsonString());
    }

    [Fact]
    public void With_nothing_eligible_no_window_opens()
    {
        int windows = 0;

        SelectionOutcome outcome = Service(Trusted(), choose: _ => { windows++; return null; }, offers: []).Select(Identify(), CancellationToken.None);

        Assert.Equal("CERT_NOT_FOUND", outcome.Code);
        Assert.Equal(0, windows);
    }

    [Fact]
    public void Cancel_and_close_are_a_refusal_and_a_disconnection_is_another()
    {
        TrustStore store = Trusted();
        using var disconnect = new CancellationTokenSource();

        Assert.Equal("CONSENT_DECLINED", Service(store, choose: _ => null).Select(Identify(), CancellationToken.None).Code);
        SelectionOutcome gone = Service(store, choose: _ => { disconnect.Cancel(); return null; }).Select(Identify(), disconnect.Token);
        Assert.Equal("NATIVE_DISCONNECTED", gone.Code);
        Assert.Null(gone.ResultJson);
        using var already = new CancellationTokenSource();
        already.Cancel();
        Assert.Equal("NATIVE_DISCONNECTED", Service(store).Select(Identify(), already.Token).Code);
    }

    [Fact]
    public void A_window_that_fails_or_answers_with_something_never_offered_discloses_nothing()
    {
        TrustStore store = Trusted();

        SelectionOutcome thrown = Service(store, choose: _ => throw new InvalidOperationException("window")).Select(Signing(), CancellationToken.None);
        SelectionOutcome stranger = Service(store, choose: _ => new string('f', 64)).Select(Signing(), CancellationToken.None);

        Assert.Equal(("INTERNAL_ERROR", null), (thrown.Code, thrown.ResultJson));
        Assert.Equal(("INTERNAL_ERROR", null), (stranger.Code, stranger.ResultJson));
    }

    [Fact]
    public void A_provider_that_fails_offers_nothing_and_discloses_nothing()
    {
        var service = new SelectionService(Trusted(), new ThrowingProvider(), new Prompt(_ => Leaf.Sha256), Free, new HostLog(Stream.Null), time);

        Assert.Equal("INTERNAL_ERROR", service.Select(Identify(), CancellationToken.None).Code);
    }

    [Fact]
    public void A_removal_before_the_gate_prevents_the_disclosure()
    {
        TrustStore store = Trusted();

        SelectionOutcome outcome = Service(store, beforeGate: () => store.Update(_ => TrustSnapshot.Empty)).Select(Signing(), CancellationToken.None);

        Assert.Equal("INSTANCE_UNTRUSTED", outcome.Code);
        Assert.Null(outcome.ResultJson);
    }

    [Fact]
    public void A_removal_followed_by_re_enrollment_cannot_revive_the_selection()
    {
        TrustStore store = Trusted();
        string pinBefore = store.Load().Instances.Single().PinIdOf("kid-a")!;

        SelectionOutcome outcome = Service(store, beforeGate: () =>
        {
            store.Update(_ => TrustSnapshot.Empty);
            store.Update(_ => new TrustSnapshot([hub.Record]));
        }).Select(Signing(), CancellationToken.None);

        Assert.NotEqual(pinBefore, store.Load().Instances.Single().PinIdOf("kid-a"));
        Assert.Equal("INSTANCE_UNTRUSTED", outcome.Code);
        Assert.Null(outcome.ResultJson);
    }

    [Fact]
    public void An_unrelated_change_of_the_store_does_not_stop_the_selection()
    {
        TrustStore store = Trusted();
        using var other = new Installation("b", "kid-b", "01936f3c-0000-7000-8000-0000000000bb");

        SelectionOutcome outcome = Service(store, beforeGate: () => store.Update(current => new TrustSnapshot([.. current.Instances, other.Record]))).Select(Identify(), CancellationToken.None);

        Assert.True(outcome.Succeeded, outcome.Code);
    }

    [Fact]
    public void An_inconsistent_store_at_the_gate_discloses_nothing_and_recovers_nothing()
    {
        TrustStore store = Trusted();
        string anchor = Path.Combine(directory, "trust.anchor");
        byte[] before = File.ReadAllBytes(Path.Combine(directory, "trust.json"));

        SelectionOutcome outcome = Service(store, beforeGate: () => File.Delete(anchor)).Select(Identify(), CancellationToken.None);

        Assert.Equal("INTERNAL_ERROR", outcome.Code);
        Assert.Null(outcome.ResultJson);
        Assert.False(File.Exists(anchor), "the service must not recreate the anchor");
        Assert.Equal(before, File.ReadAllBytes(Path.Combine(directory, "trust.json")));
    }

    [Fact]
    public void An_authorization_that_is_over_at_the_gate_is_refused_strictly()
    {
        TrustStore store = Trusted();

        SelectionOutcome outcome = Service(store, beforeGate: () => time.Set(Vectors.Now + 90)).Select(Signing(), CancellationToken.None);

        Assert.Equal("AUTHORIZATION_EXPIRED", outcome.Code);
        Assert.Null(outcome.ResultJson);
        // One second before exp the same flow discloses.
        time.Set(Vectors.Now);
        Assert.True(Service(store, beforeGate: () => time.Set(Vectors.Now + 89)).Select(Signing(), CancellationToken.None).Succeeded);
    }

    [Fact]
    public void A_choice_after_the_time_of_the_window_is_not_a_choice()
    {
        TrustStore store = Trusted();

        SelectionOutcome late = Service(store, choose: _ => { time.Set(Vectors.Now + 121); return Leaf.Sha256; }).Select(Identify(), CancellationToken.None);
        time.Set(Vectors.Now);
        SelectionOutcome inTime = Service(store, choose: _ => { time.Set(Vectors.Now + 120); return Leaf.Sha256; }).Select(Identify(), CancellationToken.None);

        Assert.Equal(("CONSENT_DECLINED", null), (late.Code, late.ResultJson));
        Assert.True(inTime.Succeeded, inTime.Code);
    }

    [Fact]
    public void The_window_time_is_measured_after_the_turn_and_the_enumeration_and_never_passes_exp()
    {
        TrustStore store = Trusted();
        TimeSpan? seen = null;
        OperationTurn slow = (_, _) => { time.Set(Vectors.Now + 50); return new Nothing(); };

        _ = Service(store, turn: slow, choose: request => { seen = request.Lifetime; return null; }).Select(Signing(), CancellationToken.None);
        Assert.Equal(TimeSpan.FromSeconds(40), seen);
        time.Set(Vectors.Now);
        OperationTurn over = (_, _) => { time.Set(Vectors.Now + 90); return new Nothing(); };
        SelectionOutcome expired = Service(store, turn: over, choose: _ => Leaf.Sha256).Select(Signing(), CancellationToken.None);
        Assert.Equal(("AUTHORIZATION_EXPIRED", null), (expired.Code, expired.ResultJson));
    }

    [Fact]
    public void A_connection_that_ends_between_the_window_and_the_gate_discloses_nothing()
    {
        TrustStore store = Trusted();
        using var disconnect = new CancellationTokenSource();

        SelectionOutcome outcome = Service(store, beforeGate: disconnect.Cancel).Select(Identify(), disconnect.Token);

        Assert.Equal(("NATIVE_DISCONNECTED", null), (outcome.Code, outcome.ResultJson));
    }

    [Fact]
    public void The_record_binding_requires_the_same_store_even_with_the_same_pins()
    {
        TrustStore store = Trusted();
        TrustSnapshot snapshot = store.Load();
        TrustRecordBinding binding = TrustRecordBinding.Of(snapshot, snapshot.Instances.Single())!;

        Assert.True(binding.Holds(snapshot));
        Assert.False(binding.Holds(snapshot with { StoreId = "01936f3c-0000-7000-8000-00000000f0f0" }));
        Assert.False(binding.Holds(snapshot with { Legacy = true }));
        Assert.False(binding.Holds(TrustSnapshot.Empty));
    }

    [Fact]
    public void The_window_lifetime_is_bounded_by_the_authorization_and_by_120_seconds()
    {
        TrustStore store = Trusted();
        TimeSpan? seen = null;

        _ = Service(store, choose: request => { seen = request.Lifetime; return null; }).Select(Signing(), CancellationToken.None);
        Assert.Equal(TimeSpan.FromSeconds(90), seen);
        _ = Service(store, choose: request => { seen = request.Lifetime; return null; }).Select(Identify(), CancellationToken.None);
        Assert.Equal(TimeSpan.FromSeconds(120), seen);
    }

    [Fact]
    public void No_trust_lock_is_held_during_the_window_and_none_after_the_answer()
    {
        TrustStore store = Trusted();
        SelectionOutcome outcome = Service(store, choose: _ =>
        {
            // A writer takes the lock while the window is open: it would fail (or wait) if the service held it.
            store.Update(current => current);
            return Leaf.Sha256;
        }).Select(Identify(), CancellationToken.None);

        store.Update(current => current);

        Assert.True(outcome.Succeeded, outcome.Code);
    }

    [Fact]
    public void The_gate_runs_under_the_lock_and_the_answer_is_built_after_it_is_released()
    {
        TrustStore store = Trusted();
        bool locked = false;

        SelectionOutcome outcome = Service(store, underLock: _ =>
        {
            var competitor = new TrustStore(directory, new TrustStoreTiming(1, TimeSpan.FromMilliseconds(1)));
            locked = Assert.ThrowsAny<IOException>(() => competitor.Update(current => current)) is not null;
        }).Select(Identify(), CancellationToken.None);

        Assert.True(locked, "a writer could take the lock while the gate decided");
        Assert.True(outcome.Succeeded, outcome.Code);
        store.Update(current => current);
    }

    [Fact]
    public async Task One_window_at_a_time_the_second_request_waits_a_bounded_time_and_is_refused_without_a_window()
    {
        TrustStore store = Trusted();
        string name = @"Local\SignPort.Test." + Guid.NewGuid().ToString("N");
        OperationTurn shared = SigningTurn.Named(name);
        using var inside = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        int secondWindows = 0;
        Task<SelectionOutcome> first = Task.Run(() => Service(store, turn: shared, choose: _ =>
        {
            inside.Set();
            release.Wait(TimeSpan.FromSeconds(30));
            return Leaf.Sha256;
        }).Select(Identify(), CancellationToken.None), TestContext.Current.CancellationToken);
        inside.Wait(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        SelectionOutcome second = await Task.Run(() => Service(store, turn: shared, turnWait: TimeSpan.FromMilliseconds(200), choose: _ => { secondWindows++; return Leaf.Sha256; })
            .Select(Identify(), CancellationToken.None), TestContext.Current.CancellationToken);
        release.Set();
        SelectionOutcome done = await first;

        Assert.Equal(("INTERNAL_ERROR", null), (second.Code, second.ResultJson));
        Assert.Equal(0, secondWindows);
        Assert.True(done.Succeeded, done.Code);
    }

    [Fact]
    public void The_service_asks_for_no_pin_opens_no_key_and_signs_nothing()
    {
        // The provider interface returns public data only: there is no key, signer or consent type in this service's reach.
        string source = File.ReadAllText(Path.Combine(TestData.RepositoryRoot, "apps", "desktop", "src", "SignPort.Core", "Selection.cs"));
        foreach (string forbidden in new[] { "ISigningKey", "SignHash", "Pkcs11", "IConsentPrompt", "IAuthorizationConsumer", "Pin(" })
        {
            Assert.DoesNotContain(forbidden, source, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void An_identification_never_carries_the_certificate_and_a_signing_selection_never_carries_a_label()
    {
        TrustStore store = Trusted();

        string identify = Service(store).Select(Identify(), CancellationToken.None).ResultJson!;
        string signing = Service(store).Select(Signing(), CancellationToken.None).ResultJson!;

        Assert.False(Members(identify).Overlaps(Members(signing).Where(m => m != "selectionId")));
    }

    [Fact]
    public void The_window_duration_follows_the_monotonic_clock_and_not_the_wall_clock()
    {
        TrustStore store = Trusted();

        // The wall clock does not move at all, but 130 seconds pass: the choice is late.
        SelectionOutcome late = Service(store, choose: _ => { time.Pass(TimeSpan.FromSeconds(130)); return Leaf.Sha256; }).Select(Identify(), CancellationToken.None);
        // The wall clock is stepped back by an hour while 10 seconds pass: the choice is in time.
        SelectionOutcome stepped = Service(store, choose: _ => { time.Set(Vectors.Now - 3600); time.Pass(TimeSpan.FromSeconds(10)); return Leaf.Sha256; }).Select(Identify(), CancellationToken.None);

        Assert.Equal(("CONSENT_DECLINED", null), (late.Code, late.ResultJson));
        Assert.True(stepped.Succeeded, stepped.Code);
    }

    [Fact]
    public void The_authorization_expiry_stays_absolute_on_the_wall_clock_whatever_the_monotonic_clock_says()
    {
        TrustStore store = Trusted();

        // Only the monotonic clock moves (the window is not over, 20 of 90 seconds): the strict wall-clock expiry is not reached.
        SelectionOutcome open = Service(store, beforeGate: () => time.Pass(TimeSpan.FromSeconds(20))).Select(Signing(), CancellationToken.None);
        time.Set(Vectors.Now);
        // The wall clock reaches exp at the gate: refused, however little monotonic time passed.
        SelectionOutcome over = Service(store, beforeGate: () => time.Set(Vectors.Now + 90)).Select(Signing(), CancellationToken.None);

        Assert.True(open.Succeeded, open.Code);
        Assert.Equal(("AUTHORIZATION_EXPIRED", null), (over.Code, over.ResultJson));
    }

    [Fact]
    public void A_connection_that_ends_while_the_gate_holds_the_lock_discloses_nothing()
    {
        TrustStore store = Trusted();
        using var disconnect = new CancellationTokenSource();

        // The cancellation arrives inside the critical section, after the gate's early check: the check under the lock decides.
        SelectionOutcome outcome = Service(store, underLock: _ => disconnect.Cancel()).Select(Signing(), disconnect.Token);

        Assert.Equal(("NATIVE_DISCONNECTED", null), (outcome.Code, outcome.ResultJson));
    }

    [Fact]
    public void A_certificate_over_the_size_limits_of_the_result_schema_is_never_offered_nor_written()
    {
        SelectableCertificate bigLeaf = Leaf with { Sha256 = new string('b', 64), Der = Sequence(SelectionLimits.MaxDerBytes + 1) };
        SelectableCertificate bigChain = Leaf with { Sha256 = new string('c', 64), Intermediates = [Sequence(SelectionLimits.MaxDerBytes + 1)] };
        SelectableCertificate longChain = Leaf with { Sha256 = new string('d', 64), Intermediates = [.. Enumerable.Repeat(SmallDer, SelectionLimits.MaxIntermediates + 1)] };
        SelectableCertificate atLimit = Leaf with { Sha256 = new string('e', 64), Der = Sequence(SelectionLimits.MaxDerBytes) };
        int windows = 0;
        TrustStore store = Trusted();

        SelectionOutcome none = Service(store, choose: _ => { windows++; return Leaf.Sha256; }, offers: [bigLeaf, bigChain, longChain]).Select(Signing(), CancellationToken.None);
        IReadOnlyList<SelectionOffer>? shown = null;
        SelectionOutcome within = Service(store, choose: request => { shown = request.Offers; return atLimit.Sha256; }, offers: [bigLeaf, atLimit]).Select(Signing(), CancellationToken.None);

        Assert.Equal(("CERT_NOT_FOUND", null), (none.Code, none.ResultJson));
        Assert.Equal(0, windows);
        Assert.True(within.Succeeded, within.Code);
        Assert.Equal(atLimit.Sha256, Assert.Single(shown!).Sha256);
        Assert.Throws<ArgumentException>(() => SelectionResults.Signing(Guid.NewGuid(), bigLeaf));
        Assert.Throws<ArgumentException>(() => SelectionResults.Signing(Guid.NewGuid(), bigChain));
        Assert.Throws<ArgumentException>(() => SelectionResults.Signing(Guid.NewGuid(), longChain));
        // The shape of the schema's DerBase64: a SEQUENCE of at least 5 bytes.
        Assert.Throws<ArgumentException>(() => SelectionResults.Signing(Guid.NewGuid(), Leaf with { Der = [0x31, 0x03, 0x02, 0x01, 0x01] }));
        Assert.Throws<ArgumentException>(() => SelectionResults.Signing(Guid.NewGuid(), Leaf with { Der = [0x30, 0x02, 0x05, 0x00] }));
        // The largest result is still within the closed schema: 16384 base64 characters for the leaf.
        Assert.Equal(16384, Convert.ToBase64String(atLimit.Der).Length);
    }

    [Fact]
    public void The_largest_result_still_fits_the_frame_and_the_schema_limits()
    {
        SelectableCertificate largest = Leaf with { Der = Sequence(SelectionLimits.MaxDerBytes), Intermediates = [.. Enumerable.Range(0, SelectionLimits.MaxIntermediates).Select(_ => Sequence(SelectionLimits.MaxDerBytes))] };

        string json = SelectionResults.Signing(Guid.NewGuid(), largest);

        using JsonDocument parsed = JsonDocument.Parse(json);
        Assert.True(parsed.RootElement.GetProperty("certificateDerB64").GetString()!.Length <= 16384);
        Assert.All(parsed.RootElement.GetProperty("chainDerB64").EnumerateArray(), item => Assert.True(item.GetString()!.Length <= 16384 && item.GetString()!.StartsWith('M')));
        Assert.True(System.Text.Encoding.UTF8.GetByteCount(json) + 1024 < Protocol.MaxMessageBytes, "the envelope must still fit the frame limit");
    }

    private static byte[] Sequence(int length)
    {
        byte[] der = new byte[length];
        der[0] = 0x30;
        return der;
    }

    [Fact]
    public void The_window_is_told_the_issuer_and_the_offers_are_distinct_for_otherwise_similar_certificates()
    {
        SelectableCertificate twin = Leaf with { Sha256 = new string('9', 64) };
        IReadOnlyList<SelectionOffer>? shown = null;

        _ = Service(Trusted(), choose: request => { shown = request.Offers; return null; }, offers: [Leaf, twin]).Select(Identify(), CancellationToken.None);

        Assert.Equal(2, shown!.Count);
        Assert.All(shown!, offer => Assert.Equal("EMISSOR SINTETICO", offer.Issuer));
        Assert.NotEqual(SelectionText.Offer(shown[0]), SelectionText.Offer(shown[1]));
    }

    private sealed class Provider(IReadOnlyList<SelectableCertificate> offers) : ISelectionProvider
    {
        public IReadOnlyList<SelectableCertificate> Eligible() => offers;
    }

    private sealed class ThrowingProvider : ISelectionProvider
    {
        public IReadOnlyList<SelectableCertificate> Eligible() => throw new InvalidOperationException("provider");
    }

    private sealed class Prompt(Func<SelectionRequest, string?> choose) : ISelectionPrompt
    {
        public string? Choose(SelectionRequest request, CancellationToken cancel) => choose(request);
    }

    private sealed class Nothing : IDisposable
    {
        public void Dispose()
        {
        }
    }

    /// <summary>
    /// A wall clock and a monotonic clock that move only when a test says so. <c>Set</c> moves the wall clock and, when it goes
    /// forward, the monotonic one by the same amount; <c>Pass</c> moves only the monotonic one (the wall clock did not change).
    /// </summary>
    private sealed class FixedTime(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset now = start;
        private long milliseconds;

        public override long TimestampFrequency => 1000;

        public void Set(long unix)
        {
            long delta = unix - now.ToUnixTimeSeconds();
            if (delta > 0)
            {
                milliseconds += delta * 1000;
            }

            now = DateTimeOffset.FromUnixTimeSeconds(unix);
        }

        public void Pass(TimeSpan elapsed) => milliseconds += (long)elapsed.TotalMilliseconds;

        public override long GetTimestamp() => milliseconds;

        public override DateTimeOffset GetUtcNow() => now;
    }
}
