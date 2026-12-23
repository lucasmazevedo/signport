// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.Json;
using SignPort.Contracts;
using SignPort.Cryptography;
using SignPort.Security;

namespace SignPort.Core.Tests;

/// <summary>
/// selectCertificate through the real dispatcher (ADR-0021, ADR-0022): the real service, the real trust store in a temporary
/// directory, the real typed verifier and the real gate, with a synthetic provider and a scripted window. No certificate of the
/// machine is enumerated, no key is opened, no PIN is asked, nothing is signed and no window appears. Orderings come from seams,
/// events and the lock, never from a sleep.
/// </summary>
public sealed class SelectionDispatcherTests : IDisposable
{
    private const string InstanceA = "01936f3c-0000-7000-8000-0000000000aa";
    private static readonly HostIdentity Identity = new("0.1.0-dev", "windows-x64");
    private static readonly TrustStoreTiming Fast = new(3, TimeSpan.FromMilliseconds(5));
    private static readonly string[] IdentifyMembers = ["expiresOn", "keyAlgorithm", "label", "selectionId"];
    private static readonly string[] SigningMembers = ["certificateDerB64", "chainDerB64", "selectionId"];
    private static readonly string[] IssuerRefusals = ["INSTANCE_UNTRUSTED", "AUTHORIZATION_INVALID", "ORIGIN_DENIED"];
    private static readonly byte[] SmallDer = [0x30, 0x03, 0x02, 0x01, 0x02];
    private readonly string directory = Path.Combine(Path.GetTempPath(), "signport-selection-dispatcher-" + Guid.NewGuid().ToString("N"));
    private readonly Installation hub = new("a", "kid-a", InstanceA);
    private readonly Clock clock = new(DateTimeOffset.FromUnixTimeSeconds(Vectors.Now));
    private readonly CountingSigner signer = new();
    private int windows;

    private static readonly SelectableCertificate Leaf = new(
        new string('a', 64), "TITULAR SINTETICO", "EMISSOR SINTETICO", "e-CPF ***.***.789-**", new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc),
        new DateTime(2027, 6, 30, 0, 0, 0, DateTimeKind.Utc), "RSA", [0x30, 0x03, 0x02, 0x01, 0x01], [SmallDer]);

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
        var store = new TrustStore(directory, Fast);
        store.Update(_ => new TrustSnapshot([hub.Record]));
        return store;
    }

    private SelectionService Service(
        TrustStore store, Func<SelectionRequest, string?>? choose = null, ISelectionProvider? provider = null, OperationTurn? turn = null,
        Action? beforeGate = null, Action<TrustSnapshot>? underLock = null, TimeSpan? turnWait = null) =>
        new(
            store,
            provider ?? new Provider([Leaf]),
            new Prompt(request =>
            {
                windows++;
                return (choose ?? (_ => Leaf.Sha256))(request);
            }),
            turn ?? Free,
            new HostLog(Stream.Null),
            clock,
            beforeGate,
            underLock,
            turnWait);

    private Dispatcher Host(TrustStore store, SelectionService? service, bool withTrust = true) =>
        new(Identity, new HostLog(Stream.Null), signer: signer, trust: withTrust ? new TrustActions(store, new Declining(), new HostLog(Stream.Null)) : null, selection: service);

    private static readonly OperationTurn Free = (_, _) => new Nothing();

    private string IdentifyPayload(string? origin = null) => $$"""{"origin":"{{origin ?? hub.Issuer}}","purpose":"identify"}""";

    private string SigningPayload(string? token = null, string? origin = null) =>
        $$"""{"origin":"{{origin ?? hub.Issuer}}","purpose":"select-signing-certificate","authorization":"{{token ?? hub.SignSelection(hub.SelectionClaims())}}"}""";

    private static JsonDocument Ask(Dispatcher dispatcher, string payload, string protocol = "2", CancellationToken cancel = default) =>
        JsonDocument.Parse(dispatcher.Handle(Encoding.UTF8.GetBytes(TestData.Request("selectCertificate", payload, protocol)), cancel));

    private static string Code(JsonDocument response) => response.RootElement.GetProperty("error").GetProperty("code").GetString()!;

    private static string[] Members(JsonDocument response) =>
        [.. response.RootElement.GetProperty("result").EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal)];

    private static bool Success(JsonDocument response) => response.RootElement.GetProperty("success").GetBoolean();

    // ---- negotiation and capability --------------------------------------------------------------------------------

    [Fact]
    public void The_action_is_listed_in_protocol_2_only_by_a_host_that_serves_it()
    {
        TrustStore store = Trusted();
        Dispatcher serving = Host(store, Service(store));
        Dispatcher without = Host(store, null);

        static string[] Capabilities(Dispatcher dispatcher)
        {
            using JsonDocument response = JsonDocument.Parse(dispatcher.Handle(Encoding.UTF8.GetBytes(TestData.Request("getCapabilities", protocol: "2"))));
            return [.. response.RootElement.GetProperty("result").GetProperty("capabilities").EnumerateArray().Select(e => e.GetString()!)];
        }

        Assert.Contains("selectCertificate", Capabilities(serving));
        Assert.DoesNotContain("selectCertificate", Capabilities(without));
        Assert.Contains("getTrustStatus", Capabilities(serving));
    }

    [Fact]
    public void Protocol_1_is_unchanged_and_never_lists_or_serves_the_action()
    {
        TrustStore store = Trusted();
        Dispatcher serving = Host(store, Service(store));
        Dispatcher without = Host(store, null);

        foreach (string request in new[] { TestData.Request("getVersion"), TestData.Request("getCapabilities"), TestData.Request("signBatch") })
        {
            // Same bytes whether or not the service is composed, except that both list protocol 2 (they have the trust actions).
            Assert.Equal(without.Handle(Encoding.UTF8.GetBytes(request)), serving.Handle(Encoding.UTF8.GetBytes(request)));
        }

        using JsonDocument version = JsonDocument.Parse(serving.Handle(Encoding.UTF8.GetBytes(TestData.Request("getVersion"))));
        Assert.DoesNotContain("selectCertificate", version.RootElement.GetProperty("result").GetProperty("capabilities").EnumerateArray().Select(e => e.GetString()));
        using JsonDocument refused = Ask(serving, IdentifyPayload(), protocol: "1");
        Assert.Equal(("INVALID_MESSAGE", 0), (Code(refused), windows));
    }

    [Fact]
    public void A_host_without_the_service_refuses_the_action_as_unavailable_and_falls_back_to_nothing()
    {
        TrustStore store = Trusted();
        Dispatcher without = Host(store, null);

        using JsonDocument identify = Ask(without, IdentifyPayload());
        using JsonDocument signing = Ask(without, SigningPayload());

        Assert.Equal("DRIVER_UNAVAILABLE", Code(identify));
        Assert.Equal("DRIVER_UNAVAILABLE", Code(signing));
        Assert.Equal((0, 0), (windows, signer.Calls));
        // The inventory actions are not an answer either: this composition has no catalog.
        using JsonDocument listed = JsonDocument.Parse(without.Handle(Encoding.UTF8.GetBytes(TestData.Request("listCertificates", protocol: "2"))));
        Assert.Equal("DRIVER_UNAVAILABLE", Code(listed));
    }

    [Fact]
    public void The_unavailable_answer_of_a_host_without_the_service_matches_its_golden_file()
    {
        TrustStore store = Trusted();
        string actual = string.Concat(
            """{"name":"selectCertificateUnavailable","response":""",
            Encoding.UTF8.GetString(Host(store, null).Handle(Encoding.UTF8.GetBytes(TestData.Request("selectCertificate", IdentifyPayload("https://hub.example.invalid"), protocol: "2")))),
            "}\n");

        Assert.Equal(File.ReadAllText(Path.Combine(TestData.RepositoryRoot, "apps", "desktop", "tests", "golden", "responses.selection.jsonl")), actual);
    }

    [Fact]
    public void A_service_without_the_trust_actions_does_not_create_protocol_2()
    {
        TrustStore store = Trusted();
        Dispatcher onlyService = Host(store, Service(store), withTrust: false);

        using JsonDocument response = Ask(onlyService, IdentifyPayload());

        Assert.Equal("VERSION_UNSUPPORTED", Code(response));
        Assert.Equal(0, windows);
    }

    // ---- closed validation by purpose --------------------------------------------------------------------------------

    [Fact]
    public void Each_purpose_accepts_only_its_closed_shape()
    {
        TrustStore store = Trusted();
        Dispatcher dispatcher = Host(store, Service(store));
        string token = hub.SignSelection(hub.SelectionClaims());
        string[] invalid =
        [
            // identify with an authorization, signing without one, a purpose that is not one of the two, extra members, a wrong origin shape
            $$"""{"origin":"{{hub.Issuer}}","purpose":"identify","authorization":"{{token}}"}""",
            $$"""{"origin":"{{hub.Issuer}}","purpose":"select-signing-certificate"}""",
            $$"""{"origin":"{{hub.Issuer}}","purpose":"list"}""",
            $$"""{"origin":"{{hub.Issuer}}","purpose":"identify","certificateSha256":"{{Leaf.Sha256}}"}""",
            $$"""{"origin":"{{hub.Issuer}}/path","purpose":"identify"}""",
            $$"""{"purpose":"identify"}""",
            $$"""{"origin":"{{hub.Issuer}}","purpose":"select-signing-certificate","authorization":"not a jws"}""",
        ];

        foreach (string payload in invalid)
        {
            using JsonDocument response = Ask(dispatcher, payload);
            Assert.Equal("INVALID_MESSAGE", Code(response));
        }

        Assert.Equal((0, 0), (windows, signer.Calls));
    }

    // ---- results ---------------------------------------------------------------------------------------------------

    [Fact]
    public void Identification_answers_the_closed_minimal_object_and_nothing_that_identifies()
    {
        TrustStore store = Trusted();

        using JsonDocument response = Ask(Host(store, Service(store)), IdentifyPayload());

        Assert.True(Success(response), response.RootElement.GetRawText());
        Assert.Equal(IdentifyMembers, Members(response));
        string raw = response.RootElement.GetRawText();
        foreach (string leaked in new[] { "certificateDerB64", "chainDerB64", "TITULAR", "EMISSOR", Leaf.Sha256, "789", "serial", "subject", "san" })
        {
            Assert.DoesNotContain(leaked, raw.Replace("***.***.789-**", "", StringComparison.Ordinal), StringComparison.OrdinalIgnoreCase);
        }

        Assert.Equal(2, response.RootElement.GetProperty("protocol").GetInt32());
        JsonElement result = response.RootElement.GetProperty("result");
        Assert.Matches(@"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z", result.GetProperty("selectionId").GetString()!);
        Assert.Matches(@"^[0-9]{4}-[0-9]{2}-[0-9]{2}\z", result.GetProperty("expiresOn").GetString()!);
        Assert.Equal("RSA", result.GetProperty("keyAlgorithm").GetString());
        Assert.Equal("e-CPF ***.***.789-**", result.GetProperty("label").GetString());
        Assert.Equal(TestData.RequestId, response.RootElement.GetProperty("requestId").GetString());
    }

    [Fact]
    public void A_signing_selection_answers_only_the_leaf_and_the_intermediates()
    {
        TrustStore store = Trusted();

        using JsonDocument response = Ask(Host(store, Service(store)), SigningPayload());

        Assert.True(Success(response), response.RootElement.GetRawText());
        Assert.Equal(SigningMembers, Members(response));
        JsonElement result = response.RootElement.GetProperty("result");
        Assert.Equal(Convert.ToBase64String(Leaf.Der), result.GetProperty("certificateDerB64").GetString());
        Assert.Equal(Convert.ToBase64String(SmallDer), Assert.Single(result.GetProperty("chainDerB64").EnumerateArray()).GetString());
        Assert.DoesNotContain("label", response.RootElement.GetRawText(), StringComparison.Ordinal);
        Assert.Matches(@"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z", result.GetProperty("selectionId").GetString()!);
        Assert.Equal(TestData.RequestId, response.RootElement.GetProperty("requestId").GetString());
        Assert.Equal(0, signer.Calls);
    }

    // ---- authorization, origin and issuer --------------------------------------------------------------------------

    [Fact]
    public void A_selection_without_a_valid_selection_authorization_discloses_nothing_and_opens_no_window()
    {
        TrustStore store = Trusted();
        Dispatcher dispatcher = Host(store, Service(store));
        string signingAuthorization = hub.Sign(hub.Claims(new string('b', 64)));

        using JsonDocument asSelection = Ask(dispatcher, SigningPayload(token: signingAuthorization));
        using JsonDocument forged = Ask(dispatcher, SigningPayload(token: hub.SignSelection(hub.SelectionClaims())[..^4] + "AAAA"));

        // A signing authorization presented as a selection, and a selection whose signature does not verify.
        Assert.Equal("AUTHORIZATION_INVALID", Code(asSelection));
        Assert.Equal("AUTHORIZATION_INVALID", Code(forged));
        Assert.Equal(0, windows);
    }

    [Fact]
    public void An_expired_authorization_is_refused_before_any_window()
    {
        TrustStore store = Trusted();
        clock.Set(Vectors.Now + 90);

        using JsonDocument response = Ask(Host(store, Service(store)), SigningPayload());

        Assert.Equal("AUTHORIZATION_EXPIRED", Code(response));
        Assert.Equal(0, windows);
    }

    [Fact]
    public void A_divergent_origin_or_issuer_is_refused_before_any_window()
    {
        TrustStore store = Trusted();
        Dispatcher dispatcher = Host(store, Service(store));
        JsonNodeClaims other = new(hub);

        // The sender reports another origin than the one the authorization names.
        using JsonDocument sender = Ask(dispatcher, SigningPayload(origin: "https://console.a.example.invalid"));
        using JsonDocument port = Ask(dispatcher, SigningPayload(origin: hub.Issuer + ":8443"));
        // An authorization that names another origin (and issuer) than the trusted record.
        using JsonDocument issuer = Ask(dispatcher, SigningPayload(token: other.Token("https://elsewhere.example.invalid"), origin: "https://elsewhere.example.invalid"));
        // An identification from an origin that has no record.
        using JsonDocument unknown = Ask(dispatcher, IdentifyPayload("https://elsewhere.example.invalid"));

        Assert.Equal("ORIGIN_DENIED", Code(sender));
        Assert.Equal("ORIGIN_DENIED", Code(port));
        Assert.Contains(Code(issuer), IssuerRefusals);
        Assert.Equal("INSTANCE_UNTRUSTED", Code(unknown));
        Assert.Equal(0, windows);
    }

    private sealed class JsonNodeClaims(Installation installation)
    {
        public string Token(string issuer)
        {
            System.Text.Json.Nodes.JsonNode claims = installation.SelectionClaims();
            claims["iss"] = issuer;
            claims["origin"] = issuer;
            return installation.SignSelection(claims);
        }
    }

    // ---- cancellation, trust changes and the lock --------------------------------------------------------------------

    [Fact]
    public void A_connection_that_ended_before_the_window_opens_none()
    {
        TrustStore store = Trusted();
        using var disconnect = new CancellationTokenSource();
        disconnect.Cancel();

        using JsonDocument response = Ask(Host(store, Service(store)), SigningPayload(), cancel: disconnect.Token);

        Assert.Equal(("NATIVE_DISCONNECTED", 0), (Code(response), windows));
    }

    [Fact]
    public void A_connection_that_ends_while_the_window_is_open_discloses_nothing()
    {
        TrustStore store = Trusted();
        using var disconnect = new CancellationTokenSource();
        SelectionService service = Service(store, choose: _ =>
        {
            disconnect.Cancel();
            return Leaf.Sha256;
        });

        using JsonDocument response = Ask(Host(store, service), SigningPayload(), cancel: disconnect.Token);

        Assert.Equal(("NATIVE_DISCONNECTED", 1), (Code(response), windows));
        Assert.False(Success(response));
    }

    [Fact]
    public void A_connection_that_ends_under_the_gate_lock_discloses_nothing()
    {
        TrustStore store = Trusted();
        using var disconnect = new CancellationTokenSource();

        using JsonDocument response = Ask(Host(store, Service(store, underLock: _ => disconnect.Cancel())), SigningPayload(), cancel: disconnect.Token);

        Assert.Equal("NATIVE_DISCONNECTED", Code(response));
    }

    [Fact]
    public void A_removal_and_a_re_enrollment_during_the_selection_cannot_revive_it()
    {
        TrustStore store = Trusted();
        using JsonDocument removed = Ask(Host(store, Service(store, beforeGate: () => store.Update(_ => TrustSnapshot.Empty))), SigningPayload());
        store.Update(_ => new TrustSnapshot([hub.Record]));
        using JsonDocument reenrolled = Ask(
            Host(store, Service(store, beforeGate: () =>
            {
                store.Update(_ => TrustSnapshot.Empty);
                store.Update(_ => new TrustSnapshot([hub.Record]));
            })),
            SigningPayload());

        Assert.Equal("INSTANCE_UNTRUSTED", Code(removed));
        Assert.Equal("INSTANCE_UNTRUSTED", Code(reenrolled));
    }

    // ---- provider, limits and the turn -----------------------------------------------------------------------------

    [Fact]
    public void An_unavailable_provider_or_an_empty_one_discloses_nothing()
    {
        TrustStore store = Trusted();

        using JsonDocument failing = Ask(Host(store, Service(store, provider: new ThrowingProvider())), SigningPayload());
        using JsonDocument empty = Ask(Host(store, Service(store, provider: new Provider([]))), SigningPayload());

        Assert.Equal("INTERNAL_ERROR", Code(failing));
        Assert.Equal("CERT_NOT_FOUND", Code(empty));
        Assert.Equal(0, windows);
    }

    [Fact]
    public void A_certificate_over_the_schema_limits_is_never_offered_through_the_dispatcher()
    {
        TrustStore store = Trusted();
        byte[] huge = new byte[SelectionLimits.MaxDerBytes + 1];
        huge[0] = 0x30;
        SelectableCertificate bigLeaf = Leaf with { Der = huge };
        SelectableCertificate longChain = Leaf with { Intermediates = [.. Enumerable.Repeat(SmallDer, SelectionLimits.MaxIntermediates + 1)] };

        using JsonDocument response = Ask(Host(store, Service(store, provider: new Provider([bigLeaf, longChain]))), SigningPayload());

        Assert.Equal(("CERT_NOT_FOUND", 0), (Code(response), windows));
    }

    [Fact]
    public void A_chain_that_may_hold_a_root_it_cannot_identify_is_refused_for_signing_but_not_for_identification()
    {
        TrustStore store = Trusted();
        SelectableCertificate indeterminate = Leaf with { ChainDeterminate = false };

        using JsonDocument signing = Ask(Host(store, Service(store, provider: new Provider([indeterminate]))), SigningPayload());
        using JsonDocument identify = Ask(Host(store, Service(store, provider: new Provider([indeterminate]))), IdentifyPayload());

        Assert.Equal("CERT_NOT_FOUND", Code(signing));
        Assert.True(Success(identify), identify.RootElement.GetRawText());
        Assert.Equal(1, windows);
    }

    [Fact]
    public async Task A_busy_native_turn_refuses_the_second_request_and_opens_no_second_window()
    {
        TrustStore store = Trusted();
        using var gate = new SemaphoreSlim(1, 1);
        using var inWindow = new ManualResetEventSlim();
        using var leave = new ManualResetEventSlim();
        OperationTurn turn = (wait, cancel) => gate.Wait(wait, cancel) ? new Release(gate) : null;
        SelectionService first = Service(store, choose: _ =>
        {
            inWindow.Set();
            Assert.True(leave.Wait(TimeSpan.FromSeconds(30)));
            return Leaf.Sha256;
        }, turn: turn);
        SelectionService second = Service(store, turn: turn, turnWait: TimeSpan.FromMilliseconds(50));

        Task<JsonDocument> running = Task.Run(() => Ask(Host(store, first), SigningPayload()));
        Assert.True(inWindow.Wait(TimeSpan.FromSeconds(30)));
        using JsonDocument busy = Ask(Host(store, second), SigningPayload());
        leave.Set();
        using JsonDocument done = await running;

        Assert.Equal("INTERNAL_ERROR", Code(busy));
        Assert.True(Success(done), done.RootElement.GetRawText());
        Assert.Equal(1, windows);
    }

    // ---- what never happens ------------------------------------------------------------------------------------------

    [Fact]
    public void No_purpose_signs_asks_for_a_pin_or_falls_back_to_the_inventory()
    {
        TrustStore store = Trusted();
        Dispatcher dispatcher = Host(store, Service(store));

        using JsonDocument identify = Ask(dispatcher, IdentifyPayload());
        using JsonDocument signing = Ask(dispatcher, SigningPayload());
        using JsonDocument cancelled = Ask(Host(store, Service(store, choose: _ => null)), SigningPayload());

        Assert.True(Success(identify));
        Assert.True(Success(signing));
        Assert.Equal("CONSENT_DECLINED", Code(cancelled));
        Assert.Equal("The selection was not approved.", cancelled.RootElement.GetProperty("error").GetProperty("message").GetString());
        Assert.Equal(0, signer.Calls);
        // The dispatcher has no catalog here: the inventory actions stay unavailable whatever the selection did.
        using JsonDocument inventory = JsonDocument.Parse(dispatcher.Handle(Encoding.UTF8.GetBytes(TestData.Request("listCertificates", protocol: "2"))));
        Assert.Equal("DRIVER_UNAVAILABLE", Code(inventory));
    }

    // ---- helpers -------------------------------------------------------------------------------------------------------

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

    private sealed class Declining : ITrustRemovalPrompt
    {
        public bool Confirm(TrustRemovalRequest request, CancellationToken cancel) => false;
    }

    private sealed class CountingSigner : ISigner
    {
        private int calls;

        public int Calls => Volatile.Read(ref calls);

        public SigningResult Execute(string requestId, SignHashCommand command, CancellationToken cancel)
        {
            Interlocked.Increment(ref calls);
            throw new InvalidOperationException("no signature may be requested by a selection");
        }
    }

    private sealed class Nothing : IDisposable
    {
        public void Dispose()
        {
        }
    }

    private sealed class Release(SemaphoreSlim gate) : IDisposable
    {
        public void Dispose() => gate.Release();
    }

    private sealed class Clock(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset now = start;

        public void Set(long unix) => now = DateTimeOffset.FromUnixTimeSeconds(unix);

        public override DateTimeOffset GetUtcNow() => now;
    }
}
