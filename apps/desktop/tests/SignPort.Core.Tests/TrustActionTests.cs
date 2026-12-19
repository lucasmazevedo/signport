// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core.Tests;

/// <summary>Plan P3 §6.2: trust status and confirmed removal of one installation, enforced by the host.</summary>
public sealed class TrustActionTests : IDisposable
{
    private const string InstanceA = "01936f3c-0000-7000-8000-0000000000aa";
    private const string InstanceB = "01936f3c-0000-7000-8000-0000000000bb";
    private readonly string directory = Path.Combine(Path.GetTempPath(), "signport-trust-actions-" + Guid.NewGuid().ToString("N"));
    private readonly Installation a = new("a", "kid-a", InstanceA);
    private readonly Installation b = new("b", "kid-b", InstanceB);
    private readonly MemoryStream log = new();

    private string StorePath => Path.Combine(directory, "trust.json");

    private TrustStore Store => new(directory);

    public void Dispose()
    {
        a.Dispose();
        b.Dispose();
        log.Dispose();
        if (Directory.Exists(directory))
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private TrustActions Actions(ITrustRemovalPrompt prompt) => new(Store, prompt, new HostLog(log));

    private byte[] TrustBoth()
    {
        Store.Update(_ => new TrustSnapshot([a.Record, b.Record]));
        return File.ReadAllBytes(StorePath);
    }

    [Fact]
    public void Status_reports_the_instance_of_a_trusted_issuer_and_nothing_else()
    {
        TrustBoth();
        TrustActions actions = Actions(Prompt.Never);

        Assert.Equal(new TrustStatus(null, InstanceA), actions.Status(a.Issuer));
        Assert.Equal(new TrustStatus(null, InstanceB), actions.Status(b.Issuer));
        Assert.Equal(new TrustStatus(null, null), actions.Status("https://c.example.invalid"));
        // Ordinal equality with the stored issuer: no normalization, no prefix or port tolerance.
        Assert.False(actions.Status(a.Issuer + ":8443").Trusted);
        Assert.False(actions.Status("https://a.example.invalid.").Trusted);
        Assert.False(actions.Status("https://A.example.invalid").Trusted);
    }

    [Fact]
    public void Status_of_a_missing_store_is_not_trusted() =>
        Assert.Equal(new TrustStatus(null, null), Actions(Prompt.Never).Status(a.Issuer));

    [Fact]
    public void Status_of_an_unreadable_store_is_a_failure_never_untrusted()
    {
        TrustBoth();
        File.WriteAllText(StorePath, "{ not json");

        TrustStatus status = Actions(Prompt.Never).Status("https://c.example.invalid");

        Assert.Equal(ErrorCodes.InternalError, status.Code);
        Assert.False(status.Trusted);
    }

    [Fact]
    public void Removal_confirms_the_stored_record_and_removes_exactly_it()
    {
        TrustBoth();
        var prompt = new Prompt(true);

        Assert.Null(Actions(prompt).Remove(a.Issuer, InstanceA, CancellationToken.None));

        TrustedInstance shown = Assert.Single(prompt.Shown);
        Assert.Equal((a.Issuer, InstanceA), (shown.Issuer, shown.InstanceId));
        Assert.Equal([a.Jwk], shown.Keys);
        TrustedInstance left = Assert.Single(Store.Load().Instances);
        Assert.Equal((b.Issuer, InstanceB, b.Jwk), (left.Issuer, left.InstanceId, Assert.Single(left.Keys)));
        Assert.Equal(["trust.anchor", "trust.json", "trust.lock"], Directory.GetFiles(directory).Select(Path.GetFileName).Order());
    }

    [Theory]
    [InlineData("issuer of another record")]
    [InlineData("instance of another record")]
    [InlineData("unknown issuer")]
    [InlineData("unknown instance")]
    public void No_window_opens_unless_one_record_matches_both_issuer_and_instance(string target)
    {
        byte[] before = TrustBoth();
        (string issuer, string instance) = target switch
        {
            "issuer of another record" => (b.Issuer, InstanceA),
            "instance of another record" => (a.Issuer, InstanceB),
            "unknown issuer" => ("https://c.example.invalid", InstanceA),
            _ => (a.Issuer, "01936f3c-0000-7000-8000-0000000000cc"),
        };
        var prompt = new Prompt(true);

        Assert.Equal(ErrorCodes.InstanceUntrusted, Actions(prompt).Remove(issuer, instance, CancellationToken.None));

        Assert.Empty(prompt.Shown);
        Assert.Equal(before, File.ReadAllBytes(StorePath));
    }

    [Fact]
    public void A_declined_window_changes_nothing()
    {
        byte[] before = TrustBoth();

        Assert.Equal(ErrorCodes.ConsentDeclined, Actions(new Prompt(false)).Remove(a.Issuer, InstanceA, CancellationToken.None));

        Assert.Equal(before, File.ReadAllBytes(StorePath));
    }

    [Fact]
    public void A_disconnection_before_the_window_shows_nothing_and_changes_nothing()
    {
        byte[] before = TrustBoth();
        var prompt = new Prompt(true);

        Assert.Equal(ErrorCodes.NativeDisconnected, Actions(prompt).Remove(a.Issuer, InstanceA, new CancellationToken(canceled: true)));

        Assert.Empty(prompt.Shown);
        Assert.Equal(before, File.ReadAllBytes(StorePath));
    }

    [Fact]
    public void A_disconnection_while_the_window_is_open_changes_nothing_even_if_confirmed()
    {
        byte[] before = TrustBoth();
        using var disconnect = new CancellationTokenSource();
        var prompt = new Prompt(true, _ => disconnect.Cancel());

        Assert.Equal(ErrorCodes.NativeDisconnected, Actions(prompt).Remove(a.Issuer, InstanceA, disconnect.Token));

        Assert.Equal(before, File.ReadAllBytes(StorePath));
    }

    [Fact]
    public void Every_removal_needs_its_own_confirmation_and_a_repeat_changes_nothing()
    {
        TrustBoth();
        var prompt = new Prompt(true);
        TrustActions actions = Actions(prompt);
        Assert.Null(actions.Remove(a.Issuer, InstanceA, CancellationToken.None));
        byte[] after = File.ReadAllBytes(StorePath);

        Assert.Equal(ErrorCodes.InstanceUntrusted, actions.Remove(a.Issuer, InstanceA, CancellationToken.None));

        Assert.Single(prompt.Shown);
        Assert.Equal(after, File.ReadAllBytes(StorePath));
    }

    /// <summary>No lock is held while the window is open: another writer gets through, and the change is detected.</summary>
    [Theory]
    [InlineData("key added")]
    [InlineData("key replaced")]
    [InlineData("same key id, other coordinates")]
    [InlineData("record removed")]
    [InlineData("record replaced by another issuer")]
    public void A_record_changed_while_the_window_was_open_is_left_as_it_is(string change)
    {
        TrustBoth();
        using var other = new Installation("a2", "kid-a2", InstanceA, a.Issuer);
        using var stranger = new Installation("z", "kid-z", InstanceA);
        byte[]? changed = null;
        var prompt = new Prompt(true, _ =>
        {
            Store.Update(snapshot =>
            {
                TrustedInstance[] rest = [.. snapshot.Instances.Where(i => i.InstanceId != InstanceA)];
                return change switch
                {
                    "key added" => new TrustSnapshot([.. rest, a.Record with { Keys = [a.Jwk, other.Jwk] }]),
                    "key replaced" => new TrustSnapshot([.. rest, other.Record]),
                    "same key id, other coordinates" => new TrustSnapshot([.. rest, a.Record with { Keys = [other.Jwk with { Kid = a.Jwk.Kid }] }]),
                    "record removed" => new TrustSnapshot(rest),
                    _ => new TrustSnapshot([.. rest, stranger.Record]),
                };
            });
            // The store as the other writer left it, while the window is still open.
            changed = File.ReadAllBytes(StorePath);
        });
        TrustActions actions = Actions(prompt);

        Assert.Equal(ErrorCodes.InstanceUntrusted, actions.Remove(a.Issuer, InstanceA, CancellationToken.None));

        Assert.NotNull(changed);
        Assert.Equal(changed, File.ReadAllBytes(StorePath));
        TrustedInstance[] now = [.. Store.Load().Instances];
        Assert.Contains(now, i => i.InstanceId == InstanceB);
        Assert.Equal(change == "record removed" ? 1 : 2, now.Length);
    }

    /// <summary>A format 1 record has no pins: the key material itself is compared, so a key id given other coordinates is another record.</summary>
    [Fact]
    public void In_a_format_1_store_a_key_id_given_other_coordinates_while_the_window_was_open_is_left_alone()
    {
        TrustBoth();
        TestIdentity.MakeFormatOne(directory);
        using var other = new Installation("a2", "kid-a2", InstanceA, a.Issuer);
        var prompt = new Prompt(true, _ => Store.Update(snapshot => new TrustSnapshot(
        [
            .. snapshot.Instances.Where(i => i.InstanceId != InstanceA),
            a.Record with { Keys = [other.Jwk with { Kid = a.Jwk.Kid }] },
        ])));
        TrustActions actions = Actions(prompt);

        Assert.Equal(ErrorCodes.InstanceUntrusted, actions.Remove(a.Issuer, InstanceA, CancellationToken.None));

        TrustedInstance kept = Store.Load().Instances.Single(i => i.InstanceId == InstanceA);
        Assert.Equal(other.Jwk.X, Assert.Single(kept.Keys).X);
        Assert.True(Store.Load().Legacy);
    }

    /// <summary>The confirmed record is the one with its pins: a removal and re-enrollment while the window is open is another record.</summary>
    [Fact]
    public void A_record_removed_and_enrolled_again_while_the_window_was_open_is_left_alone()
    {
        TrustBoth();
        var prompt = new Prompt(true, _ =>
        {
            Store.Update(snapshot => new TrustSnapshot([.. snapshot.Instances.Where(i => i.InstanceId != InstanceA)]));
            Store.Update(snapshot => new TrustSnapshot([.. snapshot.Instances, a.Record]));
        });
        string confirmed = Store.Load().Instances.Single(i => i.InstanceId == InstanceA).PinIdOf(a.Jwk.Kid)!;
        TrustActions actions = Actions(prompt);

        Assert.Equal(ErrorCodes.InstanceUntrusted, actions.Remove(a.Issuer, InstanceA, CancellationToken.None));

        TrustedInstance kept = Store.Load().Instances.Single(i => i.InstanceId == InstanceA);
        Assert.NotEqual(confirmed, kept.PinIdOf(a.Jwk.Kid));
        Assert.Equal(a.Jwk, Assert.Single(kept.Keys));
    }

    [Fact]
    public void Another_record_changed_while_the_window_was_open_is_kept()
    {
        TrustBoth();
        using var c = new Installation("c", "kid-c", "01936f3c-0000-7000-8000-0000000000cc");
        var prompt = new Prompt(true, _ => Store.Update(snapshot => new TrustSnapshot([.. snapshot.Instances, c.Record])));

        Assert.Null(Actions(prompt).Remove(a.Issuer, InstanceA, CancellationToken.None));

        Assert.Equal([InstanceB, c.InstanceId], Store.Load().Instances.Select(i => i.InstanceId));
    }

    [Fact]
    public void A_store_that_became_unreadable_is_not_overwritten()
    {
        TrustBoth();
        byte[] corrupt = Encoding.UTF8.GetBytes("{\"version\":1,\"instances\":[");
        var prompt = new Prompt(true, _ => File.WriteAllBytes(StorePath, corrupt));

        Assert.Equal(ErrorCodes.InternalError, Actions(prompt).Remove(a.Issuer, InstanceA, CancellationToken.None));

        Assert.Equal(corrupt, File.ReadAllBytes(StorePath));
    }

    [Fact]
    public void An_unreadable_store_opens_no_window()
    {
        TrustBoth();
        File.WriteAllText(StorePath, "[]");
        var prompt = new Prompt(true);

        Assert.Equal(ErrorCodes.InternalError, Actions(prompt).Remove(a.Issuer, InstanceA, CancellationToken.None));

        Assert.Empty(prompt.Shown);
        Assert.Equal("[]", File.ReadAllText(StorePath));
    }

    [Fact]
    public void The_audit_holds_events_and_result_codes_only()
    {
        TrustBoth();
        TrustActions actions = Actions(new Prompt(true));
        actions.Status(a.Issuer);
        actions.Remove(b.Issuer, InstanceA, CancellationToken.None);
        actions.Remove(a.Issuer, InstanceA, CancellationToken.None);

        string text = Encoding.UTF8.GetString(log.ToArray());

        Assert.Equal("ev=1011 outcome=OK\nev=1012 outcome=INSTANCE_UNTRUSTED\nev=1012 outcome=OK\n", text);
    }

    [Fact]
    public void The_window_text_comes_from_the_stored_record_and_differs_from_signing_consent()
    {
        var request = new TrustRemovalRequest(new TrustedInstance(InstanceA, "https://a.example.invalid", [a.Jwk, b.Jwk]));

        Assert.Equal(
            [("Endereço fixado (issuer)", "https://a.example.invalid"), ("Identificador", InstanceA), ("Chaves fixadas", "2")],
            TrustRemovalText.Lines(request).Select(l => (l.Label, l.Value)));
        Assert.NotEqual(ConsentText.Title, TrustRemovalText.Title);
        string all = string.Join("\n", TrustRemovalText.Lines(request).Select(l => l.Value));
        Assert.DoesNotContain(a.Jwk.X, all, StringComparison.Ordinal);
        Assert.DoesNotContain(Es256.Thumbprint(a.Jwk), all, StringComparison.Ordinal);
    }

    private sealed class Prompt(bool answer, Action<TrustRemovalRequest>? during = null) : ITrustRemovalPrompt
    {
        public static Prompt Never { get; } = new(false, _ => Assert.Fail("No window may open."));

        public List<TrustedInstance> Shown { get; } = [];

        public bool Confirm(TrustRemovalRequest request, CancellationToken cancel)
        {
            Shown.Add(request.Installation);
            during?.Invoke(request);
            return answer;
        }
    }
}
