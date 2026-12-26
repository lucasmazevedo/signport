// SPDX-License-Identifier: GPL-3.0-or-later
using SignPort.Security;

namespace SignPort.Core.Tests;

/// <summary>Links in the place of the trust directory or its files (P3-D5 prerequisites §1). Access lists: the Windows tests.</summary>
public sealed class TrustDirectoryTests : IDisposable
{
    private const string InstanceA = "01936f3c-0000-7000-8000-0000000000aa";
    private readonly string root = Path.Combine(Path.GetTempPath(), "signport-directory-" + Guid.NewGuid().ToString("N"));
    private readonly Installation a = new("a", "kid-a", InstanceA);

    private string Trust => Path.Combine(root, "trust");

    public TrustDirectoryTests() => Directory.CreateDirectory(root);

    public void Dispose()
    {
        a.Dispose();
        Directory.Delete(root, recursive: true);
    }

    private static void Refused(Action use) =>
        Assert.Equal(TrustStoreProblem.Unsafe, Assert.Throws<TrustStoreException>(use).Problem);

    private static void EveryUseIsRefused(TrustStore store)
    {
        Refused(() => store.Load());
        Refused(() => store.Update(_ => TrustSnapshot.Empty));
        Refused(() => store.Authorize(_ => true, TimeSpan.FromSeconds(5), CancellationToken.None));
    }

    /// <summary>Moves a file of the store out of the directory and leaves a link to it: the content still matches.</summary>
    private string Linked(string name)
    {
        new TrustStore(Trust).Update(_ => a.Trust);
        string path = Path.Combine(Trust, name);
        string outside = Path.Combine(root, "outside-" + name);
        File.Move(path, outside);
        File.CreateSymbolicLink(path, outside);
        return outside;
    }

    [Fact]
    public void A_linked_directory_is_never_used()
    {
        string real = Path.Combine(root, "real");
        new TrustStore(real).Update(_ => a.Trust);
        byte[] before = File.ReadAllBytes(Path.Combine(real, "trust.json"));
        Directory.CreateSymbolicLink(Trust, real);

        var store = new TrustStore(Trust);

        EveryUseIsRefused(store);
        Refused(() => store.Migrate());
        Refused(store.Recover);
        Assert.Equal(before, File.ReadAllBytes(Path.Combine(real, "trust.json")));
    }

    [Fact]
    public void A_link_to_nothing_in_the_place_of_the_directory_is_not_an_empty_store()
    {
        string missing = Path.Combine(root, "missing");
        Directory.CreateSymbolicLink(Trust, missing);

        EveryUseIsRefused(new TrustStore(Trust));
        Assert.False(Directory.Exists(missing));
    }

    [Fact]
    public void Nothing_is_created_in_the_target_of_a_linked_directory()
    {
        string real = Path.Combine(root, "empty");
        Directory.CreateDirectory(real);
        Directory.CreateSymbolicLink(Trust, real);
        var store = new TrustStore(Trust);

        EveryUseIsRefused(store);
        Refused(() => store.Migrate());
        Refused(store.Recover);

        Assert.Empty(Directory.GetFileSystemEntries(real));
    }

    [Theory]
    [InlineData("trust.json")]
    [InlineData("trust.anchor")]
    [InlineData("trust.lock")]
    public void A_linked_file_is_never_read_or_written_through(string name)
    {
        string outside = Linked(name);
        byte[] before = File.ReadAllBytes(outside);
        var store = new TrustStore(Trust);

        EveryUseIsRefused(store);
        Refused(() => store.Migrate());
        Assert.Equal(before, File.ReadAllBytes(outside));
    }

    [Fact]
    public void A_linked_lock_to_nothing_creates_no_file()
    {
        string missing = Path.Combine(root, "missing");
        Directory.CreateDirectory(Trust);
        File.CreateSymbolicLink(Path.Combine(Trust, "trust.lock"), missing);

        Refused(() => new TrustStore(Trust).Update(_ => a.Trust));
        Assert.False(File.Exists(missing));
    }

    [Theory]
    [InlineData("trust.json")]
    [InlineData("trust.anchor")]
    public void Recovery_removes_a_linked_file_and_leaves_its_target(string name)
    {
        string outside = Linked(name);
        byte[] before = File.ReadAllBytes(outside);
        var store = new TrustStore(Trust);

        store.Recover();

        Assert.Empty(store.Load().Instances);
        Assert.Equal(before, File.ReadAllBytes(outside));
    }

    [Fact]
    public void A_linked_stray_temporary_is_removed_and_its_target_left()
    {
        var store = new TrustStore(Trust);
        store.Update(_ => a.Trust);
        string outside = Path.Combine(root, "kept");
        File.WriteAllText(outside, "kept");
        string stray = Path.Combine(Trust, "trust.json.0123456789abcdef0123456789abcdef.tmp");
        File.CreateSymbolicLink(stray, outside);

        store.Update(current => current);

        Assert.Null(new FileInfo(stray).LinkTarget);
        Assert.Equal("kept", File.ReadAllText(outside));
    }

    /// <summary>Unix systems place links above user data themselves; on Windows any reparse point above is refused.</summary>
    [Fact]
    public void A_link_above_the_directory_is_refused_on_Windows_only()
    {
        string real = Path.Combine(root, "real");
        new TrustStore(Path.Combine(real, "trust")).Update(_ => a.Trust);
        string above = Path.Combine(root, "above");
        Directory.CreateSymbolicLink(above, real);
        var store = new TrustStore(Path.Combine(above, "trust"));

        if (OperatingSystem.IsWindows())
        {
            EveryUseIsRefused(store);
        }
        else
        {
            Assert.Single(store.Load().Instances);
        }
    }

    [Fact]
    public async Task The_trust_command_reports_the_inconsistency()
    {
        Linked("trust.json");
        var output = new StringWriter();

        int exit = await TrustCommandLine.RunAsync(
            ["trust", "list"], new TrustStore(Trust), () => throw new InvalidOperationException("no network"), output, new HostLog(Stream.Null));

        Assert.Equal(TrustCommandLine.Failed, exit);
        Assert.Contains("possible tampering", output.ToString(), StringComparison.Ordinal);
    }
}
