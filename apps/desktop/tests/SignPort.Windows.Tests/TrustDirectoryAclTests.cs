// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using SignPort.Core.Tests;
using SignPort.Security;

namespace SignPort.Windows.Tests;

/// <summary>Owner and access list of the trust directory and its files (P3-D5 prerequisites §1), on NTFS.</summary>
[SupportedOSPlatform("windows")]
public sealed class TrustDirectoryAclTests : IDisposable
{
    private const string InstanceA = "01936f3c-0000-7000-8000-0000000000aa";
    private readonly string root = Path.Combine(Path.GetTempPath(), "signport-acl-" + Guid.NewGuid().ToString("N"));
    private readonly Installation a = new("a", "kid-a", InstanceA);
    private readonly SecurityIdentifier user = WindowsIdentity.GetCurrent().User!;

    private string Trust => Path.Combine(root, "trust");

    public TrustDirectoryAclTests() => Directory.CreateDirectory(root);

    public void Dispose()
    {
        a.Dispose();
        Directory.Delete(root, recursive: true);
    }

    private static void Refused(Action use) =>
        Assert.Equal(TrustStoreProblem.Unsafe, Assert.Throws<TrustStoreException>(use).Problem);

    private static FileSystemSecurity SecurityOf(string path) =>
        Directory.Exists(path) ? new DirectoryInfo(path).GetAccessControl() : new FileInfo(path).GetAccessControl();

    private static void Change(string path, Action<FileSystemSecurity> change)
    {
        FileSystemSecurity security = SecurityOf(path);
        change(security);
        if (security is DirectorySecurity directory)
        {
            new DirectoryInfo(path).SetAccessControl(directory);
        }
        else
        {
            new FileInfo(path).SetAccessControl((FileSecurity)security);
        }
    }

    private static void GrantEveryoneRead(string path) => Change(path, security => security.AddAccessRule(new FileSystemAccessRule(
        new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.Read, AccessControlType.Allow)));

    private void AssertUserOnly(string path)
    {
        FileSystemSecurity security = SecurityOf(path);
        Assert.Equal(user, security.GetOwner(typeof(SecurityIdentifier)));
        // Set on creation, not inherited: only this shows it in a run where inheritance would give the same entries.
        Assert.True(security.AreAccessRulesProtected, path);
        AuthorizationRuleCollection rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier));
        Assert.NotEmpty(rules);
        Assert.All(rules.Cast<FileSystemAccessRule>(), rule => Assert.Equal(user, rule.IdentityReference));
    }

    private void AssertStoreUserOnly()
    {
        AssertUserOnly(Trust);
        AssertUserOnly(Path.Combine(Trust, "trust.json"));
        AssertUserOnly(Path.Combine(Trust, "trust.anchor"));
        AssertUserOnly(Path.Combine(Trust, "trust.lock"));
    }

    [Fact]
    public void What_the_store_creates_names_the_current_user_only()
    {
        var store = new TrustStore(Trust);

        store.Update(_ => a.Trust);
        store.Update(current => current);

        AssertStoreUserOnly();
        Assert.Single(store.Load().Instances);
    }

    [Theory]
    [InlineData("")]
    [InlineData("trust.json")]
    [InlineData("trust.anchor")]
    [InlineData("trust.lock")]
    public void An_access_list_naming_anyone_else_stops_every_use_and_write(string name)
    {
        var store = new TrustStore(Trust);
        store.Update(_ => a.Trust);
        byte[] before = File.ReadAllBytes(Path.Combine(Trust, "trust.json"));
        GrantEveryoneRead(Path.Combine(Trust, name));

        Refused(() => store.Load());
        Refused(() => store.Update(_ => TrustSnapshot.Empty));
        Refused(() => store.Authorize(_ => true, TimeSpan.FromSeconds(5), CancellationToken.None));
        Assert.Equal(before, File.ReadAllBytes(Path.Combine(Trust, "trust.json")));
    }

    /// <summary>Needs an elevated test run (the CI runner is one): only then can ownership be given to Administrators.</summary>
    [Theory]
    [InlineData("")]
    [InlineData("trust.json")]
    [InlineData("trust.anchor")]
    [InlineData("trust.lock")]
    public void Another_owner_is_refused(string name)
    {
        var store = new TrustStore(Trust);
        store.Update(_ => a.Trust);
        Change(Path.Combine(Trust, name), security => security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)));

        Refused(() => store.Load());
    }

    /// <summary>Entries that name only the current user and are still not a plain grant, and no access list at all.</summary>
    [Theory]
    [InlineData("", "deny")]
    [InlineData("trust.json", "deny")]
    [InlineData("trust.lock", "deny")]
    [InlineData("", "conditional")]
    [InlineData("trust.json", "conditional")]
    [InlineData("trust.anchor", "conditional")]
    [InlineData("trust.lock", "conditional")]
    [InlineData("", "no list")]
    [InlineData("trust.json", "no list")]
    [InlineData("trust.lock", "no list")]
    public void Anything_but_a_plain_grant_to_the_current_user_is_refused(string name, string kind)
    {
        var store = new TrustStore(Trust);
        store.Update(_ => a.Trust);
        Change(Path.Combine(Trust, name), security =>
        {
            switch (kind)
            {
                case "deny":
                    security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.WriteExtendedAttributes, AccessControlType.Deny));
                    break;
                case "conditional":
                    security.SetSecurityDescriptorSddlForm(
                        $"D:P(A;;FA;;;{user.Value})(XA;;FA;;;{user.Value};(Member_of {{SID(BU)}}))", AccessControlSections.Access);
                    break;
                default:
                    security.SetSecurityDescriptorSddlForm("D:NO_ACCESS_CONTROL", AccessControlSections.Access);
                    break;
            }
        });

        Refused(() => store.Load());
    }

    /// <summary>A writer restricts an empty place only if this user or Administrators own it. Needs an elevated run.</summary>
    [Theory]
    [InlineData("")]
    [InlineData("trust.lock")]
    public void What_another_account_owns_is_not_taken_over(string name)
    {
        Directory.CreateDirectory(Trust);
        File.WriteAllText(Path.Combine(Trust, "trust.lock"), string.Empty);
        GrantEveryoneRead(Trust);
        string path = Path.Combine(Trust, name);
        // icacls enables the privilege that giving ownership to another account needs.
        Run("icacls.exe", path, "/setowner", "*S-1-5-18");

        Refused(() => new TrustStore(Trust).Update(_ => a.Trust));
        Assert.Equal(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), SecurityOf(path).GetOwner(typeof(SecurityIdentifier)));
        Assert.False(File.Exists(Path.Combine(Trust, "trust.json")));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Nothing_is_created_behind_a_junction(bool above)
    {
        string real = Path.Combine(root, "real");
        string data = above ? Path.Combine(real, "trust") : real;
        Directory.CreateDirectory(data);
        string link = Path.Combine(root, "junction");
        Run("cmd.exe", "/c", "mklink", "/J", link, real);
        var store = new TrustStore(above ? Path.Combine(link, "trust") : link);

        try
        {
            Refused(() => store.Authorize(_ => true, TimeSpan.FromSeconds(5), CancellationToken.None));
            Refused(() => store.Update(_ => a.Trust));
            Refused(store.Recover);
            Assert.Empty(Directory.GetFileSystemEntries(data));
        }
        finally
        {
            Directory.Delete(link);
        }
    }

    private static void Run(string program, params string[] arguments)
    {
        using Process process = Process.Start(new ProcessStartInfo(program, arguments) { UseShellExecute = false })!;
        process.WaitForExit();
        Assert.Equal(0, process.ExitCode);
    }

    [Fact]
    public void A_store_open_to_others_is_refused_until_the_operator_recovers()
    {
        var store = new TrustStore(Trust);
        store.Update(_ => a.Trust);
        foreach (string name in (string[])["", "trust.json", "trust.anchor", "trust.lock"])
        {
            GrantEveryoneRead(Path.Combine(Trust, name));
        }

        Refused(() => store.Load());
        Refused(() => store.Migrate());

        store.Recover();

        Assert.Empty(store.Load().Instances);
        AssertStoreUserOnly();
    }

    /// <summary>The data directory also holds host.json and may exist before the first enrollment.</summary>
    [Fact]
    public void A_directory_without_a_store_is_empty_to_a_reader_and_restricted_by_the_first_write()
    {
        Directory.CreateDirectory(Trust);
        File.WriteAllText(Path.Combine(Trust, "host.json"), "{}");
        File.WriteAllText(Path.Combine(Trust, "trust.lock"), string.Empty);
        GrantEveryoneRead(Trust);
        var store = new TrustStore(Trust);

        Assert.Empty(store.Load().Instances);
        store.Update(_ => a.Trust);

        AssertStoreUserOnly();
        Assert.Equal("{}", File.ReadAllText(Path.Combine(Trust, "host.json")));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_junction_in_place_of_the_directory_or_above_it_is_refused(bool above)
    {
        string real = Path.Combine(root, "real");
        string data = above ? Path.Combine(real, "trust") : real;
        new TrustStore(data).Update(_ => a.Trust);
        string link = Path.Combine(root, "junction");
        Run("cmd.exe", "/c", "mklink", "/J", link, real);

        var store = new TrustStore(above ? Path.Combine(link, "trust") : link);

        try
        {
            Refused(() => store.Load());
            Refused(() => store.Update(_ => TrustSnapshot.Empty));
        }
        finally
        {
            Directory.Delete(link);
        }

        Assert.Single(new TrustStore(data).Load().Instances);
    }
}
