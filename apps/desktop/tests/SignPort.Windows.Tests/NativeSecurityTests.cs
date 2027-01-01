// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Security.AccessControl;
using System.Security.Principal;
using SignPort.Core;
using SignPort.Core.Tests;
using SignPort.Cryptography;

namespace SignPort.Windows.Tests;

/// <summary>
/// Plan P2 D7a: the native-integration obligations carried from D5. No module is listed or loaded by the
/// product; this is evidence about the checks, not about any vendor module.
/// </summary>
public sealed class ModuleAccessTests
{
    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);

    [Theory]
    [InlineData("nothing", true)]
    [InlineData("users-read-file", true)]
    [InlineData("users-inherit-only-directory", true)]
    [InlineData("users-write-file", false)]
    [InlineData("users-append-file", false)]
    [InlineData("users-delete-file", false)]
    [InlineData("users-permissions-file", false)]
    [InlineData("users-ownership-file", false)]
    [InlineData("users-generic-write-file", false)]
    [InlineData("users-create-in-directory", false)]
    [InlineData("users-delete-child-directory", false)]
    [InlineData("users-delete-ancestor", false)]
    [InlineData("user-owns-file", false)]
    [InlineData("user-owns-directory", false)]
    [InlineData("user-owns-ancestor", false)]
    [InlineData("no-dacl-file", false)]
    [InlineData("users-conditional-file", false)]
    [InlineData("users-delete-child-ancestor", false)]
    [InlineData("users-permissions-ancestor", false)]
    [InlineData("users-ownership-ancestor", false)]
    public void Only_a_file_that_administrators_alone_can_replace_is_loadable(string change, bool loadable)
    {
        using var module = new ProtectedModule();

        module.Change(change);

        Assert.Equal(loadable, Pkcs11Modules.OnlyAdministratorsCanReplace(module.File));
        Assert.Equal(loadable, Pkcs11Modules.IsLoadable(module.File));
    }

    [Fact]
    public void A_junction_in_the_path_is_refused()
    {
        using var module = new ProtectedModule();
        string link = Path.Combine(module.Root, "linked");
        using (Process mklink = Process.Start("cmd.exe", $"/d /c mklink /J \"{link}\" \"{Path.GetDirectoryName(module.File)}\""))
        {
            mklink.WaitForExit();
            Assert.Equal(0, mklink.ExitCode);
        }

        string through = Path.Combine(link, Path.GetFileName(module.File));
        Assert.True(global::System.IO.File.Exists(through));

        Assert.False(Pkcs11Modules.IsLoadable(through));
        Directory.Delete(link);
    }

    /// <summary>Program Files\…\root\module\module.dll, owned and writable by administrators only.</summary>
    private sealed class ProtectedModule : IDisposable
    {
        public ProtectedModule()
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                Assert.False(Environment.GetEnvironmentVariable("CI") == "true", "CI must run these elevated.");
                Assert.Skip("Creates administrator-owned files under Program Files; run elevated.");
            }

            Root = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SignPortTest-" + Guid.NewGuid().ToString("N"));
            string directory = Path.Combine(Root, "module");
            Directory.CreateDirectory(directory);
            File = Path.Combine(directory, "module.dll");
            global::System.IO.File.Copy(Path.Combine(Environment.SystemDirectory, "version.dll"), File);
            Reset(new DirectoryInfo(Root));
            Reset(new DirectoryInfo(directory));
            var file = new FileSecurity();
            Restrict(file, InheritanceFlags.None);
            new FileInfo(File).SetAccessControl(file);
        }

        public string Root { get; }

        public string File { get; }

        public void Change(string change)
        {
            var file = new FileInfo(File);
            DirectoryInfo directory = file.Directory!;
            var root = new DirectoryInfo(Root);
            switch (change)
            {
                case "nothing":
                    break;
                case "users-read-file":
                    Grant(file, FileSystemRights.ReadAndExecute);
                    break;
                case "users-inherit-only-directory":
                    Grant(directory, FileSystemRights.Modify, InheritanceFlags.ContainerInherit, PropagationFlags.InheritOnly);
                    break;
                case "users-write-file":
                    Grant(file, FileSystemRights.WriteData);
                    break;
                case "users-append-file":
                    Grant(file, FileSystemRights.AppendData);
                    break;
                case "users-delete-file":
                    Grant(file, FileSystemRights.Delete);
                    break;
                case "users-permissions-file":
                    Grant(file, FileSystemRights.ChangePermissions);
                    break;
                case "users-ownership-file":
                    Grant(file, FileSystemRights.TakeOwnership);
                    break;
                case "users-generic-write-file":
                    // GENERIC_WRITE stored unmapped, as some installers leave it.
                    var raw = new FileSecurity();
                    raw.SetSecurityDescriptorSddlForm(
                        "O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;GW;;;BU)", AccessControlSections.All);
                    file.SetAccessControl(raw);
                    break;
                case "users-create-in-directory":
                    Grant(directory, FileSystemRights.CreateFiles);
                    break;
                case "users-delete-child-directory":
                    Grant(directory, FileSystemRights.DeleteSubdirectoriesAndFiles);
                    break;
                case "users-delete-ancestor":
                    Grant(root, FileSystemRights.Delete);
                    break;
                case "user-owns-file":
                    Own(file);
                    break;
                case "user-owns-directory":
                    Own(directory);
                    break;
                case "user-owns-ancestor":
                    Own(root);
                    break;
                case "users-conditional-file":
                    // A callback entry, which the managed rule list does not report.
                    var conditional = new FileSecurity();
                    conditional.SetSecurityDescriptorSddlForm(
                        "O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(XA;;FA;;;BU;(Member_of {SID(BU)}))", AccessControlSections.All);
                    file.SetAccessControl(conditional);
                    break;
                case "users-delete-child-ancestor":
                    Grant(root, FileSystemRights.DeleteSubdirectoriesAndFiles);
                    break;
                case "users-permissions-ancestor":
                    Grant(root, FileSystemRights.ChangePermissions);
                    break;
                case "users-ownership-ancestor":
                    Grant(root, FileSystemRights.TakeOwnership);
                    break;
                case "no-dacl-file":
                    var open = new FileSecurity();
                    open.SetSecurityDescriptorSddlForm("D:NO_ACCESS_CONTROL", AccessControlSections.Access);
                    file.SetAccessControl(open);
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(change));
            }
        }

        public void Dispose()
        {
            // The changes above never take the administrators' access away.
            Directory.Delete(Root, recursive: true);
        }

        private static void Reset(DirectoryInfo directory)
        {
            var security = new DirectorySecurity();
            Restrict(security, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
            directory.SetAccessControl(security);
        }

        private static void Restrict(FileSystemSecurity security, InheritanceFlags inheritance)
        {
            security.SetOwner(Administrators);
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (SecurityIdentifier who in (SecurityIdentifier[])[Administrators, LocalSystem])
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    who, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
            }
        }

        private static void Grant(FileInfo file, FileSystemRights rights)
        {
            FileSecurity security = file.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(Users, rights, AccessControlType.Allow));
            file.SetAccessControl(security);
        }

        private static void Grant(
            DirectoryInfo directory, FileSystemRights rights,
            InheritanceFlags inheritance = InheritanceFlags.None, PropagationFlags propagation = PropagationFlags.None)
        {
            DirectorySecurity security = directory.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(Users, rights, inheritance, propagation, AccessControlType.Allow));
            directory.SetAccessControl(security);
        }

        private static void Own(FileInfo file)
        {
            using var identity = WindowsIdentity.GetCurrent();
            FileSecurity security = file.GetAccessControl();
            security.SetOwner(identity.User!);
            file.SetAccessControl(security);
        }

        private static void Own(DirectoryInfo directory)
        {
            using var identity = WindowsIdentity.GetCurrent();
            DirectorySecurity security = directory.GetAccessControl();
            security.SetOwner(identity.User!);
            directory.SetAccessControl(security);
        }
    }
}

/// <summary>Process-wide settings are exercised in child processes, so they never touch this one.</summary>
public sealed class ProcessProtectionTests
{
    private static string TestHost => Path.Combine(AppContext.BaseDirectory, "SignPort.TestHost.exe");

    [Fact]
    public void The_error_mode_is_restored_on_every_path_that_reaches_a_provider()
    {
        var (exit, output) = Run(TestHost, null, "error-mode");

        Assert.True(exit == 0, output);
        Assert.Equal(6, output.Split('\n').Count(line => line.StartsWith("restored ", StringComparison.Ordinal)));
    }

    /// <summary>Without the restriction a library planted on PATH or beside the process is loaded; with it, not.</summary>
    [Fact]
    public void The_restricted_search_ignores_the_current_directory_and_PATH()
    {
        string planted = Path.Combine(Path.GetTempPath(), "signport-search-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(planted, "cwd"));
        Directory.CreateDirectory(Path.Combine(planted, "path"));
        try
        {
            string library = Path.Combine(Environment.SystemDirectory, "version.dll");
            File.Copy(library, Path.Combine(planted, "cwd", "signport-planted-cwd.dll"));
            File.Copy(library, Path.Combine(planted, "path", "signport-planted-path.dll"));

            var bare = Run(TestHost, planted, "library-search", "bare");
            var restricted = Run(TestHost, planted, "library-search", "restricted");

            Assert.Equal("cwd=True path=True system=True", bare.Output.Trim());
            Assert.Equal("cwd=False path=False system=True", restricted.Output.Trim());
        }
        finally
        {
            Directory.Delete(planted, recursive: true);
        }
    }

    /// <summary>
    /// The real consent window, CNG and CAPI keys and the pipeline, in a process whose library search is
    /// restricted from the start, as a build that lists a module would restrict it.
    /// </summary>
    [Fact]
    public void The_consent_window_and_the_user_store_keys_work_under_the_restricted_search()
    {
        SyntheticKey.RequireUserStore();
        string self = Path.Combine(AppContext.BaseDirectory, "SignPort.Windows.Tests.exe");

        var (exit, output) = Run(
            self, null, (RestrictedSearch.Variable, "1"), "-class", "SignPort.Windows.Tests.SigningTests");

        Assert.True(exit == 0, output);
        Assert.Matches(@"Total: [1-9][0-9], Errors: 0, Failed: 0, Skipped: 0", output);
    }

    private static (int Exit, string Output) Run(string file, string? planted, params string[] arguments) =>
        Run(file, planted, null, arguments);

    private static (int Exit, string Output) Run(
        string file, string? planted, (string Name, string Value) variable, params string[] arguments) =>
        Run(file, planted, ((string, string)?)variable, arguments);

    private static (int Exit, string Output) Run(
        string file, string? planted, (string Name, string Value)? variable, string[] arguments)
    {
        var start = new ProcessStartInfo(file) { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        if (planted is not null)
        {
            start.WorkingDirectory = Path.Combine(planted, "cwd");
            start.Environment["PATH"] = Path.Combine(planted, "path") + ";" + Environment.GetEnvironmentVariable("PATH");
        }

        if (variable is { } set)
        {
            start.Environment[set.Name] = set.Value;
        }

        using Process process = Process.Start(start)!;
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        Assert.True(process.WaitForExit(240_000), "The child did not exit.");
        return (process.ExitCode, output.Result + error.Result);
    }
}

internal static class RestrictedSearch
{
    public const string Variable = "SIGNPORT_TEST_RESTRICTED_SEARCH";

#pragma warning disable CA2255 // Test executable: the restriction must precede every other library load.
    [ModuleInitializer]
#pragma warning restore CA2255
    internal static void Apply()
    {
        if (Environment.GetEnvironmentVariable(Variable) == "1")
        {
            CrashReporting.RestrictLibrarySearch();
        }
    }
}
