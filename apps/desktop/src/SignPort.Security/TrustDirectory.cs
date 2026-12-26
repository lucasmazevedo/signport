// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace SignPort.Security;

/// <summary>
/// What the trust directory and its files must be before anything in them is used (P3-D5 prerequisites §1). On every
/// system none of them may be a link; on Windows no directory above may be a reparse point either, and the directory
/// and each file must be owned by the current user with an access list that names nobody else. A file system that
/// does not say otherwise is refused. This protects against other users, never against software of the same user.
/// Links above the directory are followed on Unix, where the system itself uses them (macOS /var).
/// </summary>
internal static class TrustDirectory
{
    internal static TrustStoreException Unsafe() => new(
        TrustStoreProblem.Unsafe, "The trust directory or one of its files is a link, or is not restricted to the current user.");

    /// <summary>Null when nothing is there. A link is reported as itself, whether or not its target exists.</summary>
    internal static FileAttributes? Attributes(string path)
    {
        try
        {
            return File.GetAttributes(path);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }

    internal static void RefuseLink(string path)
    {
        if (Attributes(path) is { } found && found.HasFlag(FileAttributes.ReparsePoint))
        {
            throw Unsafe();
        }
    }

    internal static void RefuseLinkedDirectory(string directory)
    {
        RefuseLink(directory);
        if (OperatingSystem.IsWindows())
        {
            for (string? above = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(directory)); above is not null; above = Path.GetDirectoryName(above))
            {
                RefuseLink(above);
            }
        }
    }

    /// <summary>For a reader, once there is something to trust: the directory and the lock file, by path.</summary>
    internal static void Verify(string directory, string lockPath)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        if (!IsRestricted(new DirectoryInfo(directory).GetAccessControl())
            || (File.Exists(lockPath) && !IsRestricted(new FileInfo(lockPath).GetAccessControl())))
        {
            throw Unsafe();
        }
    }

    /// <summary>The open file itself, so that what is judged is what is read.</summary>
    internal static void Verify(FileStream file)
    {
        if (OperatingSystem.IsWindows() && !IsRestricted(file.GetAccessControl()))
        {
            throw Unsafe();
        }
    }

    /// <summary>
    /// Creates the directory restricted, for a writer. An existing one that is not restricted is restricted only when
    /// there is nothing in it to adopt, or when the caller is about to delete what is there
    /// (<paramref name="discarding"/>); otherwise it is refused and left as it is.
    /// </summary>
    internal static void Prepare(string directory, string storePath, string anchorPath, string lockPath, bool discarding)
    {
        RefuseLinkedDirectory(directory);
        RefuseLink(lockPath);
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(directory);
            return;
        }

        // Asked before the access lists: a writer restricts the directory before it writes, so content seen here
        // means that the directory seen below is the restricted one.
        bool content = Attributes(storePath) is not null || Attributes(anchorPath) is not null;
        SecurityIdentifier user = CurrentUser();
        var target = new DirectoryInfo(directory);
        if (!target.Exists)
        {
            if (target.Parent is { } parent)
            {
                parent.Create();
            }

            target.Create(Restricted(new DirectorySecurity(), user, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit));
            target.Refresh();
        }

        var lockFile = new FileInfo(lockPath);
        bool directoryOpen = !IsRestricted(target.GetAccessControl());
        bool lockOpen = lockFile.Exists && !IsRestricted(lockFile.GetAccessControl());
        if (!directoryOpen && !lockOpen)
        {
            return;
        }

        if (content && !discarding)
        {
            throw Unsafe();
        }

        // What another account owns is not taken over. Administrators own what an elevated process of this user created.
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        if (directoryOpen)
        {
            RequireOwner(target.GetAccessControl(), user, administrators);
            target.SetAccessControl(Restricted(new DirectorySecurity(), user, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit));
        }

        // Always rewritten here: restricting the directory has just propagated to the lock, so it can already name this
        // user only and still hold inherited entries, which would follow a later change of the directory.
        lockFile.Refresh();
        if (lockFile.Exists)
        {
            RequireOwner(lockFile.GetAccessControl(), user, administrators);
            lockFile.SetAccessControl(Restricted(new FileSecurity(), user, InheritanceFlags.None));
        }
    }

    /// <summary>A new temporary file, restricted from the moment it exists; a rename keeps its access list.</summary>
    internal static FileStream CreateNew(string path) =>
        OperatingSystem.IsWindows()
            ? new FileInfo(path).Create(
                FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None,
                Restricted(new FileSecurity(), CurrentUser(), InheritanceFlags.None))
            : new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);

    /// <summary>The writer lock, created restricted and verified on the open file.</summary>
    internal static FileStream OpenLock(string path)
    {
        RefuseLink(path);
        FileStream file = OperatingSystem.IsWindows()
            ? new FileInfo(path).Create(
                FileMode.OpenOrCreate, FileSystemRights.Read | FileSystemRights.Write, FileShare.None, 4096, FileOptions.None,
                Restricted(new FileSecurity(), CurrentUser(), InheritanceFlags.None))
            : new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            Verify(file);
            return file;
        }
        catch
        {
            file.Dispose();
            throw;
        }
    }

    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier CurrentUser()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User ?? throw Unsafe();
    }

    [SupportedOSPlatform("windows")]
    private static T Restricted<T>(T security, SecurityIdentifier user, InheritanceFlags inheritance)
        where T : FileSystemSecurity
    {
        security.SetOwner(user);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            user, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
        return security;
    }

    /// <summary>Owned by the current user, and every entry of the access list is a plain grant to that user.</summary>
    [SupportedOSPlatform("windows")]
    private static bool IsRestricted(FileSystemSecurity security)
    {
        SecurityIdentifier user = CurrentUser();
        // Read raw: conditional and object entries are not reported as access rules.
        var raw = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        return security.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner && owner == user
            && raw.DiscretionaryAcl is { } acl
            && acl.Cast<GenericAce>().All(ace =>
                ace is CommonAce { IsCallback: false, AceQualifier: AceQualifier.AccessAllowed } grant && grant.SecurityIdentifier == user);
    }

    [SupportedOSPlatform("windows")]
    private static void RequireOwner(FileSystemSecurity security, SecurityIdentifier user, SecurityIdentifier administrators)
    {
        if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || (owner != user && owner != administrators))
        {
            throw Unsafe();
        }
    }
}
