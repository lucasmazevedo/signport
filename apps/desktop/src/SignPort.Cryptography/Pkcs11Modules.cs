// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace SignPort.Cryptography;

/// <summary>A token model whose authentication was verified on real hardware with one module.</summary>
public sealed record Pkcs11TokenModel(string Manufacturer, string Model);

/// <summary>
/// One entry of the module allow-list: an absolute path and the token models verified with it.
/// <paramref name="SessionAuthenticatedByCaller"/> is for tokens without a protected authentication path that
/// the calling process has already logged in to; the product has no code that could, and lists no module.
/// </summary>
public sealed record Pkcs11Module(string Path, IReadOnlyList<Pkcs11TokenModel> VerifiedTokens, bool SessionAuthenticatedByCaller = false);

public static class Pkcs11Modules
{
    /// <summary>
    /// The modules the product may load. Empty: no module and token have hardware evidence yet (plan P2 D7).
    /// Adding one is a reviewed code change. No setting, variable, argument or message does it.
    /// </summary>
    public static IReadOnlyList<Pkcs11Module> Verified { get; } = [];

    /// <summary>
    /// A module is loaded only from a normalized absolute path in a directory that administrators write,
    /// never through a link, and only when it was built for the architecture of this process.
    /// </summary>
    public static bool IsLoadable(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path != Path.GetFullPath(path) || !UnderSystemDirectory(path))
        {
            return false;
        }

        try
        {
            var file = new FileInfo(path);
            if (!file.Exists || file.LinkTarget is not null || (file.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            for (DirectoryInfo? directory = file.Directory; directory is not null; directory = directory.Parent)
            {
                if (directory.LinkTarget is not null || (!OperatingSystem.IsWindows() && Writable(directory.FullName)))
                {
                    return false;
                }
            }

            return (OperatingSystem.IsWindows() || !Writable(path)) && MatchesProcess(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool UnderSystemDirectory(string path)
    {
        string[] roots = OperatingSystem.IsWindows()
            ? [Environment.GetFolderPath(Environment.SpecialFolder.System), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)]
            : ["/usr/lib"];
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return roots.Any(root => root.Length > 0 && path.StartsWith(root + Path.DirectorySeparatorChar, comparison));
    }

    private static bool Writable(string path) =>
        !OperatingSystem.IsWindows() && (File.GetUnixFileMode(path) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0;

    /// <summary>Reads the machine field of the ELF or PE header.</summary>
    private static bool MatchesProcess(string path)
    {
        Span<byte> header = stackalloc byte[4096];
        using FileStream stream = File.OpenRead(path);
        int length = stream.ReadAtLeast(header, header.Length, throwOnEndOfStream: false);
        ReadOnlySpan<byte> image = header[..length];
        bool arm = RuntimeInformation.ProcessArchitecture == Architecture.Arm64;
        if (!arm && RuntimeInformation.ProcessArchitecture != Architecture.X64)
        {
            return false;
        }

        if (!OperatingSystem.IsWindows())
        {
            return image.Length >= 20 && image.StartsWith("\u007FELF"u8)
                && BinaryPrimitives.ReadUInt16LittleEndian(image[18..]) == (arm ? 183 : 62);
        }

        if (image.Length < 0x40 || !image.StartsWith("MZ"u8))
        {
            return false;
        }

        int pe = BinaryPrimitives.ReadInt32LittleEndian(image[0x3C..]);
        return pe > 0 && pe <= image.Length - 6 && image[pe..].StartsWith("PE\0\0"u8)
            && BinaryPrimitives.ReadUInt16LittleEndian(image[(pe + 4)..]) == (arm ? 0xAA64 : 0x8664);
    }
}
