// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;

namespace SignPort.Core;

/// <summary>
/// What this process itself can do about crash reports holding its own memory. Measured on Windows
/// Server 2025 (tests/SignPort.Windows.Tests/CrashDiagnosticsTests): the process error mode stops the
/// Windows Error Reporting dump, even with LocalDumps configured, while the excluded-applications list
/// does not. None of this resists an administrator or a debugger.
/// </summary>
public static partial class CrashReporting
{
    private static readonly string[] RuntimeDumpVariables = ["DOTNET_DbgEnableMiniDump", "COMPlus_DbgEnableMiniDump"];

    private const uint FailCriticalErrors = 0x0001;
    private const uint NoFaultErrorBox = 0x0002;

    /// <summary>Call first. Per process; changes no machine or user setting.</summary>
    public static void Harden()
    {
        if (OperatingSystem.IsWindows())
        {
            _ = SetErrorMode(FailCriticalErrors | NoFaultErrorBox);
        }
    }

    /// <summary>
    /// The runtime writes its own dump when configured by environment, which the error mode does not
    /// stop; the host then must not take in any request.
    /// </summary>
    public static bool RuntimeDumpConfigured() =>
        RuntimeDumpVariables.Any(name => Environment.GetEnvironmentVariable(name) is { } value && value.Trim() != "0");

    /// <summary>
    /// For a process that will host a PKCS#11 module: libraries it loads later, by bare name, come from the
    /// application and system directories, never from the current directory or PATH.
    /// </summary>
    public static void RestrictLibrarySearch()
    {
        // LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
        if (OperatingSystem.IsWindows() && !SetDefaultDllDirectories(0x00001000))
        {
            throw new InvalidOperationException("The library search path could not be restricted.");
        }
    }

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint SetErrorMode(uint mode);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetDefaultDllDirectories(uint flags);
}
