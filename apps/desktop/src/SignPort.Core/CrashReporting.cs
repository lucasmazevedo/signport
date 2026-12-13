// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace SignPort.Core;

/// <summary>What this process itself can do about crash reports of its own memory.</summary>
[SupportedOSPlatform("windows")]
public static partial class CrashReporting
{
    public static void Exclude(HostLog log)
    {
        if (Environment.ProcessPath is { } path && WerAddExcludedApplication(path, allUsers: false) < 0)
        {
            log.Write(HostEvent.Failure, "WER_EXCLUSION_FAILED");
        }
    }

    [LibraryImport("wer.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int WerAddExcludedApplication(string executablePath, [MarshalAs(UnmanagedType.Bool)] bool allUsers);
}
