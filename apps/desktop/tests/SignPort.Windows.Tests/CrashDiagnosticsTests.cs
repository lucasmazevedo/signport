// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.Text;
using Microsoft.Win32;

namespace SignPort.Windows.Tests;

/// <summary>
/// What Windows keeps after each kind of host failure, with error reporting switched on and LocalDumps
/// configured for the test executable. Each protection is shown against an unprotected control. CI only:
/// it changes machine-wide reporting settings.
/// </summary>
public sealed class CrashDiagnosticsTests(ITestOutputHelper output)
{
    private const string Image = "SignPort.TestHost.exe";
    private const string ReportingKey = @"SOFTWARE\Microsoft\Windows\Windows Error Reporting";

    private sealed record Observation(bool InEvents, bool InStandardError, int Dumps, bool InDump, bool FaultEvent);

    [Fact]
    public void The_host_protections_hold_and_their_limits_are_as_documented()
    {
        if (Environment.GetEnvironmentVariable("SIGNPORT_ALLOW_REGISTRATION") != "1")
        {
            Assert.Skip("Writes machine-wide error reporting settings; CI only.");
        }

        string dumps = Path.Combine(Path.GetTempPath(), $"signport-dumps-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dumps);
        string key = $@"{ReportingKey}\LocalDumps\{Image}";
        using RegistryKey reporting = Registry.LocalMachine.CreateSubKey(ReportingKey);
        object? disabled = reporting.GetValue("Disabled");
        try
        {
            reporting.SetValue("Disabled", 0, RegistryValueKind.DWord);
            _ = Run("sc.exe", "start", "WerSvc");
            using (RegistryKey settings = Registry.LocalMachine.CreateSubKey(key))
            {
                settings.SetValue("DumpFolder", dumps, RegistryValueKind.ExpandString);
                settings.SetValue("DumpType", 2, RegistryValueKind.DWord);
                settings.SetValue("DumpCount", 100, RegistryValueKind.DWord);
            }

            // Controls: unprotected, the message reaches the event log and the memory reaches a dump.
            Observation control = Observe("main", "bare", dumps);
            Assert.True(control is { InEvents: true, InStandardError: true, InDump: true, FaultEvent: true }, control.ToString());

            // Managed exceptions on any thread: nothing is written anywhere.
            foreach (string kind in (string[])["main", "thread", "finalizer"])
            {
                Observation seen = Observe(kind, "hardened", dumps);
                Assert.True(seen is { InEvents: false, InStandardError: false, Dumps: 0, FaultEvent: false }, $"{kind}: {seen}");
            }

            // Failures no handler sees: no dump, and no data in the record the runtime writes.
            foreach (string kind in (string[])["access-violation", "stack-overflow"])
            {
                Assert.True(Observe(kind, "bare", dumps).InDump, $"{kind}: the control wrote no dump");
                Observation seen = Observe(kind, "hardened", dumps);
                Assert.True(seen is { InEvents: false, InStandardError: false, Dumps: 0, FaultEvent: false }, $"{kind}: {seen}");
            }

            // Limit 1: a fail-fast message is logged whatever the process does; product code never calls it.
            Observation failFast = Observe("failfast", "hardened", dumps);
            Assert.True(failFast is { InEvents: true, Dumps: 0 }, failFast.ToString());

            // Limit 2: the runtime's own dump ignores the error mode; the host refuses to start instead.
            Assert.True(Observe("access-violation", "hardened", dumps, createDump: true).InDump);
        }
        finally
        {
            Registry.LocalMachine.DeleteSubKeyTree(key, throwOnMissingSubKey: false);
            if (disabled is null)
            {
                reporting.DeleteValue("Disabled", throwOnMissingValue: false);
            }
            else
            {
                reporting.SetValue("Disabled", disabled);
            }

            Directory.Delete(dumps, recursive: true);
        }
    }

    private Observation Observe(string kind, string protection, string dumps, bool createDump = false)
    {
        string sentinel = $"SENTINEL-{Guid.NewGuid():N}";
        DateTime start = DateTime.UtcNow;
        foreach (string old in Directory.GetFiles(dumps))
        {
            File.Delete(old);
        }

        var launch = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, Image))
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string argument in (string[])["crash", kind, protection, sentinel])
        {
            launch.ArgumentList.Add(argument);
        }

        if (createDump)
        {
            launch.Environment["DOTNET_DbgEnableMiniDump"] = "1";
            launch.Environment["DOTNET_DbgMiniDumpType"] = "4";
            launch.Environment["DOTNET_DbgMiniDumpName"] = Path.Combine(dumps, "runtime.dmp");
        }

        using Process process = Process.Start(launch)!;
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        Task<string> stderr = process.StandardError.ReadToEndAsync();
        Assert.True(process.WaitForExit(120_000));
        // The event log and the dump writer are asynchronous.
        Thread.Sleep(4000);

        string since = start.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        string events = Run("wevtutil.exe", "qe", "Application", $"/q:*[System[TimeCreated[@SystemTime>='{since}']]]", "/f:text");
        string[] written = Directory.GetFiles(dumps);
        var seen = new Observation(
            events.Contains(sentinel, StringComparison.Ordinal),
            stderr.Result.Contains(sentinel, StringComparison.Ordinal),
            written.Length,
            written.Any(f => Contains(File.ReadAllBytes(f), sentinel)),
            events.Split('\n').Any(l => l.TrimStart().StartsWith("Source: Application Error", StringComparison.Ordinal)));
        output.WriteLine($"PROBE kind={kind} protection={protection}{(createDump ? "+createdump" : "")} exit={process.ExitCode:X8} {seen}");
        _ = stdout.Result;
        return seen;
    }

    private static bool Contains(byte[] haystack, string needle) =>
        haystack.AsSpan().IndexOf(Encoding.UTF8.GetBytes(needle)) >= 0
        || haystack.AsSpan().IndexOf(Encoding.Unicode.GetBytes(needle)) >= 0;

    private static string Run(string file, params string[] arguments)
    {
        var start = new ProcessStartInfo(file) { RedirectStandardOutput = true };
        foreach (string argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using Process process = Process.Start(start)!;
        string text = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return text;
    }
}
