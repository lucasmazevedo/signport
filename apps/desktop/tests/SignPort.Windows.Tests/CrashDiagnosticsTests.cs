// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.Text;
using Microsoft.Win32;

namespace SignPort.Windows.Tests;

/// <summary>Exploratory probe: records what Windows keeps after each kind of failure.</summary>
public sealed class CrashDiagnosticsTests(ITestOutputHelper output)
{
    private const string Image = "SignPort.TestHost.exe";

    [Fact]
    public void Probe()
    {
        if (Environment.GetEnvironmentVariable("SIGNPORT_ALLOW_REGISTRATION") != "1")
        {
            Assert.Skip("Writes machine-wide error reporting settings; CI only.");
        }

        string dumps = Path.Combine(Path.GetTempPath(), $"signport-dumps-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dumps);
        string key = $@"SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\{Image}";
        using (RegistryKey settings = Registry.LocalMachine.CreateSubKey(key))
        {
            settings.SetValue("DumpFolder", dumps, RegistryValueKind.ExpandString);
            settings.SetValue("DumpType", 2, RegistryValueKind.DWord);
            settings.SetValue("DumpCount", 100, RegistryValueKind.DWord);
        }

        const string wer = @"SOFTWARE\Microsoft\Windows\Windows Error Reporting";
        using RegistryKey reporting = Registry.LocalMachine.CreateSubKey(wer);
        object? disabled = reporting.GetValue("Disabled");
        output.WriteLine($"PROBE runner WER Disabled={disabled ?? "unset"} service=[{Run("sc.exe", "query", "WerSvc").ReplaceLineEndings(" ")}]");
        output.WriteLine($"PROBE runner WER service config=[{Run("sc.exe", "qc", "WerSvc").ReplaceLineEndings(" ")}]");
        // This machine is a throw-away CI runner: reporting is turned on so that the controls can fire.
        reporting.SetValue("Disabled", 0, RegistryValueKind.DWord);
        output.WriteLine($"PROBE runner policy=[{Run("reg.exe", "query", @"HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting").ReplaceLineEndings(" ")}]");
        output.WriteLine($"PROBE runner WER key=[{Run("reg.exe", "query", @"HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting").ReplaceLineEndings(" ")}]");
        output.WriteLine($"PROBE runner WerSvc start=[{Run("sc.exe", "start", "WerSvc").ReplaceLineEndings(" ")}]");
        try
        {
            foreach (string mode in (string[])["bare", "excluded", "errormode", "handled", "hardened"])
            {
                foreach (string kind in (string[])["caught", "main", "thread", "finalizer", "failfast", "access-violation", "stack-overflow"])
                {
                    Observe(kind, mode, dumps);
                }
            }

            // The runtime's own dump facility, configured by environment variable.
            foreach (string mode in (string[])["bare", "hardened"])
            {
                Observe("access-violation", mode, dumps, createDump: true);
            }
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
        }
    }

    private void Observe(string kind, string mode, string dumps, bool createDump = false)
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
        foreach (string argument in (string[])["crash", kind, mode, sentinel])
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
        Thread.Sleep(4000);

        string since = start.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        string events = Run("wevtutil.exe", "qe", "Application", $"/q:*[System[TimeCreated[@SystemTime>='{since}']]]", "/f:text");
        var providers = events.Split('\n').Where(l => l.TrimStart().StartsWith("Source:", StringComparison.Ordinal))
            .Select(l => l.Trim()[8..]).GroupBy(s => s).Select(g => $"{g.Key}x{g.Count()}");
        string[] written = Directory.GetFiles(dumps);
        bool inDump = written.Any(f => Contains(File.ReadAllBytes(f), sentinel));

        output.WriteLine(
            $"PROBE kind={kind} mode={mode}{(createDump ? "+createdump" : "")} exit={process.ExitCode:X8} " +
            $"stderrHasSentinel={stderr.Result.Contains(sentinel, StringComparison.Ordinal)} " +
            $"eventsHaveSentinel={events.Contains(sentinel, StringComparison.Ordinal)} events=[{string.Join(",", providers)}] " +
            $"dumps={written.Length} dumpHasSentinel={inDump} reports={Reports(start)} " +
            $"werEvents={events.Contains("SignPort.TestHost.exe", StringComparison.OrdinalIgnoreCase)}");
    }

    private static string Reports(DateTime start)
    {
        var found = new List<string>();
        foreach (Environment.SpecialFolder root in (Environment.SpecialFolder[])[Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolder.CommonApplicationData])
        {
            foreach (string leaf in (string[])["ReportArchive", "ReportQueue"])
            {
                string directory = Path.Combine(Environment.GetFolderPath(root), "Microsoft", "Windows", "WER", leaf);
                if (Directory.Exists(directory))
                {
                    found.AddRange(Directory.GetDirectories(directory)
                        .Where(d => Directory.GetCreationTimeUtc(d) >= start && d.Contains("SignPort", StringComparison.OrdinalIgnoreCase))
                        .Select(d => leaf));
                }
            }
        }

        return found.Count.ToString(CultureInfo.InvariantCulture);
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
