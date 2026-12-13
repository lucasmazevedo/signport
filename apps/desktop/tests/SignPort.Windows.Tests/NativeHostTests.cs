// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.Win32;
using SignPort.Core;
using SignPort.Core.Tests;

[assembly: SupportedOSPlatform("windows")]

namespace SignPort.Windows.Tests;

/// <summary>
/// The real native host executable with developer registration. These tests write to HKCU and
/// %LOCALAPPDATA%\SignPort, so they run only when SIGNPORT_ALLOW_REGISTRATION=1 (set in CI).
/// </summary>
public sealed class NativeHostTests
{
    private const string HostName = "org.signport.nativehost";

    private static readonly string[] RegistryKeys =
    [
        $@"Software\Google\Chrome\NativeMessagingHosts\{HostName}",
        $@"Software\Microsoft\Edge\NativeMessagingHosts\{HostName}",
    ];

    private static string HostPath => Path.Combine(AppContext.BaseDirectory, "SignPort.NativeHost.exe");

    private static string Desktop => Path.Combine(TestData.RepositoryRoot, "apps", "desktop");

    private static string Configuration => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SignPort");

    [Fact]
    public void Developer_registration_allows_the_development_extension_and_removal_denies_it()
    {
        if (Environment.GetEnvironmentVariable("SIGNPORT_ALLOW_REGISTRATION") != "1")
        {
            Assert.False(Environment.GetEnvironmentVariable("CI") == "true", "SIGNPORT_ALLOW_REGISTRATION is required in CI.");
            Assert.Skip("Set SIGNPORT_ALLOW_REGISTRATION=1 to let the test register the host for the current user.");
        }

        string id = File.ReadAllText(Path.Combine(Desktop, "dev", "extension-id.txt")).Trim();
        string origin = $"chrome-extension://{id}/";
        try
        {
            Script("register-dev-host.ps1", "-HostPath", HostPath);

            foreach (string key in RegistryKeys)
            {
                using RegistryKey registered = Registry.CurrentUser.OpenSubKey(key)!;
                using var manifest = JsonDocument.Parse(File.ReadAllText((string)registered.GetValue(null)!));
                Assert.Equal(HostPath, manifest.RootElement.GetProperty("path").GetString());
                Assert.Equal(origin, Assert.Single(manifest.RootElement.GetProperty("allowed_origins").EnumerateArray()).GetString());
            }

            var (exit, frames, error) = Launch(origin, "--parent-window=0");
            Assert.Equal(0, exit);
            Assert.Contains("\"success\":true", Assert.Single(frames), StringComparison.Ordinal);
            Assert.DoesNotContain("WER_EXCLUSION_FAILED", error, StringComparison.Ordinal);

            (exit, frames, _) = Launch("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/", "--parent-window=0");
            Assert.Equal(77, exit);
            Assert.Contains("ORIGIN_DENIED", Assert.Single(frames), StringComparison.Ordinal);
        }
        finally
        {
            Script("unregister-dev-host.ps1");
        }

        foreach (string key in RegistryKeys)
        {
            Assert.Null(Registry.CurrentUser.OpenSubKey(key));
        }

        Assert.False(File.Exists(Path.Combine(Configuration, "host.json")));
        var (denied, afterRemoval, _) = Launch(origin, "--parent-window=0");
        Assert.Equal(77, denied);
        Assert.Contains("ORIGIN_DENIED", Assert.Single(afterRemoval), StringComparison.Ordinal);
    }

    [Fact]
    public void Without_a_browser_argument_the_executable_serves_nothing()
    {
        var (exit, frames, _) = Launch();

        Assert.Equal(64, exit);
        Assert.Empty(frames);
    }

    private static (int ExitCode, List<string> Frames, string Error) Launch(params string[] arguments)
    {
        var start = new ProcessStartInfo(HostPath)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using Process process = Process.Start(start)!;
        var output = new MemoryStream();
        Task copy = process.StandardOutput.BaseStream.CopyToAsync(output);
        Task<string> error = process.StandardError.ReadToEndAsync();
        try
        {
            process.StandardInput.BaseStream.Write(TestData.Framed(TestData.Request("getVersion")));
            process.StandardInput.Close();
        }
        catch (IOException)
        {
            // The host may exit before reading.
        }

        Assert.True(process.WaitForExit(60_000), "The host did not exit.");
        Task.WaitAll(copy, error);
        return (process.ExitCode, TestData.Frames(output.ToArray()), error.Result);
    }

    private static void Script(string name, params string[] arguments)
    {
        var start = new ProcessStartInfo("powershell.exe") { RedirectStandardError = true, RedirectStandardOutput = true };
        foreach (string argument in (string[])["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", Path.Combine(Desktop, "dev", name), .. arguments])
        {
            start.ArgumentList.Add(argument);
        }

        using Process process = Process.Start(start)!;
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        Assert.True(process.WaitForExit(60_000), name);
        Assert.True(process.ExitCode == 0, $"{name}: {output.Result} {error.Result}");
    }
}
