// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO.Pipes;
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
            Assert.Contains("ev=1000 outcome=OK", error, StringComparison.Ordinal);

            frames = LaunchAsTheBrowserDoes(origin);
            Assert.Equal(3, frames.Count);
            Assert.All(frames.Take(2), frame => Assert.Contains("\"success\":true", frame, StringComparison.Ordinal));

            // The distribution host never serves the legacy inventory to a browser (ADR-0021 O-1), and nothing is signed.
            Assert.DoesNotContain("\"listCertificates\"", frames[0], StringComparison.Ordinal);
            Assert.DoesNotContain("\"readCertificate\"", frames[0], StringComparison.Ordinal);
            Assert.DoesNotContain("\"signHash\"", frames[0], StringComparison.Ordinal);
            Assert.Contains("\"keyProviders\":[]", frames[1], StringComparison.Ordinal);
            Assert.Contains("DRIVER_UNAVAILABLE", frames[2], StringComparison.Ordinal);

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

    /// <summary>
    /// The compiled host serves selectCertificate in protocol 2 beside the trust actions and nowhere else. With an empty trust store every
    /// request is refused before any window and no certificate of the machine is read for the answer.
    /// </summary>
    [Fact]
    public void The_compiled_host_serves_the_selection_in_protocol_2_only_and_refuses_it_without_trust()
    {
        if (Environment.GetEnvironmentVariable("SIGNPORT_ALLOW_REGISTRATION") != "1")
        {
            Assert.False(Environment.GetEnvironmentVariable("CI") == "true", "SIGNPORT_ALLOW_REGISTRATION is required in CI.");
            Assert.Skip("Set SIGNPORT_ALLOW_REGISTRATION=1 to let the test register the host for the current user.");
        }

        string id = File.ReadAllText(Path.Combine(Desktop, "dev", "extension-id.txt")).Trim();
        string origin = $"chrome-extension://{id}/";
        const string Identify = """{"origin":"https://hub.example.invalid","purpose":"identify"}""";
        try
        {
            Script("register-dev-host.ps1", "-HostPath", HostPath);

            List<string> frames = LaunchAsTheBrowserDoes(origin,
            [
                TestData.Request("getCapabilities", protocol: "2"),
                TestData.Request("selectCertificate", Identify, protocol: "2"),
                TestData.Request("selectCertificate", Identify, protocol: "1"),
            ]);

            Assert.Equal(3, frames.Count);
            Assert.Contains("\"selectCertificate\"", frames[0], StringComparison.Ordinal);
            // Refused with nothing disclosed and no window. The helper closes the input right after writing, so the host may see the
            // disconnection first (NATIVE_DISCONNECTED, the fail-closed answer); otherwise the empty store refuses the origin.
            Assert.True(frames[1].Contains("\"success\":false", StringComparison.Ordinal), frames[1]);
            Assert.True(
                frames[1].Contains("INSTANCE_UNTRUSTED", StringComparison.Ordinal)
                    || frames[1].Contains("NATIVE_DISCONNECTED", StringComparison.Ordinal)
                    || frames[1].Contains("INTERNAL_ERROR", StringComparison.Ordinal),
                frames[1]);
            Assert.Contains("INVALID_MESSAGE", frames[2], StringComparison.Ordinal);
            Assert.All(frames, frame => Assert.DoesNotContain("certificateDerB64", frame, StringComparison.Ordinal));
        }
        finally
        {
            Script("unregister-dev-host.ps1");
        }
    }

    [Fact]
    public void Without_a_browser_argument_the_executable_serves_nothing()
    {
        var (exit, frames, _) = Launch();

        Assert.Equal(64, exit);
        Assert.Empty(frames);
    }

    /// <summary>A console launch manages trust and never speaks the protocol.</summary>
    [Fact]
    public void The_command_line_lists_the_empty_trust_store()
    {
        var (exit, frames, _) = Launch("trust", "list");

        Assert.Equal(0, exit);
        Assert.Empty(frames);
    }

    [Fact]
    public void A_startup_hook_from_the_environment_is_not_loaded()
    {
        // With hook support on, a missing hook assembly stops the runtime before Main.
        var (exit, frames, _) = Launch(("DOTNET_STARTUP_HOOKS", @"C:\signport-no-such-hook.dll"));

        Assert.Equal(64, exit);
        Assert.Empty(frames);
    }

    [Theory]
    [InlineData("DOTNET_DbgEnableMiniDump")]
    [InlineData("COMPlus_DbgEnableMiniDump")]
    public void A_configured_runtime_dump_stops_the_host_before_it_reads_anything(string variable)
    {
        var (exit, frames, error) = Launch((variable, "1"), ["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"]);

        Assert.Equal(78, exit);
        Assert.Empty(frames);
        Assert.Contains("RUNTIME_DUMPS_CONFIGURED", error, StringComparison.Ordinal);
    }

    /// <summary>
    /// Chrome and Edge start the host through cmd.exe with named pipes on standard input and output and
    /// no window; standard error is whatever that leaves.
    /// </summary>
    private static List<string> LaunchAsTheBrowserDoes(string origin, string[]? requests = null)
    {
        string name = $"signport-test-{Guid.NewGuid():N}";
        using var input = new NamedPipeServerStream($"{name}-in", PipeDirection.Out, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var output = new NamedPipeServerStream($"{name}-out", PipeDirection.In, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var start = new ProcessStartInfo("cmd.exe")
        {
            Arguments = $@"/d /c """"{HostPath}"" {origin} --parent-window=0 < \\.\pipe\{name}-in > \\.\pipe\{name}-out""",
            UseShellExecute = false,
            CreateNoWindow = true,
        };

        using Process process = Process.Start(start)!;
        Assert.True(
            Task.WaitAll([input.WaitForConnectionAsync(), output.WaitForConnectionAsync()], 30_000),
            "The pipes were not opened.");
        var received = new MemoryStream();
        Task copy = output.CopyToAsync(received);
        input.Write(requests is not null ? TestData.Framed(requests) : TestData.Framed(
            TestData.Request("getVersion"),
            TestData.Request("getCapabilities"),
            TestData.Request("signHash", """{"origin":"https://hub.example.invalid","attemptId":"01936f3c-0000-7000-8000-000000000004","signedAttributesDigestB64":"//0rVG4gB7nrYwgVR0XZn5PfJlNXUS9vUn5kzLY9NAc=","digestAlgorithm":"SHA-256","signatureAlgorithm":"RSA_PKCS1_V1_5","certificateSha256":"0d3c61a18544a97916ff01682072bba0f6ca447cd04e4b64c67075795529a35c","authorization":"eyJhbGciOiJFUzI1NiJ9.eyJzeW50aGV0aWMiOnRydWV9.c3ludGhldGljLXNpZ25hdHVyZQ"}""")));
        input.WaitForPipeDrain();
        input.Dispose();

        Assert.True(process.WaitForExit(60_000), "The host did not exit.");
        Assert.True(copy.Wait(30_000), "The output pipe did not close.");
        Assert.Equal(0, process.ExitCode);
        return TestData.Frames(received.ToArray());
    }

    private static (int ExitCode, List<string> Frames, string Error) Launch(params string[] arguments) =>
        Launch(null, arguments);

    private static (int ExitCode, List<string> Frames, string Error) Launch((string Name, string Value) variable) =>
        Launch(variable, []);

    private static (int ExitCode, List<string> Frames, string Error) Launch((string Name, string Value)? variable, string[] arguments)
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

        if (variable is { } set)
        {
            start.Environment[set.Name] = set.Value;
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
