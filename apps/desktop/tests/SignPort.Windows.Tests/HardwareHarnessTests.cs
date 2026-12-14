// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Windows.Automation;
using Microsoft.Win32;
using SignPort.Consent;
using SignPort.Core;
using SignPort.Core.Tests;
using SignPort.Security;

namespace SignPort.Windows.Tests;

/// <summary>
/// The test tooling of plan P2 D7, run with synthetic keys: the harness as a browser would start it up to the
/// consent window, its restrictions, its registration, the probe and the preflight. It contacts no Hub and is
/// no hardware evidence.
/// </summary>
public sealed class HardwareHarnessTests
{
    private const string HostName = "org.signport.hardwareacceptance";

    private static string Desktop => Path.Combine(TestData.RepositoryRoot, "apps", "desktop");

    private static string Tool(string project, string framework) =>
        Path.Combine(Desktop, "tests", project, "bin", "Release", framework, project + ".exe");

    private static string Harness => Path.Combine(Desktop, "tests", "SignPort.HardwareHost", "bin", "Release", "campaign");

    private static string HarnessExecutable => Path.Combine(Harness, "SignPort.HardwareHost.exe");

    private static string Data => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SignPort-HardwareAcceptance");

    [Fact]
    public void The_registered_harness_reaches_real_consent_only_for_its_certificate()
    {
        SyntheticKey.RequireUserStore();
        using SyntheticKey key = SyntheticKey.Cng();
        const string Instance = "01936f3c-0000-7000-8000-0000000000aa";
        using var installation = new Installation("a", "kid-a", Instance, "https://localhost:1");
        using var foreign = new Installation("b", "kid-b", "01936f3c-0000-7000-8000-0000000000bb");
        string origin = $"chrome-extension://{File.ReadAllText(Path.Combine(Desktop, "dev", "extension-id.txt")).Trim()}/";
        Assert.False(Directory.Exists(Data), $"{Data} exists; this test would overwrite a campaign.");
        try
        {
            Register("-Certificate", key.Sha256);
            foreach (string browser in (string[])[@"Google\Chrome", @"Microsoft\Edge"])
            {
                using RegistryKey registered = Registry.CurrentUser.OpenSubKey($@"Software\{browser}\NativeMessagingHosts\{HostName}")!;
                using var manifest = JsonDocument.Parse(File.ReadAllText((string)registered.GetValue(null)!));
                Assert.Equal(origin, Assert.Single(manifest.RootElement.GetProperty("allowed_origins").EnumerateArray()).GetString());
            }

            new TrustStore(Data).Update(_ => installation.Trust);

            // Another certificate: refused before the pipeline, so nothing about the command is looked at.
            string other = Sign(origin, installation, new string('a', 64), answer: null);
            Assert.Contains("DRIVER_UNAVAILABLE", other, StringComparison.Ordinal);

            // The pinned certificate: the real window of the harness process; Cancel ends it with nothing consumed.
            string declined = Sign(origin, installation, key.Sha256, window => ConsentWindow.Press(window, WpfConsentPrompt.CancelId));
            Assert.Contains("CONSENT_DECLINED", declined, StringComparison.Ordinal);

            string log = File.ReadAllText(Path.Combine(Data, "host.log"));
            Assert.Contains("OUTSIDE_CAMPAIGN", log, StringComparison.Ordinal);
            Assert.DoesNotContain("SINTETICO", log, StringComparison.Ordinal);

            // A store edited to name another Hub: refused before any window, so nothing is consumed there.
            new TrustStore(Data).Update(_ => new TrustSnapshot([installation.Record, foreign.Record]));
            string elsewhere = Sign(origin, foreign, key.Sha256, answer: null);
            Assert.Contains("DRIVER_UNAVAILABLE", elsewhere, StringComparison.Ordinal);

            // Only a localhost issuer can be provisioned; one gets past the guard and fails only on the network.
            var (exit, output) = Provision("https://hub.example.org", Instance);
            Assert.True(exit == 64 && output.Contains("Test harness:", StringComparison.Ordinal), output);
            (_, output) = Provision("https://localhost:1", Instance);
            Assert.DoesNotContain("Test harness:", output, StringComparison.Ordinal);

            Register("-Unregister");
            Assert.False(File.Exists(Path.Combine(Data, "session.json")));
            Assert.False(File.Exists(Path.Combine(Data, "trust.json")));
            Assert.Null(Registry.CurrentUser.OpenSubKey($@"Software\Google\Chrome\NativeMessagingHosts\{HostName}"));
        }
        finally
        {
            Register("-Unregister");
            if (Directory.Exists(Data))
            {
                Directory.Delete(Data, recursive: true);
            }
        }
    }

    /// <summary>
    /// The published harness finds the runtime beside the project and nowhere else: not through the variables,
    /// and not in a machine-wide installation, which a CI runner has and a workstation may not.
    /// </summary>
    [Fact]
    public void The_published_harness_uses_only_the_project_runtime()
    {
        bool existed = Directory.Exists(Data);
        string moved = Path.Combine(Path.GetTempPath(), "signport-harness-" + Guid.NewGuid().ToString("N"));
        string pinned = Path.Combine(Desktop, ".dotnet");
        Directory.CreateDirectory(moved);
        try
        {
            // No argument: the harness itself answers with its usage code.
            var (exit, output) = Run(HarnessExecutable, ("DOTNET_ROOT", moved));
            Assert.True(exit == 64, $"{exit}: {output}");

            foreach (string file in Directory.GetFiles(Harness, "*", SearchOption.AllDirectories))
            {
                string copy = Path.Combine(moved, Path.GetRelativePath(Harness, file));
                Directory.CreateDirectory(Path.GetDirectoryName(copy)!);
                File.Copy(file, copy);
            }

            // The same files away from the project: the executable finds no runtime, even when told where one is.
            (exit, output) = Run(Path.Combine(moved, "SignPort.HardwareHost.exe"), ("DOTNET_ROOT", pinned));
            // The apphost's own answer when it finds no runtime to load.
            Assert.True(exit == unchecked((int)0x80008083), $"0x{exit:X8}: {output}");
        }
        finally
        {
            Directory.Delete(moved, recursive: true);
            if (!existed && Directory.Exists(Data))
            {
                Directory.Delete(Data, recursive: true);
            }
        }
    }

    private static (int Exit, string Output) Run(string file, (string Name, string Value) runtime)
    {
        var start = new ProcessStartInfo(file) { RedirectStandardOutput = true, RedirectStandardError = true };
        start.Environment[runtime.Name] = runtime.Value;
        start.Environment[runtime.Name + "_X64"] = runtime.Value;
        using Process process = Process.Start(start)!;
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        Assert.True(process.WaitForExit(60_000), file);
        return (process.ExitCode, output.Result + error.Result);
    }

    [Fact]
    public void The_probe_identifies_the_provider_and_writes_a_checkable_public_record()
    {
        SyntheticKey.RequireUserStore();
        using SyntheticKey key = SyntheticKey.Cng();
        string output = Path.Combine(Path.GetTempPath(), "signport-probe-" + Guid.NewGuid().ToString("N"));
        string probe = Tool("SignPort.HardwareProbe", "net10.0");
        try
        {
            var (providerExit, provider) = Run(probe, "provider", key.Sha256);
            var (signExit, signed) = Run(probe, "sign", key.Sha256, output);

            Assert.True(providerExit == 0 && provider.Contains("CNG provider: ", StringComparison.Ordinal), provider);
            Assert.True(signExit == 0 && signed.Contains("verified: True", StringComparison.Ordinal), signed);
            Assert.DoesNotContain("SINTETICO", provider + signed, StringComparison.Ordinal);
            Assert.Equal(key.Der, File.ReadAllBytes(Path.Combine(output, "certificate.der")));
            Assert.True(key.Verifies(
                File.ReadAllBytes(Path.Combine(output, "digest.bin")), File.ReadAllBytes(Path.Combine(output, "signature.bin"))));
            Assert.Equal(
                ["certificate.der", "digest.bin", "public-key.pem", "signature.bin"],
                Directory.GetFiles(output).Select(Path.GetFileName).Order(StringComparer.Ordinal));
        }
        finally
        {
            if (Directory.Exists(output))
            {
                Directory.Delete(output, recursive: true);
            }
        }
    }

    /// <summary>
    /// An issuer found only in the user's intermediate store, under no trusted root, is still collected: the
    /// chain is material for someone else to judge. A certificate with no local issuer has none.
    /// </summary>
    [Fact]
    public void The_probe_describes_the_chain_without_naming_anyone()
    {
        SyntheticKey.RequireUserStore();
        string probe = Tool("SignPort.HardwareProbe", "net10.0");
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using RSA authorityKey = RSA.Create(2048);
        var authorityRequest = new CertificateRequest(
            $"CN=SIGNPORT SINTETICO CA {Guid.NewGuid():N}", authorityKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        authorityRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        authorityRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using X509Certificate2 authority = authorityRequest.CreateSelfSigned(now.AddDays(-2), now.AddDays(2));
        using X509Certificate2 published = X509CertificateLoader.LoadCertificate(authority.RawData);
        using var intermediates = new X509Store(StoreName.CertificateAuthority, StoreLocation.CurrentUser);
        intermediates.Open(OpenFlags.ReadWrite);
        using SyntheticKey alone = SyntheticKey.Cng();
        using SyntheticKey issued = SyntheticKey.Cng(key =>
        {
            var request = new CertificateRequest(
                "CN=SIGNPORT SINTETICO:00000000000", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using X509Certificate2 certificate = request.Create(authority, now.AddDays(-1), now.AddDays(1), [1, 2, 3]);
            return certificate.CopyWithPrivateKey(key);
        });
        try
        {
            intermediates.Add(published);

            var (aloneExit, none) = Run(probe, "chain", alone.Sha256);
            var (issuedExit, one) = Run(probe, "chain", issued.Sha256);

            Assert.True(aloneExit == 0 && none.Contains("included in readCertificate: 0", StringComparison.Ordinal), none);
            Assert.True(issuedExit == 0 && one.Contains("included in readCertificate: 1", StringComparison.Ordinal), one);
            Assert.Contains("UntrustedRoot", one, StringComparison.Ordinal);
            Assert.Contains("issuer name in CurrentUser/CA: True", one, StringComparison.Ordinal);
            Assert.DoesNotContain("SINTETICO", none + one, StringComparison.Ordinal);
            Assert.DoesNotContain(issued.Sha256, one, StringComparison.Ordinal);
        }
        finally
        {
            intermediates.Remove(published);
        }
    }

    [Fact]
    public void The_preflight_reports_the_machine_without_naming_anyone()
    {
        var (exit, report) = Run("powershell.exe",
            "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", Path.Combine(Desktop, "dev", "hardware-preflight.ps1"));

        Assert.True(exit == 0, report);
        foreach (string item in (string[])["Windows", "OS architecture", ".NET SDK (project)", "Chrome", "Edge", "CurrentUser\\My with key"])
        {
            Assert.Contains(item, report, StringComparison.Ordinal);
        }

        Assert.Contains("10.0.116", report, StringComparison.Ordinal);
        Assert.DoesNotContain("unavailable", report, StringComparison.Ordinal);
        Assert.DoesNotContain(@"\Users\", report, StringComparison.OrdinalIgnoreCase);
    }

    private static (int Exit, string Output) Provision(string issuer, string instance) =>
        Run(HarnessExecutable,
            "trust", "add", "--issuer", issuer, "--instance-id", instance, "--key", "kid=" + new string('A', 43));

    /// <summary>One signHash through a fresh harness process, with the arguments a browser passes.</summary>
    private static string Sign(string origin, Installation installation, string certificate, Action<AutomationElement>? answer)
    {
        JsonNode claims = installation.Claims(certificate);
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        claims["iat"] = now;
        claims["nbf"] = now;
        claims["exp"] = now + 90;
        SignPort.Contracts.SignHashCommand command = installation.Command(claims);
        var payload = new JsonObject
        {
            ["origin"] = command.Origin,
            ["attemptId"] = command.AttemptId,
            ["signedAttributesDigestB64"] = command.SignedAttributesDigestB64,
            ["digestAlgorithm"] = "SHA-256",
            ["signatureAlgorithm"] = command.SignatureAlgorithm,
            ["certificateSha256"] = command.CertificateSha256,
            ["authorization"] = command.Authorization,
        };

        var start = new ProcessStartInfo(HarnessExecutable)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
        };
        // As a browser starts it: without the variables that name a runtime.
        start.Environment.Remove("DOTNET_ROOT");
        start.Environment.Remove("DOTNET_ROOT_X64");
        start.ArgumentList.Add(origin);
        start.ArgumentList.Add("--parent-window=0");
        using Process process = Process.Start(start)!;
        var received = new MemoryStream();
        Task copy = process.StandardOutput.BaseStream.CopyToAsync(received);
        process.StandardInput.BaseStream.Write(TestData.Framed(TestData.Request("signHash", payload.ToJsonString())));
        process.StandardInput.BaseStream.Flush();
        if (answer is not null)
        {
            answer(ConsentWindow.Await(process.Id));
        }

        // The end of the pipe would cancel an open request, so it is closed only after the answer.
        var waited = Stopwatch.StartNew();
        while (received.Length < 4 && waited.Elapsed < TimeSpan.FromSeconds(60) && !process.HasExited)
        {
            Thread.Sleep(50);
        }

        Thread.Sleep(200);
        process.StandardInput.Close();
        Assert.True(process.WaitForExit(60_000), "The harness did not exit.");
        Assert.True(copy.Wait(30_000));
        return Assert.Single(TestData.Frames(received.ToArray()));
    }

    private static void Register(params string[] arguments)
    {
        var (exit, output) = Run("powershell.exe",
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                Path.Combine(Desktop, "tests", "SignPort.HardwareHost", "register-hardware-host.ps1"), .. arguments]);
        Assert.True(exit == 0, output);
    }

    private static (int Exit, string Output) Run(string file, params string[] arguments)
    {
        var start = new ProcessStartInfo(file) { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (string argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using Process process = Process.Start(start)!;
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        Assert.True(process.WaitForExit(120_000), file);
        return (process.ExitCode, output.Result + error.Result);
    }
}
