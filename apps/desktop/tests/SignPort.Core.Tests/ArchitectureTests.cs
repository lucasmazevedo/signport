// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;

namespace SignPort.Core.Tests;

public sealed class ArchitectureTests
{
    private static string Desktop => Path.Combine(TestData.RepositoryRoot, "apps", "desktop");

    private static IEnumerable<string> Sources() => Directory
        .EnumerateFiles(Path.Combine(Desktop, "src"), "*.cs", SearchOption.AllDirectories)
        .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal));

    [Fact]
    public void Product_projects_never_reference_test_projects_or_packages()
    {
        foreach (string project in Directory.EnumerateFiles(Path.Combine(Desktop, "src"), "*.csproj", SearchOption.AllDirectories))
        {
            string text = File.ReadAllText(project);
            Assert.DoesNotContain("tests", text, StringComparison.OrdinalIgnoreCase);
            // The one approved product package (plan P2 §3), in the project that owns the providers.
            string[] packages = [.. text.Split('\n').Where(l => l.Contains("PackageReference", StringComparison.Ordinal)).Select(l => l.Trim())];
            Assert.Equal(
                Path.GetFileName(project) == "SignPort.Cryptography.csproj" ? ["<PackageReference Include=\"Pkcs11Interop\" />"] : [],
                packages);
        }
    }

    /// <summary>Plan P2 §4.3: the only login in the product takes a null PIN, and no product code names one.</summary>
    [Fact]
    public void Product_code_has_no_path_for_an_application_supplied_PIN()
    {
        var logins = new List<string>();
        foreach (string file in Sources())
        {
            string text = File.ReadAllText(file);
            logins.AddRange(text.Split('\n').Where(l => l.Contains("Login(", StringComparison.Ordinal))
                .Select(l => $"{Path.GetFileName(file)}: {l.Trim()}"));
            foreach (string banned in (string[])["InitPin", "SetPin(", "InitToken", "UserPin", "CKU_SO"])
            {
                Assert.DoesNotContain(banned, text, StringComparison.OrdinalIgnoreCase);
            }

            // A parameter or member that would hold a PIN; "PinCancelled" and the like are provider error names.
            Assert.DoesNotMatch(@"(?i)\b(string|char\[\]|byte\[\])\??\s+pin\b", text);
        }

        Assert.Equal(["Pkcs11Keys.cs: session.Login(CKU.CKU_USER, (byte[]?)null);"], logins);

        // The product reaches the provider only through its own list, and no listed module may skip the path check.
        foreach (string file in Sources())
        {
            string text = File.ReadAllText(file);
            Assert.Equal(
                Count(text, "new Pkcs11Provider(Pkcs11Modules.Verified)"), Count(text, "new Pkcs11Provider("));
            if (Path.GetFileName(file) is not ("Pkcs11Modules.cs" or "Pkcs11Keys.cs"))
            {
                Assert.DoesNotContain("SessionAuthenticatedByCaller", text, StringComparison.Ordinal);
            }
        }

        static int Count(string text, string part) => text.Split(part).Length - 1;
    }

    /// <summary>A fail-fast message reaches the Windows event log whatever the process does.</summary>
    [Fact]
    public void Product_code_never_fails_fast_with_a_message()
    {
        foreach (string file in Directory.EnumerateFiles(Path.Combine(Desktop, "src"), "*.cs", SearchOption.AllDirectories))
        {
            string text = File.ReadAllText(file);
            foreach (string call in (string[])["FailFast(", "Debug.Fail(", "Trace.Fail(", "Trace.Assert("])
            {
                Assert.DoesNotContain(call, text, StringComparison.Ordinal);
            }
        }
    }

    /// <summary>The stage gate: hardware evidence is missing, so the host composes no signer.</summary>
    [Fact]
    public void Operational_signing_is_closed_and_has_no_switch()
    {
        Assert.False(StageGates.OperationalSigning);
        foreach (string file in Sources())
        {
            string text = File.ReadAllText(file);
            Assert.DoesNotContain("OperationalSigning =", text, StringComparison.Ordinal);
            if (Path.GetFileName(file) is not ("Signing.cs" or "Program.cs"))
            {
                Assert.DoesNotContain("SigningServices", text, StringComparison.Ordinal);
                Assert.DoesNotContain("new SigningPipeline", text, StringComparison.Ordinal);
            }
        }

        string program = File.ReadAllText(Path.Combine(Desktop, "src", "SignPort.NativeHost", "Program.cs"));
        Assert.Contains("StageGates.OperationalSigning\n            ? SigningServices.Create(", program.ReplaceLineEndings("\n"), StringComparison.Ordinal);
    }

    /// <summary>
    /// Plan P2 D7: the hardware harness composes the real parts and replaces none, so it can never approve,
    /// consume or sign by itself; the product knows nothing about it.
    /// </summary>
    [Fact]
    public void The_hardware_harness_composes_the_real_pipeline_and_stays_out_of_the_product()
    {
        string harness = File.ReadAllText(Path.Combine(Desktop, "tests", "SignPort.HardwareHost", "Program.cs"));
        Assert.Contains("SigningServices.Create(", harness, StringComparison.Ordinal);
        Assert.Contains("new WpfConsentPrompt(", harness, StringComparison.Ordinal);
        Assert.Contains("TrustProvisioner.CreateHandler", harness, StringComparison.Ordinal);
        foreach (string replaced in (string[])[
            "IConsentPrompt", "IAuthorizationConsumer", "ISigningKey", "new SigningPipeline", "Pkcs11", "OperationalSigning =",
            "SocketsHttpHandler", "ServerCertificateCustomValidationCallback", "RemoteCertificateValidationCallback",
            "ConnectCallback", "DangerousAcceptAny"])
        {
            Assert.DoesNotContain(replaced, harness, StringComparison.Ordinal);
        }

        foreach (string file in Directory.EnumerateFiles(Path.Combine(Desktop, "src"), "*", SearchOption.AllDirectories))
        {
            string text = File.ReadAllText(file);
            Assert.DoesNotContain("HardwareHost", text, StringComparison.Ordinal);
            Assert.DoesNotContain("hardwareacceptance", text, StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>
    /// P3-D5 prerequisites §1(d): there is no offline or deferred consumption. One type speaks to the Hub, the product
    /// composes only that one, it keeps nothing on disk, and no other place can produce a confirmed consumption.
    /// </summary>
    [Fact]
    public void Consumption_is_online_only()
    {
        foreach (string file in Sources())
        {
            string name = Path.GetFileName(file);
            string text = File.ReadAllText(file);
            if (name is not "HttpConsumeClient.cs")
            {
                Assert.DoesNotMatch(@":\s*(\w+,\s*)*IAuthorizationConsumer\b[^?]", text);
            }

            if (name is not ("HttpConsumeClient.cs" or "SigningPipeline.cs"))
            {
                Assert.DoesNotContain("ConsumeOutcome.Consumed", text, StringComparison.Ordinal);
            }

            if (name is not "Signing.cs")
            {
                Assert.DoesNotContain("new SigningPipeline", text, StringComparison.Ordinal);
                Assert.DoesNotContain("new HttpConsumeClient", text, StringComparison.Ordinal);
            }
        }

        string client = File.ReadAllText(Path.Combine(Desktop, "src", "SignPort.Security", "HttpConsumeClient.cs"));
        foreach (string kept in (string[])["File.", "Directory.", "FileStream", "Registry"])
        {
            Assert.DoesNotContain(kept, client, StringComparison.Ordinal);
        }

        Assert.Contains("new HttpConsumeClient(transport)", File.ReadAllText(Path.Combine(Desktop, "src", "SignPort.Core", "Signing.cs")), StringComparison.Ordinal);
    }

    /// <summary>Plan P2 §6.6: one type opens private keys; nothing exports them, handles a PIN or hashes again.</summary>
    [Fact]
    public void Private_keys_are_reached_in_one_place_and_never_exported()
    {
        foreach (string file in Sources())
        {
            string text = File.ReadAllText(file);
            if (Path.GetFileName(file) is not ("SigningKeys.cs" or "Pkcs11Keys.cs"))
            {
                foreach (string call in (string[])["PrivateKey(", "CngKey.", "CspParameters", "SafeNCryptKeyHandle", "CKO_PRIVATE_KEY", "CKM."])
                {
                    Assert.False(
                        text.Replace("WithPrivateKey(", "", StringComparison.Ordinal).Contains(call, StringComparison.Ordinal),
                        $"{Path.GetFileName(file)} uses {call}");
                }
            }

            foreach (string banned in (string[])[
                "ExportPkcs8PrivateKey", "ExportRSAPrivateKey", "ExportEncryptedPkcs8", "ExportParameters(true", "ExportCspBlob",
                "X509ContentType.P", "SignData(", "SmartCardPin", "NCRYPT_PIN", "PinProperty", "C_Login",
                "ServerCertificateCustomValidationCallback", "RemoteCertificateValidationCallback", "DangerousAcceptAny",
                "ConnectCallback"])
            {
                Assert.DoesNotContain(banned, text, StringComparison.Ordinal);
            }
        }
    }

    /// <summary>
    /// Plan P3 §6.2 code boundary: the browser trust path (dispatcher, trust actions, removal window) reaches no
    /// provisioning verb, no key registration and no HTTP client, and can only read or shrink the store.
    /// </summary>
    [Fact]
    public void The_browser_trust_path_cannot_add_trust_or_reach_the_network()
    {
        foreach (string file in (string[])[
            Path.Combine("SignPort.Core", "TrustActions.cs"),
            Path.Combine("SignPort.Core", "Dispatcher.cs"),
            Path.Combine("SignPort.Consent", "WpfTrustRemovalPrompt.cs")])
        {
            string text = File.ReadAllText(Path.Combine(Desktop, "src", file));
            foreach (string banned in (string[])[
                "TrustProvisioner", "TrustCommandLine", "AddAsync", "AddKeysAsync", "PinAsync", "Http", "Socket", "WebRequest",
                "Thumbprint", "Process.Start"])
            {
                Assert.False(text.Contains(banned, StringComparison.Ordinal), $"{file} names {banned}");
            }
        }

        // One write, and what it writes is the stored list filtered: nothing is ever added.
        string actions = File.ReadAllText(Path.Combine(Desktop, "src", "SignPort.Core", "TrustActions.cs"));
        Assert.Equal(1, actions.Split("store.Update(").Length - 1);
        Assert.Equal(1, actions.Split("new TrustSnapshot(").Length - 1);
        Assert.Contains("return new TrustSnapshot([.. snapshot.Instances.Where(i => !ReferenceEquals(i, current[0]))]);", actions, StringComparison.Ordinal);
        Assert.Equal(
            [typeof(Security.TrustStore), typeof(ITrustRemovalPrompt), typeof(HostLog)],
            typeof(TrustActions).GetConstructors().Single().GetParameters().Select(p => p.ParameterType));
        Assert.DoesNotContain(
            typeof(Dispatcher).GetConstructors().Single().GetParameters(),
            p => p.ParameterType == typeof(Func<HttpMessageHandler>) || p.ParameterType == typeof(Security.TrustProvisioner));
    }

    /// <summary>The trust command stays reachable only when no browser started the process (P2-D6 for everything but removal).</summary>
    [Fact]
    public void A_browser_launch_never_reaches_the_trust_command()
    {
        string program = File.ReadAllText(Path.Combine(Desktop, "src", "SignPort.NativeHost", "Program.cs")).ReplaceLineEndings("\n");
        int gate = program.IndexOf("if (!CallerPolicy.IsBrowserLaunch(arguments))", StringComparison.Ordinal);
        int provision = program.IndexOf("return Provision(arguments, streams, log);", StringComparison.Ordinal);
        int browser = program.IndexOf("if (CrashReporting.RuntimeDumpConfigured())", StringComparison.Ordinal);
        Assert.True(gate > 0 && gate < provision && provision < browser, "the trust command must sit inside the non-browser branch");
        Assert.Equal(1, program.Split("Provision(arguments").Length - 1);
        Assert.Equal(1, program.Split("TrustCommandLine.RunAsync(").Length - 1);
        Assert.Contains(
            "return new TrustActions(new TrustStore(DataDirectory()), new WpfTrustRemovalPrompt(ParentWindow(arguments)), log);",
            program, StringComparison.Ordinal);
        // The only product code that names the provisioner outside its own file: the trust command and the transport factory.
        foreach (string file in Sources())
        {
            string name = Path.GetFileName(file);
            if (name is not ("TrustProvisioner.cs" or "TrustCommandLine.cs" or "Program.cs" or "Signing.cs"))
            {
                Assert.DoesNotContain("TrustProvisioner", File.ReadAllText(file), StringComparison.Ordinal);
            }

            // The trust store has two writers: the operator's provisioner and the browser's removal filter.
            if (name is not ("TrustProvisioner.cs" or "TrustActions.cs" or "TrustStore.cs"))
            {
                Assert.DoesNotContain(".Update(", File.ReadAllText(file), StringComparison.Ordinal);
            }
        }

        Assert.Contains("TrustProvisioner.CreateHandler)", program, StringComparison.Ordinal);
        Assert.DoesNotContain("new TrustProvisioner(", program, StringComparison.Ordinal);
    }

    [Fact]
    public void The_development_extension_id_is_derived_from_the_committed_key_and_absent_from_the_product()
    {
        byte[] key = Convert.FromBase64String(File.ReadAllText(Path.Combine(Desktop, "dev", "extension-key.pub.b64")).Trim());
        string derived = new([.. Convert.ToHexStringLower(SHA256.HashData(key))[..32]
            .Select(c => (char)('a' + Convert.ToInt32(c.ToString(), 16)))]);
        string id = File.ReadAllText(Path.Combine(Desktop, "dev", "extension-id.txt")).Trim();

        Assert.Equal(derived, id);
        foreach (string file in Directory.EnumerateFiles(Path.Combine(Desktop, "src"), "*", SearchOption.AllDirectories))
        {
            Assert.DoesNotContain(id, File.ReadAllText(file), StringComparison.Ordinal);
        }
    }

    private static string Slice(string text, string from, string to)
    {
        int start = text.IndexOf(from, StringComparison.Ordinal);
        int end = text.IndexOf(to, start + from.Length, StringComparison.Ordinal);
        Assert.True(start >= 0 && end > start, $"{from} .. {to}");
        return text[start..end];
    }

    /// <summary>
    /// ADR-0019: the release gate is the last step of the pipeline, after everything that takes time, and only the
    /// operator command can migrate or recover a store.
    /// </summary>
    [Fact]
    public void The_release_gate_is_the_last_step_and_only_the_operator_command_migrates_or_recovers()
    {
        string pipeline = File.ReadAllText(Path.Combine(Desktop, "src", "SignPort.Core", "SigningPipeline.cs")).ReplaceLineEndings("\n");
        Assert.Equal(1, pipeline.Split("gate.Decide(").Length - 1);
        int sign = pipeline.IndexOf("key.SignHash(", StringComparison.Ordinal);
        int verify = pipeline.IndexOf("publicKey.VerifyHash(", StringComparison.Ordinal);
        int decide = pipeline.IndexOf("gate.Decide(", StringComparison.Ordinal);
        Assert.True(0 < sign && sign < verify && verify < decide, "the gate follows SignHash and its verification");
        // After the decision nothing else judges the result: no deadline, no expiry, no second look at the store.
        string afterGate = pipeline[decide..];
        foreach (string banned in (string[])["Stop(", "Revoked(", "trust()", "time.GetUtcNow", "Now()"])
        {
            Assert.DoesNotContain(banned, Slice(afterGate, "gate.Decide(", "private bool Revoked("), StringComparison.Ordinal);
        }

        Assert.Contains("new TrustReleaseGate(trust, TrustReleaseGate.Deadline)", File.ReadAllText(Path.Combine(Desktop, "src", "SignPort.Core", "Signing.cs")), StringComparison.Ordinal);
        Assert.Equal(TimeSpan.FromSeconds(3), TrustReleaseGate.Deadline);

        // Reading and the gate never write; the verbs of the operator are reachable from the command line only.
        string store = File.ReadAllText(Path.Combine(Desktop, "src", "SignPort.Security", "TrustStore.cs"));
        foreach (string reading in (string[])[
            Slice(store, "public bool Authorize(", "public MigrationOutcome Migrate("),
            Slice(store, "private TrustSnapshot ReadSnapshot(", "private static TrustSnapshot Reconcile("),
            Slice(store, "public TrustSnapshot Load()", "public void Update(")])
        {
            foreach (string write in (string[])["Replace(", "WriteAnchor(", "WriteStore(", "File.Delete(", "File.Move("])
            {
                Assert.DoesNotContain(write, reading, StringComparison.Ordinal);
            }
        }

        foreach (string file in Sources())
        {
            string name = Path.GetFileName(file);
            string text = File.ReadAllText(file);
            if (name is not ("TrustStore.cs" or "TrustCommandLine.cs"))
            {
                Assert.DoesNotContain(".Migrate(", text, StringComparison.Ordinal);
                Assert.DoesNotContain(".Recover(", text, StringComparison.Ordinal);
            }

            if (name is not ("TrustStore.cs" or "ReleaseGate.cs" or "DisclosureGate.cs"))
            {
                Assert.DoesNotContain(".Authorize(", text, StringComparison.Ordinal);
            }
        }
    }
}
