// SPDX-License-Identifier: GPL-3.0-or-later
namespace SignPort.Core.Tests;

/// <summary>
/// The selection service is wired in exactly two places (the dispatcher that serves it and the composition root that builds it),
/// by explicit allowance: the signing path and the session never reach it, it cannot sign or ask for a PIN, and no browser path
/// enumerates certificates as a fallback.
/// </summary>
public sealed class SelectionArchitectureTests
{
    private static string Source(params string[] path) =>
        File.ReadAllText(Path.Combine([TestData.RepositoryRoot, "apps", "desktop", "src", .. path]));

    [Theory]
    [InlineData("SignPort.Core", "HostSession.cs")]
    [InlineData("SignPort.Core", "SigningPipeline.cs")]
    public void The_session_and_the_signing_pipeline_never_reach_the_selection_service_or_its_window(params string[] path)
    {
        string source = Source(path);

        foreach (string name in new[] { "SelectionService", "WpfSelectionPrompt", "ISelectionPrompt", "ISelectionProvider", "CatalogSelectionProvider", "DisclosureGate" })
        {
            Assert.DoesNotContain(name, source, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void The_window_asks_for_no_pin_and_opens_no_key()
    {
        string window = Source("SignPort.Consent", "WpfSelectionPrompt.cs");
        // WithPrivateKey is the store's metadata listing (no key is opened), as in the rule of the other architecture tests.
        string provider = Source("SignPort.Cryptography", "SelectionCertificates.cs").Replace("WithPrivateKey(", "", StringComparison.Ordinal);

        foreach (string forbidden in new[] { "PasswordBox", "PIN", "ISigningKey", "SignHash", "Pkcs11", "GetRSAPrivateKey", "PrivateKey", "IConsentPrompt" })
        {
            Assert.DoesNotContain(forbidden, window, StringComparison.Ordinal);
            Assert.DoesNotContain(forbidden, provider, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void The_disclosure_gate_is_the_only_other_reader_of_the_store_under_its_lock_and_never_writes()
    {
        string gate = Source("SignPort.Core", "DisclosureGate.cs");

        Assert.Equal(1, gate.Split(".Authorize(").Length - 1);
        foreach (string write in new[] { ".Update(", ".Migrate(", ".Recover(", "File.", "WriteAnchor(", "WriteStore(" })
        {
            Assert.DoesNotContain(write, gate, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void The_dispatcher_names_only_the_service_and_its_command_and_outcome_and_lists_the_action_only_when_it_is_served()
    {
        string dispatcher = Source("SignPort.Core", "Dispatcher.cs");

        foreach (string forbidden in new[] { "WpfSelectionPrompt", "ISelectionPrompt", "ISelectionProvider", "CatalogSelectionProvider", "DisclosureGate", "SelectionResults" })
        {
            Assert.DoesNotContain(forbidden, dispatcher, StringComparison.Ordinal);
        }

        // The capability listing, the case and the refusal tag are the only mentions; the first two sit behind the one condition that requires the service.
        Assert.Equal(3, dispatcher.Split("Actions.SelectCertificate").Length - 1);
        Assert.Contains("case Actions.SelectCertificate when Selects && protocol == Protocol.TrustVersion:", dispatcher, StringComparison.Ordinal);
        Assert.Contains("private bool Selects => trust is not null && selection is not null;", dispatcher, StringComparison.Ordinal);
    }

    [Fact]
    public void The_selection_branch_of_the_dispatcher_has_no_enumeration_signing_or_key_fallback()
    {
        string dispatcher = Source("SignPort.Core", "Dispatcher.cs");
        int start = dispatcher.IndexOf("private byte[] Select(", StringComparison.Ordinal);
        int end = dispatcher.IndexOf("private static void WriteList(", StringComparison.Ordinal);
        Assert.True(start > 0 && end > start);
        string branch = dispatcher[start..end];

        foreach (string forbidden in new[] { "certificates", "signer", "ListCertificates", "ReadCertificate", "SignHash", "Chain(", "List(", "Find(" })
        {
            Assert.DoesNotContain(forbidden, branch, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void The_composition_root_builds_the_service_only_from_the_catalog_provider_and_the_selection_window_beside_the_trust_actions()
    {
        string program = Source("SignPort.NativeHost", "Program.cs");

        Assert.Contains("trust is null", program, StringComparison.Ordinal);
        Assert.Equal(1, program.Split("new SelectionService(").Length - 1);
        Assert.Equal(1, program.Split("new CatalogSelectionProvider(").Length - 1);
        Assert.Equal(1, program.Split("new WpfSelectionPrompt(").Length - 1);
        Assert.DoesNotContain("selectCertificate", program, StringComparison.Ordinal);
        Assert.DoesNotContain("DisclosureGate", program, StringComparison.Ordinal);
    }

    private static readonly string[] SelectionTypes =
    [
        "SelectionService", "WpfSelectionPrompt", "ISelectionPrompt", "ISelectionProvider", "CatalogSelectionProvider", "DisclosureGate",
        "SelectionCommand", "SelectionOutcome", "SelectionResults", "SelectionText", "SelectionOffer", "SelectionRequest",
    ];

    private static readonly string[] Owners =
    [
        "SignPort.Core/Selection.cs", "SignPort.Core/DisclosureGate.cs", "SignPort.Cryptography/SelectionCertificates.cs", "SignPort.Consent/WpfSelectionPrompt.cs",
    ];

    /// <summary>The only other files that may name a selection type, and exactly which: the dispatcher serves the service, the composition root builds it.</summary>
    private static readonly Dictionary<string, string[]> Allowances = new()
    {
        ["SignPort.Core/Dispatcher.cs"] = ["SelectionService", "SelectionCommand", "SelectionOutcome"],
        ["SignPort.NativeHost/Program.cs"] = ["SelectionService", "WpfSelectionPrompt", "CatalogSelectionProvider"],
    };

    [Fact]
    public void No_product_file_other_than_the_four_owners_and_the_two_allowances_names_a_selection_service_type()
    {
        string root = Path.Combine(TestData.RepositoryRoot, "apps", "desktop", "src");
        int scanned = 0;
        foreach (string file in Directory.EnumerateFiles(root, "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)))
        {
            scanned++;
            string relative = Path.GetRelativePath(root, file).Replace('\\', '/');
            if (Owners.Contains(relative))
            {
                continue;
            }

            string text = File.ReadAllText(file);
            foreach (string type in SelectionTypes)
            {
                bool allowed = Allowances.TryGetValue(relative, out string[]? names) && names.Contains(type);
                Assert.True(allowed || !System.Text.RegularExpressions.Regex.IsMatch(text, $@"\b{type}\b"), $"{relative} names {type}");
            }
        }

        Assert.True(scanned > 20, "the scan must cover the product sources");
        // An owner cannot hand the types to another file through an alias or an initializer that runs at load.
        foreach (string owner in Owners)
        {
            string ownerText = File.ReadAllText(Path.Combine(root, owner));
            Assert.DoesNotContain("global using", ownerText, StringComparison.Ordinal);
            Assert.DoesNotContain("ModuleInitializer", ownerText, StringComparison.Ordinal);
        }

        Assert.All(Owners, owner => Assert.True(File.Exists(Path.Combine(root, owner)), owner));
    }

    [Fact]
    public void The_actions_the_dispatcher_serves_never_include_the_selection_action()
    {
        string root = Path.Combine(TestData.RepositoryRoot, "apps", "desktop", "src");
        foreach (string file in Directory.EnumerateFiles(Path.Combine(root, "SignPort.NativeHost"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)))
        {
            Assert.DoesNotContain("selectCertificate", File.ReadAllText(file), StringComparison.Ordinal);
        }
    }
}
