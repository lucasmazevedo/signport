// SPDX-License-Identifier: GPL-3.0-or-later
namespace SignPort.Core.Tests;

/// <summary>
/// The selection service is isolated until a separate authorization wires it (ADR-0022 stage 3): no production entry point
/// reaches it, it cannot sign or ask for a PIN, and no browser path enumerates certificates.
/// </summary>
public sealed class SelectionArchitectureTests
{
    private static string Source(params string[] path) =>
        File.ReadAllText(Path.Combine([TestData.RepositoryRoot, "apps", "desktop", "src", .. path]));

    [Theory]
    [InlineData("SignPort.Core", "Dispatcher.cs")]
    [InlineData("SignPort.Core", "HostSession.cs")]
    [InlineData("SignPort.Core", "SigningPipeline.cs")]
    [InlineData("SignPort.NativeHost", "Program.cs")]
    public void No_production_entry_point_reaches_the_selection_service_or_its_window(params string[] path)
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
    public void The_dispatcher_still_does_not_list_the_selection_action()
    {
        Assert.DoesNotContain("selectCertificate", Source("SignPort.Core", "Dispatcher.cs"), StringComparison.Ordinal);
        Assert.DoesNotContain("SelectCertificate", Source("SignPort.Core", "Dispatcher.cs"), StringComparison.Ordinal);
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

    [Fact]
    public void No_product_file_other_than_the_four_owners_names_a_selection_service_type()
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
                Assert.False(System.Text.RegularExpressions.Regex.IsMatch(text, $@"\b{type}\b"), $"{relative} names {type}");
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
