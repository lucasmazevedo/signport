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
        string provider = Source("SignPort.Cryptography", "SelectionCertificates.cs");

        foreach (string forbidden in new[] { "PasswordBox", "PIN", "ISigningKey", "SignHash", "Pkcs11", "GetRSAPrivateKey", "PrivateKey", "IConsentPrompt" })
        {
            Assert.DoesNotContain(forbidden, window, StringComparison.Ordinal);
            Assert.DoesNotContain(forbidden, provider, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void The_dispatcher_still_does_not_list_the_selection_action()
    {
        Assert.DoesNotContain("selectCertificate", Source("SignPort.Core", "Dispatcher.cs"), StringComparison.Ordinal);
        Assert.DoesNotContain("SelectCertificate", Source("SignPort.Core", "Dispatcher.cs"), StringComparison.Ordinal);
    }
}
