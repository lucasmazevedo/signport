// SPDX-License-Identifier: GPL-3.0-or-later
namespace SignPort.Core.Tests;

/// <summary>
/// The composition boundary of decision O-1: the distribution host composes the refusal as a constant, nothing can turn it off, and
/// the separate hardware acceptance host keeps its own composition. These read the sources, because the property is about what
/// each executable composes and what the shared code can read.
/// </summary>
public sealed class InventoryCompositionTests
{
    private static readonly string Desktop = Path.Combine(TestData.RepositoryRoot, "apps", "desktop");

    private static string Source(params string[] path) => File.ReadAllText(Path.Combine([Desktop, .. path]));

    [Fact]
    public void The_distribution_host_composes_the_refusal_and_no_catalog()
    {
        string program = Source("src", "SignPort.NativeHost", "Program.cs");

        Assert.Contains("InventoryAccess.Refused", program, StringComparison.Ordinal);
        Assert.Contains("certificates: null", program, StringComparison.Ordinal);
        Assert.DoesNotContain("CertificateCatalog", program, StringComparison.Ordinal);
        Assert.DoesNotContain("InventoryAccess.Served", program, StringComparison.Ordinal);
    }

    [Fact]
    public void Nothing_can_turn_the_refusal_off_by_a_file_an_argument_or_the_environment()
    {
        string program = Source("src", "SignPort.NativeHost", "Program.cs");
        string dispatcher = Source("src", "SignPort.Core", "Dispatcher.cs");

        Assert.Equal(1, program.Split("InventoryAccess.Refused").Length - 1);
        Assert.DoesNotContain("GetEnvironmentVariable", dispatcher, StringComparison.Ordinal);
        Assert.DoesNotContain("File.", dispatcher, StringComparison.Ordinal);
        Assert.DoesNotContain("arguments", dispatcher, StringComparison.Ordinal);
        // The only inputs of the policy are the two constructor parameters, and nothing builds the enum from text.
        Assert.DoesNotContain("Enum.Parse", dispatcher, StringComparison.Ordinal);
        Assert.DoesNotContain("InventoryAccess", Source("src", "SignPort.Core", "CallerPolicy.cs"), StringComparison.Ordinal);
        Assert.DoesNotContain("InventoryAccess", Source("src", "SignPort.Core", "HostSession.cs"), StringComparison.Ordinal);
    }

    [Fact]
    public void The_hardware_acceptance_host_keeps_its_own_composition_and_the_product_knows_nothing_of_it()
    {
        string harness = Source("tests", "SignPort.HardwareHost", "Program.cs");

        Assert.DoesNotContain("InventoryAccess.Refused", harness, StringComparison.Ordinal);
        foreach (string file in Directory.EnumerateFiles(Path.Combine(Desktop, "src"), "*.cs", SearchOption.AllDirectories))
        {
            string text = File.ReadAllText(file);
            Assert.DoesNotContain("hardwareacceptance", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("HardwareHost", text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Only_the_distribution_host_builds_a_dispatcher_and_only_the_signing_services_build_a_catalog()
    {
        foreach (string file in Directory.EnumerateFiles(Path.Combine(Desktop, "src"), "*.cs", SearchOption.AllDirectories))
        {
            string relative = Path.GetRelativePath(Path.Combine(Desktop, "src"), file).Replace('\\', '/');
            string text = File.ReadAllText(file);
            if (relative is not ("SignPort.NativeHost/Program.cs" or "SignPort.Core/Dispatcher.cs"))
            {
                Assert.DoesNotContain("new Dispatcher(", text, StringComparison.Ordinal);
                Assert.DoesNotContain("InventoryAccess", text, StringComparison.Ordinal);
            }

            // The selection provider (ADR-0021) lists certificates for the native window only, after consent;
            // it answers no browser request and nothing wires the service to the dispatcher (SelectionArchitectureTests).
            if (relative is not ("SignPort.Core/Signing.cs" or "SignPort.Cryptography/SelectionCertificates.cs"))
            {
                Assert.DoesNotContain("new CertificateCatalog(", text, StringComparison.Ordinal);
            }
        }
    }

    [Fact]
    public void The_hardware_acceptance_host_still_composes_a_catalog_and_never_names_the_refusal()
    {
        string harness = Source("tests", "SignPort.HardwareHost", "Program.cs");

        Assert.Contains("new CertificateCatalog(", harness, StringComparison.Ordinal);
        Assert.DoesNotContain("InventoryAccess", harness, StringComparison.Ordinal);
    }

    [Fact]
    public void Only_the_native_host_executable_composes_the_refusal()
    {
        foreach (string file in Directory.EnumerateFiles(Path.Combine(Desktop, "src"), "*.cs", SearchOption.AllDirectories))
        {
            string name = Path.GetFileName(file);
            if (name is "Dispatcher.cs" or "Program.cs")
            {
                continue;
            }

            Assert.DoesNotContain("InventoryAccess.", File.ReadAllText(file), StringComparison.Ordinal);
        }
    }
}
