// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;

namespace SignPort.Core.Tests;

public sealed class ArchitectureTests
{
    private static string Desktop => Path.Combine(TestData.RepositoryRoot, "apps", "desktop");

    [Fact]
    public void Product_projects_never_reference_test_projects_or_packages()
    {
        foreach (string project in Directory.EnumerateFiles(Path.Combine(Desktop, "src"), "*.csproj", SearchOption.AllDirectories))
        {
            string text = File.ReadAllText(project);
            Assert.DoesNotContain("tests", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("PackageReference", text, StringComparison.Ordinal);
        }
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

    /// <summary>D2 has a pipeline but no provider, consent or consumer in the product, so nothing can sign.</summary>
    [Fact]
    public void The_host_cannot_reach_a_signing_operation()
    {
        string source = Path.Combine(Desktop, "src");
        foreach (string file in Directory.EnumerateFiles(source, "*.cs", SearchOption.AllDirectories))
        {
            string text = File.ReadAllText(file);
            foreach (string contract in (string[])[
                "ISigningKeys", "ISigningKey", "IConsentPrompt", "IAuthorizationConsumer", "ICertificateCatalog"])
            {
                Assert.DoesNotMatch($@"(class|record|struct)\s+\w+[^{{;]*:[^{{;]*\b{contract}\b", text);
            }

            if (Path.GetFileName(file) != "SigningPipeline.cs")
            {
                Assert.DoesNotContain("new SigningPipeline", text, StringComparison.Ordinal);
            }
        }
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
}
