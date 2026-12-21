// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.RegularExpressions;

namespace SignPort.Core.Tests;

/// <summary>
/// A project-level guard against a critical test class disappearing or being emptied without anyone deciding it (a file
/// truncated by a bad edit or merge would otherwise just make a class vanish and the test count shrink unnoticed). The inventory
/// is read from source, so the Windows test classes are covered by the Linux run too.
/// </summary>
public sealed partial class RequiredTestInventoryTests
{
    private static string Tests => Path.Combine(TestData.RepositoryRoot, "apps", "desktop", "tests");

    private static string InventoryPath => Path.Combine(Tests, "required-tests.txt");

    [GeneratedRegex(@"^\s*\[(Fact|Theory)\b", RegexOptions.CultureInvariant | RegexOptions.Multiline)]
    private static partial Regex TestAttribute();

    private static List<(string Path, string Class, int Minimum)> Entries() =>
    [
        .. File.ReadAllLines(InventoryPath)
            .Select(line => line.Trim())
            .Where(line => line.Length > 0 && !line.StartsWith('#'))
            .Select(line => line.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .Select(parts => (parts[0], parts[1], int.Parse(parts[2], System.Globalization.CultureInfo.InvariantCulture))),
    ];

    [Fact]
    public void Every_critical_test_class_still_exists_with_at_least_its_recorded_number_of_tests()
    {
        foreach ((string path, string name, int minimum) in Entries())
        {
            string file = Path.Combine(Tests, path);
            Assert.True(File.Exists(file), $"{path} is missing");
            string text = File.ReadAllText(file);
            Assert.True(Regex.IsMatch(text, $@"\bclass {name}\b"), $"{name} is not declared in {path}");
            int count = TestAttribute().Count(text);
            Assert.True(count >= minimum, $"{name} has {count} tests, the inventory requires at least {minimum}");
            // A listed test cannot be switched off in place: no skip and no conditional that hides tests.
            Assert.DoesNotContain("Skip" + " =", text, StringComparison.Ordinal);
            Assert.DoesNotContain("#if " + "false", text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void No_test_project_removes_a_source_file_from_its_build()
    {
        foreach (string project in Directory.EnumerateFiles(Tests, "*.csproj", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)))
        {
            Assert.DoesNotContain("Compile Remove", File.ReadAllText(project), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void The_inventory_itself_cannot_be_emptied_or_stripped_of_the_architecture_classes()
    {
        List<(string Path, string Class, int Minimum)> entries = Entries();

        Assert.True(entries.Count >= 9, "the inventory has been reduced");
        foreach (string required in new[] { "ArchitectureTests", "SelectionArchitectureTests", "SelectionServiceTests", "SelectionWindowTests", "RequiredTestInventoryTests" })
        {
            Assert.Contains(entries, entry => entry.Class == required);
        }

        Assert.All(entries, entry => Assert.True(entry.Minimum > 0));
    }

    [Fact]
    public void Every_test_class_of_the_architecture_family_is_in_the_inventory()
    {
        string[] listed = [.. Entries().Select(entry => entry.Class)];

        foreach (string file in Directory.EnumerateFiles(Tests, "*ArchitectureTests.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)))
        {
            Assert.Contains(Path.GetFileNameWithoutExtension(file), listed);
        }
    }
}
