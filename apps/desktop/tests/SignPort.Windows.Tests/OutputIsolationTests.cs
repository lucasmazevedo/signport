// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using SignPort.Core;
using SignPort.Core.Tests;

namespace SignPort.Windows.Tests;

/// <summary>
/// D1 gate: nothing reaches the browser pipe except frames while a native library, loaded after start-up,
/// writes through the shared UCRT, a statically linked CRT and the Win32 standard handles.
/// </summary>
public sealed class OutputIsolationTests
{
    private const string Noise = "SIGNPORT-NATIVE-NOISE";

    [Theory]
    [InlineData("noise_md.dll")]
    [InlineData("noise_mt.dll")]
    public void Native_writes_never_reach_the_pipes(string name)
    {
        string library = Library(name);

        var (exit, output, error) = TestData.RunTestHost(
            TestData.Framed(TestData.Request("getVersion"), TestData.Request("getCapabilities")), "noise", library);

        Assert.Equal(HostSession.Ok, exit);
        Assert.Equal(2, TestData.Frames(output).Count);
        Assert.DoesNotContain(Noise, Encoding.Latin1.GetString(output), StringComparison.Ordinal);
        Assert.DoesNotContain(Noise, error, StringComparison.Ordinal);
        Assert.DoesNotContain("managed noise", error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("noise_md.dll")]
    [InlineData("noise_mt.dll")]
    public void Control_without_isolation_the_same_library_corrupts_the_pipe(string name)
    {
        var (_, output, _) = TestData.RunTestHost(
            TestData.Framed(TestData.Request("getVersion")), "unclaimed", Library(name));

        Assert.Contains(Noise, Encoding.Latin1.GetString(output), StringComparison.Ordinal);
    }

    private static string Library(string name)
    {
        string? directory = Environment.GetEnvironmentVariable("SIGNPORT_NATIVE_TEST_DIR");
        if (directory is null)
        {
            Assert.False(Environment.GetEnvironmentVariable("CI") == "true", "SIGNPORT_NATIVE_TEST_DIR is required in CI.");
            Assert.Skip("Build tests/native/noise.c and set SIGNPORT_NATIVE_TEST_DIR (see README.md).");
        }

        string path = Path.GetFullPath(Path.Combine(directory, name));
        Assert.True(File.Exists(path), path);
        return path;
    }
}
