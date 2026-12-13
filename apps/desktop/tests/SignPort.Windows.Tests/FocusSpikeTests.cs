// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Text.Json;
using SignPort.Core;
using SignPort.Core.Tests;

namespace SignPort.Windows.Tests;

/// <summary>
/// Automated feasibility evidence only: the window runs on its own STA thread while the main thread owns
/// the pipes. Whether it gets the foreground when a browser starts the process is NOT established here.
/// </summary>
public sealed class FocusSpikeTests(ITestOutputHelper log)
{
    [Theory]
    [InlineData("timeout")]
    [InlineData("stdin-end")]
    public async Task The_window_runs_on_an_sta_thread_beside_the_pipe_and_closes(string closedBy)
    {
        var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "SignPort.FocusSpike.exe"))
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
        };
        start.ArgumentList.Add(closedBy == "timeout" ? "--close-after-ms=2000" : "--close-after-ms=60000");

        using Process process = Process.Start(start)!;
        Task<byte[]> output = ReadAll(process.StandardOutput.BaseStream);
        if (closedBy == "stdin-end")
        {
            Thread.Sleep(3000);
            process.StandardInput.Close();
        }

        Assert.True(process.WaitForExit(60_000), "The spike did not exit.");
        process.StandardInput.Dispose();
        Assert.Equal(0, process.ExitCode);
        string frame = Assert.Single(TestData.Frames(await output));
        log.WriteLine($"observed on this machine: {frame}");

        using var report = JsonDocument.Parse(frame);
        Assert.True(report.RootElement.GetProperty("staThread").GetBoolean());
        Assert.True(report.RootElement.GetProperty("shown").GetBoolean());
        Assert.Equal(closedBy, report.RootElement.GetProperty("closedBy").GetString());
    }

    private static async Task<byte[]> ReadAll(Stream stream)
    {
        var buffer = new MemoryStream();
        await stream.CopyToAsync(buffer);
        return buffer.ToArray();
    }
}
