// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.Diagnostics;
using System.Text;

namespace SignPort.Core.Tests;

internal static class TestData
{
    public const string RequestId = "01936f3c-0000-7000-8000-00000000000b";

    public static string RepositoryRoot { get; } = FindRoot();

    public static string Request(string action, string payload = "{}", string protocol = "1") =>
        $$"""{"protocol":{{protocol}},"requestId":"{{RequestId}}","action":"{{action}}","payload":{{payload}}}""";

    public static byte[] Framed(params string[] messages) => Framed([.. messages.Select(Encoding.UTF8.GetBytes)]);

    public static byte[] Framed(byte[][] messages)
    {
        var stream = new MemoryStream();
        foreach (byte[] message in messages)
        {
            var prefix = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(prefix, message.Length);
            stream.Write(prefix);
            stream.Write(message);
        }

        return stream.ToArray();
    }

    /// <summary>Splits a host output stream into frames; fails on any byte that is not part of one.</summary>
    public static List<string> Frames(byte[] output)
    {
        var frames = new List<string>();
        var stream = new MemoryStream(output);
        while (true)
        {
            FrameStatus status = Frame.Read(stream, out byte[] message);
            if (status == FrameStatus.End)
            {
                return frames;
            }

            Assert.Equal(FrameStatus.Message, status);
            frames.Add(new UTF8Encoding(false, true).GetString(message));
        }
    }

    public static (int ExitCode, byte[] Output, string Error) RunTestHost(byte[] input, params string[] arguments)
    {
        string dotnet = Environment.GetEnvironmentVariable("DOTNET_ROOT") is { } root
            ? Path.Combine(root, OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet")
            : "dotnet";
        var start = new ProcessStartInfo(dotnet)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "SignPort.TestHost.dll"));
        foreach (string argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using Process process = Process.Start(start)!;
        var output = new MemoryStream();
        Task copy = process.StandardOutput.BaseStream.CopyToAsync(output);
        Task<string> error = process.StandardError.ReadToEndAsync();
        try
        {
            process.StandardInput.BaseStream.Write(input);
            process.StandardInput.Close();
        }
        catch (IOException)
        {
            // The host may exit before reading everything.
        }

        if (!process.WaitForExit(60_000))
        {
            process.Kill(entireProcessTree: true);
            Assert.Fail("The test host did not exit.");
        }

        Task.WaitAll(copy, error);
        return (process.ExitCode, output.ToArray(), error.Result);
    }

    private static string FindRoot()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (Directory.Exists(Path.Combine(directory.FullName, "packages", "protocol")))
            {
                return directory.FullName;
            }
        }

        throw new InvalidOperationException("Repository root not found.");
    }
}
