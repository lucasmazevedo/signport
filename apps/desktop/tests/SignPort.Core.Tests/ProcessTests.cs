// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.Text.RegularExpressions;
using SignPort.Contracts;

namespace SignPort.Core.Tests;

/// <summary>The product session and process handlers in a real child process over real pipes.</summary>
public sealed partial class ProcessTests
{
    private const string Secret = "SYNTHETIC-SECRET-7f3a91";

    [Fact]
    public void Output_is_only_frames_and_diagnostics_are_only_records()
    {
        var (exit, output, error) = TestData.RunTestHost(
            TestData.Framed(TestData.Request("getVersion"), $"{{\"protocol\":1,\"x\":\"{Secret}\"}}", TestData.Request("signHash")),
            "serve");

        List<string> frames = TestData.Frames(output);
        Assert.Equal(HostSession.Ok, exit);
        Assert.Equal(3, frames.Count);
        Assert.Contains("\"success\":true", frames[0], StringComparison.Ordinal);
        Assert.Contains("INVALID_MESSAGE", frames[1], StringComparison.Ordinal);
        Assert.Contains("\"success\":false", frames[2], StringComparison.Ordinal);
        AssertSanitized(error);
    }

    [Fact]
    public void Truncated_input_ends_the_process_without_an_answer()
    {
        byte[] input = TestData.Framed(TestData.Request("getVersion"));

        var (exit, output, error) = TestData.RunTestHost(input[..^3], "serve");

        Assert.Equal(HostSession.ProtocolFailure, exit);
        Assert.Empty(output);
        AssertSanitized(error);
    }

    [Fact]
    public void Oversize_input_gets_one_refusal_and_closes()
    {
        var input = new byte[4 + 32];
        BinaryPrimitives.WriteUInt32LittleEndian(input, Protocol.MaxMessageBytes + 1u);

        var (exit, output, error) = TestData.RunTestHost(input, "serve");

        Assert.Equal(HostSession.ProtocolFailure, exit);
        Assert.Contains("INVALID_MESSAGE", Assert.Single(TestData.Frames(output)), StringComparison.Ordinal);
        AssertSanitized(error);
    }

    [Fact]
    public void A_denied_caller_gets_one_correlated_refusal_and_nothing_is_executed()
    {
        var (exit, output, error) = TestData.RunTestHost(
            TestData.Framed(TestData.Request("getVersion"), TestData.Request("getVersion")), "denied");

        string frame = Assert.Single(TestData.Frames(output));
        Assert.Equal(HostSession.Denied, exit);
        Assert.Contains("ORIGIN_DENIED", frame, StringComparison.Ordinal);
        Assert.Contains(TestData.RequestId, frame, StringComparison.Ordinal);
        AssertSanitized(error);
    }

    [Theory]
    [InlineData("throw")]
    [InlineData("throw-thread")]
    public void Unhandled_exceptions_leave_types_only_and_no_stack_dump(string mode)
    {
        var (exit, output, error) = TestData.RunTestHost([], mode, Secret);

        Assert.Equal(ProcessFailures.ExitCode, exit);
        Assert.Empty(output);
        Assert.Contains("ex=System.AggregateException", error, StringComparison.Ordinal);
        Assert.Contains("ex=System.IO.IOException", error, StringComparison.Ordinal);
        AssertSanitized(error);
    }

    [Fact]
    public void Unobserved_task_exceptions_go_through_the_same_sink()
    {
        var (_, output, error) = TestData.RunTestHost([], "unobserved", Secret);

        Assert.Empty(output);
        Assert.Contains("ev=1007", error, StringComparison.Ordinal);
        AssertSanitized(error);
    }

    private static void AssertSanitized(string error)
    {
        Assert.DoesNotContain(Secret, error, StringComparison.Ordinal);
        Assert.All(error.Split('\n', StringSplitOptions.RemoveEmptyEntries), line => Assert.Matches(Record(), line));
    }

    [GeneratedRegex(@"^ev=1[0-9]{3} outcome=[A-Z_]+( rid=[0-9a-f-]{36})?( ex=[A-Za-z0-9_.+`]+ hr=0x[0-9A-F]{8})*$")]
    private static partial Regex Record();
}
