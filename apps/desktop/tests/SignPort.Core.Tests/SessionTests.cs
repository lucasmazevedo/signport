// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;
using SignPort.Contracts;

namespace SignPort.Core.Tests;

public sealed class SessionTests
{
    private const string SignHash = """
        {"origin":"https://hub.example.invalid","attemptId":"01936f3c-0000-7000-8000-000000000004","signedAttributesDigestB64":"//0rVG4gB7nrYwgVR0XZn5PfJlNXUS9vUn5kzLY9NAc=","digestAlgorithm":"SHA-256","signatureAlgorithm":"RSA_PKCS1_V1_5","certificateSha256":"0d3c61a18544a97916ff01682072bba0f6ca447cd04e4b64c67075795529a35c","authorization":"eyJhbGciOiJFUzI1NiJ9.eyJzeW50aGV0aWMiOnRydWV9.c3ludGhldGljLXNpZ25hdHVyZQ"}
        """;

    /// <summary>The end of the pipe is seen while a request is being served and cancels it.</summary>
    [Fact]
    public async Task Closing_the_pipe_cancels_the_operation_in_progress()
    {
        using var server = new AnonymousPipeServerStream(PipeDirection.Out);
        using var client = new AnonymousPipeClientStream(PipeDirection.In, server.ClientSafePipeHandle);
        var signer = new Waiting();
        var dispatcher = new Dispatcher(new HostIdentity("0.1.0-dev", "windows-x64"), new HostLog(Stream.Null), signer: signer);
        var output = new MemoryStream();
        Task<int> session = Task.Run(() => HostSession.Run(client, output, true, dispatcher, new HostLog(Stream.Null)), TestContext.Current.CancellationToken);

        server.Write(TestData.Framed(TestData.Request("signHash", SignHash)));
        server.Flush();
        Assert.True(signer.Started.Wait(10_000, TestContext.Current.CancellationToken));
        Assert.False(signer.Cancelled);
        server.Dispose();

        Assert.Equal(HostSession.Ok, await session.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        Assert.True(signer.Cancelled);
        Assert.Contains("NATIVE_DISCONNECTED", Assert.Single(TestData.Frames(output.ToArray())), StringComparison.Ordinal);
    }

    /// <summary>A caller that floods the port cannot hide its end from the operation in progress.</summary>
    [Fact]
    public async Task Too_many_waiting_requests_cancel_the_operation_and_end_the_session()
    {
        using var server = new AnonymousPipeServerStream(PipeDirection.Out);
        using var client = new AnonymousPipeClientStream(PipeDirection.In, server.ClientSafePipeHandle);
        var signer = new Waiting();
        var dispatcher = new Dispatcher(new HostIdentity("0.1.0-dev", "windows-x64"), new HostLog(Stream.Null), signer: signer);
        var output = new MemoryStream();
        Task<int> session = Task.Run(() => HostSession.Run(client, output, true, dispatcher, new HostLog(Stream.Null)), TestContext.Current.CancellationToken);

        server.Write(TestData.Framed(TestData.Request("signHash", SignHash)));
        server.Flush();
        Assert.True(signer.Started.Wait(10_000, TestContext.Current.CancellationToken));
        Task flood = Task.Run(
            () => server.Write(TestData.Framed([.. Enumerable.Repeat(TestData.Request("getVersion"), HostSession.MaxPending + 1)])),
            TestContext.Current.CancellationToken);

        Assert.Equal(HostSession.ProtocolFailure, await session.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        await flood.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.True(signer.Cancelled);
        Assert.Equal(HostSession.MaxPending + 1, TestData.Frames(output.ToArray()).Count);
    }

    /// <summary>
    /// The trust actions sit behind the existing caller allow-list: a caller that is not allowed gets one
    /// refusal and the session ends before any request, so no store is read and no window opens.
    /// </summary>
    [Fact]
    public void A_caller_that_is_not_allowed_never_reaches_the_trust_actions()
    {
        string directory = Path.Combine(Path.GetTempPath(), "signport-session-trust-" + Guid.NewGuid().ToString("N"));
        using var installation = new Installation("a", "kid-a", "01936f3c-0000-7000-8000-0000000000aa");
        var store = new Security.TrustStore(directory);
        store.Update(_ => installation.Trust);
        byte[] before = File.ReadAllBytes(Path.Combine(directory, "trust.json"));
        var prompt = new NoWindow();
        var dispatcher = new Dispatcher(
            new HostIdentity("0.1.0-dev", "windows-x64"), new HostLog(Stream.Null), trust: new TrustActions(store, prompt, new HostLog(Stream.Null)));
        string removal = $$"""{"issuer":"{{installation.Issuer}}","instanceId":"{{installation.InstanceId}}"}""";
        var output = new MemoryStream();
        try
        {
            int exit = HostSession.Run(
                new MemoryStream(TestData.Framed(TestData.Request("removeTrust", removal, protocol: "2"), TestData.Request("getVersion"))),
                output, callerAllowed: false, dispatcher, new HostLog(Stream.Null));

            Assert.Equal(HostSession.Denied, exit);
            Assert.Contains("ORIGIN_DENIED", Assert.Single(TestData.Frames(output.ToArray())), StringComparison.Ordinal);
            Assert.Equal(0, prompt.Calls);
            Assert.Equal(before, File.ReadAllBytes(Path.Combine(directory, "trust.json")));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    /// <summary>Closing the pipe while the removal window is open cancels it and changes nothing.</summary>
    [Fact]
    public async Task Closing_the_pipe_while_the_removal_window_is_open_changes_nothing()
    {
        string directory = Path.Combine(Path.GetTempPath(), "signport-session-trust-" + Guid.NewGuid().ToString("N"));
        using var installation = new Installation("a", "kid-a", "01936f3c-0000-7000-8000-0000000000aa");
        var store = new Security.TrustStore(directory);
        store.Update(_ => installation.Trust);
        byte[] before = File.ReadAllBytes(Path.Combine(directory, "trust.json"));
        var prompt = new OpenWindow();
        var dispatcher = new Dispatcher(
            new HostIdentity("0.1.0-dev", "windows-x64"), new HostLog(Stream.Null), trust: new TrustActions(store, prompt, new HostLog(Stream.Null)));
        string removal = $$"""{"issuer":"{{installation.Issuer}}","instanceId":"{{installation.InstanceId}}"}""";
        using var server = new AnonymousPipeServerStream(PipeDirection.Out);
        using var client = new AnonymousPipeClientStream(PipeDirection.In, server.ClientSafePipeHandle);
        var output = new MemoryStream();
        try
        {
            Task<int> session = Task.Run(() => HostSession.Run(client, output, true, dispatcher, new HostLog(Stream.Null)), TestContext.Current.CancellationToken);
            server.Write(TestData.Framed(TestData.Request("removeTrust", removal, protocol: "2")));
            server.Flush();
            Assert.True(prompt.Shown.Wait(10_000, TestContext.Current.CancellationToken));
            server.Dispose();

            Assert.Equal(HostSession.Ok, await session.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
            Assert.True(prompt.Cancelled);
            Assert.Contains("NATIVE_DISCONNECTED", Assert.Single(TestData.Frames(output.ToArray())), StringComparison.Ordinal);
            Assert.Equal(before, File.ReadAllBytes(Path.Combine(directory, "trust.json")));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private sealed class NoWindow : ITrustRemovalPrompt
    {
        public int Calls { get; private set; }

        public bool Confirm(TrustRemovalRequest request, CancellationToken cancel)
        {
            Calls++;
            return true;
        }
    }

    /// <summary>A window that stays open until the connection ends, then reports the click it would have had.</summary>
    private sealed class OpenWindow : ITrustRemovalPrompt
    {
        public ManualResetEventSlim Shown { get; } = new();

        public bool Cancelled { get; private set; }

        public bool Confirm(TrustRemovalRequest request, CancellationToken cancel)
        {
            Shown.Set();
            Cancelled = cancel.WaitHandle.WaitOne(10_000);
            // Even a confirmation that arrives with the disconnection must not change anything.
            return true;
        }
    }

    [Fact]
    public void Only_one_holder_at_a_time_gets_the_signing_turn()
    {
        OperationTurn turn = SigningTurn.Named(@"Local\SignPort.Test." + Guid.NewGuid().ToString("N"));
        using var held = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var other = new Thread(() =>
        {
            using IDisposable? mine = turn(TimeSpan.FromSeconds(5), CancellationToken.None);
            held.Set();
            release.Wait(TimeSpan.FromSeconds(30));
        });
        other.Start();
        Assert.True(held.Wait(10_000, TestContext.Current.CancellationToken));

        Assert.Null(turn(TimeSpan.FromMilliseconds(200), CancellationToken.None));
        using (var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(200)))
        {
            Assert.Null(turn(TimeSpan.FromSeconds(30), cancel.Token));
        }

        release.Set();
        other.Join();
        using IDisposable? now = turn(TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.NotNull(now);
    }

    private sealed class Waiting : ISigner
    {
        public ManualResetEventSlim Started { get; } = new();

        public bool Cancelled { get; private set; }

        public SigningResult Execute(string requestId, SignHashCommand command, CancellationToken cancel)
        {
            Started.Set();
            Cancelled = cancel.WaitHandle.WaitOne(10_000);
            return new SigningResult(ErrorCodes.NativeDisconnected, null);
        }
    }
}
