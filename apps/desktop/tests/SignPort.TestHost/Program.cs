// SPDX-License-Identifier: GPL-3.0-or-later
// Test executable only: runs the product session over real pipes and injects faults. Never referenced by src/.
using System.Runtime.InteropServices;
using SignPort.Core;

namespace SignPort.TestHost;

internal static class Program
{
    private static int Main(string[] arguments)
    {
        string mode = arguments.Length > 0 ? arguments[0] : "serve";

        // "unclaimed" is the negative control of the native output gate: the pipe is left exposed.
        if (mode == "unclaimed")
        {
            using Stream input = Console.OpenStandardInput();
            using Stream output = Console.OpenStandardOutput();
            var plain = new HostLog(Stream.Null);
            NativeNoise.Write(arguments[1]);
            return HostSession.Run(input, output, true, new Dispatcher(Identity, plain), plain);
        }

        StandardStreams streams = StandardStreams.Claim();
        var log = new HostLog(streams.Error);
        ProcessFailures.Install(log);
        switch (mode)
        {
            case "serve":
                return HostSession.Run(streams.Input, streams.Output, true, new Dispatcher(Identity, log), log);
            case "denied":
                return HostSession.Run(streams.Input, streams.Output, false, new Dispatcher(Identity, log), log);
            case "noise":
                // Library loaded after start-up; it writes before the first frame and after each one.
                NativeNoise.Write(arguments[1]);
                Console.WriteLine("managed noise");
                Console.Error.WriteLine("managed noise");
                int code = HostSession.Run(
                    streams.Input, new AfterWrite(streams.Output, () => NativeNoise.Write(arguments[1])), true,
                    new Dispatcher(Identity, log), log);
                NativeNoise.Write(arguments[1]);
                return code;
            case "throw":
                throw Fault(arguments[1]);
            case "throw-thread":
                var thread = new Thread(() => throw Fault(arguments[1]));
                thread.Start();
                thread.Join();
                return 0;
            case "unobserved":
                Abandon(arguments[1]);
                GC.Collect();
                GC.WaitForPendingFinalizers();
                GC.Collect();
                return 0;
            default:
                return 64;
        }
    }

    private static HostIdentity Identity => new("0.1.0-dev", "windows-x64");

    private static AggregateException Fault(string secret) => new(
        $"outer {secret}",
        new InvalidOperationException($"middle {secret}", new IOException($"inner {secret}")),
        new ArgumentException($"sibling {secret}", secret));

    private static void Abandon(string secret)
    {
        var task = Task.Run(() => throw Fault(secret));
        ((IAsyncResult)task).AsyncWaitHandle.WaitOne();
    }

    private sealed class AfterWrite(Stream inner, Action action) : Stream
    {
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            inner.Write(buffer);
            action();
        }

        public override void Flush() => inner.Flush();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}

internal static class NativeNoise
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void Emit();

    /// <summary>Loads the test library by absolute path (or reuses it) and calls its single export.</summary>
    public static void Write(string library)
    {
        nint module = NativeLibrary.Load(library);
        Marshal.GetDelegateForFunctionPointer<Emit>(NativeLibrary.GetExport(module, "signport_noise"))();
    }
}
