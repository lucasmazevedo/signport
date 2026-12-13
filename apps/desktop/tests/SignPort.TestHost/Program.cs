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

        // Diagnostic probes of the Windows job: kind, then "bare", "excluded", "handled" or "hardened",
        // then a synthetic sentinel. They choose their own protections, so they run before any.
        if (mode == "crash")
        {
            return CrashProbe.Run(arguments[1], arguments[2], arguments[3]);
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

internal static class CrashProbe
{
    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint SetErrorMode(uint mode);

    public static int Run(string kind, string protection, string sentinel)
    {
        var log = new HostLog(Console.OpenStandardError());
        if (protection is "handled" or "hardened")
        {
            ProcessFailures.Install(log);
        }

        if (OperatingSystem.IsWindows())
        {
            // The launcher's error mode is inherited and may already suppress error reporting; the
            // controls start from the system default.
            _ = SetErrorMode(protection is "errormode" or "hardened" ? 0x0001u | 0x0002u : 0u);
            if (protection is "excluded" or "hardened")
            {
                CrashReporting.Exclude(log);
            }
        }

        // Stands for request data in the heap at the time of a crash.
        byte[] held = System.Text.Encoding.UTF8.GetBytes(sentinel + "-HEAP");
        try
        {
            Crash(kind, sentinel);
        }
        finally
        {
            GC.KeepAlive(held);
        }

        return 0;
    }

    private static void Crash(string kind, string sentinel)
    {
        switch (kind)
        {
            case "thread":
                var thread = new Thread(() => throw new InvalidOperationException(sentinel));
                thread.Start();
                thread.Join();
                break;
            case "main":
                throw new InvalidOperationException(sentinel);
            case "caught":
                try
                {
                    throw new InvalidOperationException(sentinel);
                }
                catch (InvalidOperationException)
                {
                    Environment.Exit(ProcessFailures.ExitCode);
                }

                break;
            case "finalizer":
                Abandon(sentinel);
                GC.Collect();
                GC.WaitForPendingFinalizers();
                break;
            case "failfast":
                Environment.FailFast(sentinel);
                break;
            case "access-violation":
                // Far from the null page, so the runtime treats it as a corrupting fault, not a null reference.
                System.Runtime.InteropServices.Marshal.WriteInt32(unchecked((nint)0x0000_7FF0_0000_0000), 0);
                break;
            case "stack-overflow":
                Recurse(sentinel.Length);
                break;
        }
    }

    private static int Recurse(int depth) => depth == 0 ? 0 : Recurse(depth + 1) + 1;

    private static void Abandon(string sentinel) => _ = new Thrower(sentinel);

    private sealed class Thrower(string message)
    {
#pragma warning disable CA1821 // Not empty: the probe needs a finalizer that fails.
        ~Thrower() => throw new InvalidOperationException(message);
#pragma warning restore CA1821
    }
}
