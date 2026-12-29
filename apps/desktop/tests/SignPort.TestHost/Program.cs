// SPDX-License-Identifier: GPL-3.0-or-later
// Test executable only: runs the product session over real pipes and injects faults. Never referenced by src/.
using System.Runtime.InteropServices;
using SignPort.Contracts;
using SignPort.Core;
using SignPort.Cryptography;
using SignPort.Security;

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

        // Diagnostic probes of the Windows job: kind, then "bare" or "hardened", then a synthetic sentinel. They choose their own protections, so they run before any.
        if (mode == "crash")
        {
            return CrashProbe.Run(arguments[1], arguments[2], arguments[3]);
        }

        // Canonicalizes one JSON document per input line, for the differential test against canonicalize.
        if (mode == "jcs")
        {
            return Canonicalize();
        }

        // Certificate responses over synthetic certificates, for validation against the protocol schemas.
        if (mode == "catalog")
        {
            return SyntheticCatalog.Run();
        }

        // Adds one synthetic key to the store, for the cross-process writer test.
        if (mode == "trust-write")
        {
            return TrustWriter.Run(arguments[1], int.Parse(arguments[2], System.Globalization.CultureInfo.InvariantCulture));
        }

        // Holds trust.lock like a writer that is busy, until its input ends or it is killed (cross-process lock tests).
        if (mode == "trust-lock")
        {
            return TrustLockHolder.Run(arguments[1]);
        }

        if (mode == "error-mode" && OperatingSystem.IsWindows())
        {
            return NativeProbes.ErrorMode();
        }

        if (mode == "library-search" && OperatingSystem.IsWindows())
        {
            return NativeProbes.LibrarySearch(arguments[1]);
        }

        switch (mode)
        {
            case "softhsm-setup":
                return Integration.SetUpToken(arguments[1..]);
            case "userstore-setup":
                return Integration.SetUpStore(arguments[1..]);
            case "trust":
                return Integration.Trust(arguments[1..]);
        }

        StandardStreams streams = StandardStreams.Claim();
        var log = new HostLog(streams.Error);
        ProcessFailures.Install(log);
        switch (mode)
        {
            // A real user-store key signs a synthetic digest, then the session is served.
            case "provider" when OperatingSystem.IsWindows():
                Console.WriteLine("managed noise");
                using (ISigningKey key = new UserStoreSigningKeys().Open(arguments[1], parentWindow: 0))
                {
                    _ = key.SignHash(System.Security.Cryptography.SHA256.HashData("SignPort synthetic digest"u8));
                }

                CrashReporting.Harden();
                return HostSession.Run(streams.Input, streams.Output, true, new Dispatcher(Identity, log), log);
            case "integration":
                return Integration.Serve(arguments[1..], streams, log, Identity);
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

    private static int Canonicalize()
    {
        var utf8 = new System.Text.UTF8Encoding(false);
        using var input = new StreamReader(Console.OpenStandardInput(), utf8);
        using var output = new StreamWriter(Console.OpenStandardOutput(), utf8) { NewLine = "\n" };
        while (input.ReadLine() is { } line)
        {
            using var document = System.Text.Json.JsonDocument.Parse(line);
            output.WriteLine(Jcs.Canonicalize(document.RootElement));
        }

        return 0;
    }

    private static HostIdentity Identity => new("0.1.0-dev", "windows-x64");

    private static AggregateException Fault(string secret) => new(
        $"outer {secret}",
        new InvalidOperationException($"middle {secret}", new IOException($"inner {secret}")),
        new ArgumentException($"sibling {secret}", secret));

    // On this thread: a pool thread still refers to the task for a moment after it completes, and one collection may come
    // too early. Not inlined, so that nothing here refers to it either.
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void Abandon(string secret) => new Task(() => throw Fault(secret)).RunSynchronously(TaskScheduler.Default);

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

    /// <summary>"bare" starts from the system default; "hardened" applies exactly what the host applies.</summary>
    public static int Run(string kind, string protection, string sentinel)
    {
        if (OperatingSystem.IsWindows())
        {
            // The launcher's error mode is inherited and may already suppress error reporting.
            _ = SetErrorMode(0);
        }

        if (protection == "hardened")
        {
            CrashReporting.Harden();
            ProcessFailures.Install(new HostLog(Console.OpenStandardError()));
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

internal static class TrustLockHolder
{
    public static int Run(string directory)
    {
        Directory.CreateDirectory(directory);
        using var held = new FileStream(Path.Combine(directory, "trust.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        Console.Out.WriteLine("locked");
        Console.Out.Flush();
        _ = Console.In.ReadToEnd();
        return 0;
    }
}

internal static class TrustWriter
{
    /// <summary>Appends one instance with a fresh key; concurrent writers must not lose each other's.</summary>
    public static int Run(string directory, int index)
    {
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var point = key.ExportParameters(false).Q;
        var jwk = new PublicJwk(
            $"writer-{index}", System.Buffers.Text.Base64Url.EncodeToString(point.X), System.Buffers.Text.Base64Url.EncodeToString(point.Y));
        new TrustStore(directory).Update(current => new TrustSnapshot(
        [
            .. current.Instances,
            new TrustedInstance($"00000000-0000-7000-8000-{index:d12}", $"https://writer-{index}.example.invalid", [jwk]),
        ]));
        return 0;
    }
}

/// <summary>Two generated certificates in memory: one leaf signed by one authority.</summary>
internal sealed class SyntheticCatalog : ICertificateStore
{
    private readonly PublicCertificate leaf;
    private readonly byte[] authority;

    private SyntheticCatalog()
    {
        using var rootKey = System.Security.Cryptography.RSA.Create(2048);
        using var leafKey = System.Security.Cryptography.RSA.Create(2048);
        var rootRequest = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=AC SINTETICA, O=SignPort Test", rootKey, System.Security.Cryptography.HashAlgorithmName.SHA256,
            System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension(true, false, 0, true));
        var now = DateTimeOffset.UtcNow;
        using var root = rootRequest.CreateSelfSigned(now.AddDays(-2), now.AddDays(30));
        var leafRequest = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=TITULAR SINTETICO:00000000000, O=SignPort Test", leafKey, System.Security.Cryptography.HashAlgorithmName.SHA256,
            System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        using var issued = leafRequest.Create(root, now.AddDays(-1), now.AddDays(20), [1, 2, 3, 4]);
        leaf = new PublicCertificate(issued.RawData);
        authority = root.RawData;
    }

    public IReadOnlyList<PublicCertificate> WithPrivateKey() => [leaf];

    public IReadOnlyList<byte[]> Chain(PublicCertificate certificate) => [authority];

    /// <summary>The order is the one tests/validate-golden.mjs expects.</summary>
    public static int Run()
    {
        var store = new SyntheticCatalog();
        Dispatcher working = Over(store);
        Emit(working, "listCertificates", "{}");
        Emit(working, "listCertificates", """{"includeExpired":true}""");
        Emit(working, "readCertificate", $$"""{"certificateSha256":"{{store.leaf.Sha256}}"}""");
        Emit(working, "readCertificate", $$"""{"certificateSha256":"{{new string('0', 64)}}"}""");
        Emit(working, "readCertificate", """{"certificateSha256":"not-a-fingerprint"}""");
        Emit(working, "listCertificates", """{"unexpected":true}""");

        Dispatcher failing = Over(new UnreadableStore());
        Emit(failing, "listCertificates", "{}");
        Emit(failing, "readCertificate", $$"""{"certificateSha256":"{{store.leaf.Sha256}}"}""");
        return 0;
    }

    private static Dispatcher Over(ICertificateStore store) => new(
        new HostIdentity("0.1.0-dev", "windows-x64"), new HostLog(Stream.Null), new CertificateCatalog(store, TimeProvider.System));

    private static void Emit(Dispatcher dispatcher, string name, string payload)
    {
        byte[] response = dispatcher.Handle(System.Text.Encoding.UTF8.GetBytes(
            $$"""{"protocol":1,"requestId":"01936f3c-0000-7000-8000-00000000000b","action":"{{name}}","payload":{{payload}}}"""));
        Console.WriteLine($$"""{"name":"{{name}}","response":{{System.Text.Encoding.UTF8.GetString(response)}}}""");
    }

    private sealed class UnreadableStore : ICertificateStore
    {
        public IReadOnlyList<PublicCertificate> WithPrivateKey() =>
            throw new System.Security.Cryptography.CryptographicException("synthetic store failure");

        public IReadOnlyList<byte[]> Chain(PublicCertificate certificate) => [];
    }
}
