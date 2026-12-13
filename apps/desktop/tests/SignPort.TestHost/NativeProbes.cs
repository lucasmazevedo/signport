// SPDX-License-Identifier: GPL-3.0-or-later
// Child-process probes of plan P2 D7a: settings that are per process and cannot be undone in a test run.
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using SignPort.Contracts;
using SignPort.Core;
using SignPort.Cryptography;

namespace SignPort.TestHost;

[SupportedOSPlatform("windows")]
internal static partial class NativeProbes
{
    private const uint Protected = 0x0001 | 0x0002;

    /// <summary>A provider that switches error reporting back on, on each way out of a request.</summary>
    public static int ErrorMode()
    {
        var store = new Undoing();
        var log = new HostLog(Stream.Null);
        var dispatcher = new Dispatcher(
            new HostIdentity("0.1.0-dev", "windows-x64"), log, new CertificateCatalog(store, TimeProvider.System), store);
        const string Fingerprint = "\"certificateSha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"";
        const string Sign = """{"origin":"https://hub.example.invalid","attemptId":"01936f3c-0000-7000-8000-000000000004","signedAttributesDigestB64":"//0rVG4gB7nrYwgVR0XZn5PfJlNXUS9vUn5kzLY9NAc=","digestAlgorithm":"SHA-256","signatureAlgorithm":"RSA_PKCS1_V1_5","certificateSha256":"0d3c61a18544a97916ff01682072bba0f6ca447cd04e4b64c67075795529a35c","authorization":"eyJhbGciOiJFUzI1NiJ9.eyJzeW50aGV0aWMiOnRydWV9.c3ludGhldGljLXNpZ25hdHVyZQ"}""";
        (string Name, string Action, string Payload, bool Fail)[] cases =
        [
            ("list", "listCertificates", "{}", false),
            ("list-failing", "listCertificates", "{}", true),
            ("read-absent", "readCertificate", "{" + Fingerprint + "}", false),
            ("read-failing", "readCertificate", "{" + Fingerprint + "}", true),
            ("sign-refused", "signHash", Sign, false),
            ("sign-failing", "signHash", Sign, true),
        ];
        int failed = 0;
        foreach (var (name, action, payload, fail) in cases)
        {
            store.Fail = fail;
            store.Calls = 0;
            CrashReporting.Harden();
            _ = dispatcher.Handle(Encoding.UTF8.GetBytes(
                $$"""{"protocol":1,"requestId":"01936f3c-0000-7000-8000-000000000001","action":"{{action}}","payload":{{payload}}}"""));
            bool restored = store.Calls > 0 && (GetErrorMode() & Protected) == Protected;
            Console.WriteLine($"{(restored ? "restored" : "NOT RESTORED")} {name} calls={store.Calls}");
            failed += restored ? 0 : 1;
        }

        return failed == 0 ? 0 : 1;
    }

    /// <summary>Whether a library is found by bare name from the current directory, PATH and System32.</summary>
    public static int LibrarySearch(string mode)
    {
        if (mode == "restricted")
        {
            CrashReporting.RestrictLibrarySearch();
        }

        bool Found(string name) => LoadLibrary(name) != 0;
        Console.WriteLine($"cwd={Found("signport-planted-cwd.dll")} path={Found("signport-planted-path.dll")} system={Found("version.dll")}");
        return 0;
    }

    private sealed class Undoing : ICertificateStore, ISigner
    {
        public bool Fail { get; set; }

        public int Calls { get; set; }

        public IReadOnlyList<PublicCertificate> WithPrivateKey()
        {
            Undo();
            return [];
        }

        public IReadOnlyList<byte[]> Chain(PublicCertificate certificate) => [];

        public SigningResult Execute(string requestId, SignHashCommand command, CancellationToken cancel)
        {
            Undo();
            return new SigningResult(ErrorCodes.DriverUnavailable, null);
        }

        private void Undo()
        {
            Calls++;
            _ = SetErrorMode(0);
            if (Fail)
            {
                throw new KeyProviderException(ErrorCodes.DriverUnavailable);
            }
        }
    }

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetErrorMode();

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint SetErrorMode(uint mode);

    // Deliberately by bare name with the default search of the process: what a module or provider would do.
    [LibraryImport("kernel32.dll", EntryPoint = "LoadLibraryW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint LoadLibrary(string name);
}
