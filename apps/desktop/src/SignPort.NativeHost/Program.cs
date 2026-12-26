// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using SignPort.Consent;
using SignPort.Core;
using SignPort.Cryptography;
using SignPort.Security;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

namespace SignPort.NativeHost;

internal static class Program
{
    private const int UnsafeEnvironment = 78;

    private static int Main(string[] arguments)
    {
        CrashReporting.Harden();
        StandardStreams streams;
        try
        {
            streams = StandardStreams.Claim();
        }
#pragma warning disable CA1031 // No sink exists yet: exit silently rather than let the runtime print a dump.
        catch (Exception)
#pragma warning restore CA1031
        {
            return ProcessFailures.ExitCode;
        }

        var log = new HostLog(streams.Error);
        ProcessFailures.Install(log);
        try
        {
            // A browser launch is served; anything else can only manage trust. The two never mix.
            if (!CallerPolicy.IsBrowserLaunch(arguments))
            {
                if (arguments is ["trust", ..])
                {
                    return Provision(arguments, streams, log);
                }

                streams.Error.Write("SignPort native host: started by a browser extension, or with the trust command.\n"u8);
                return TrustCommandLine.Usage;
            }

            if (CrashReporting.RuntimeDumpConfigured())
            {
                log.Write(HostEvent.ConfigurationRejected, "RUNTIME_DUMPS_CONFIGURED");
                return UnsafeEnvironment;
            }

            CallerPolicy policy = CallerPolicy.Load(ConfigurationPath(), log);
            var identity = new HostIdentity(ApplicationVersion(), "windows-x64");
            // Only a build that lists a module changes the search path, which vendor CNG providers also depend on.
            if (Pkcs11Modules.Verified.Count > 0)
            {
                CrashReporting.RestrictLibrarySearch();
            }

            using FallbackProvider providers = SigningServices.Providers();
            log.Write(HostEvent.Started, "OK");
            // The distribution host never enumerates certificates for a browser (ADR-0021, decision O-1): no catalog is composed and the
            // legacy inventory actions are refused. A page asks for a selection; the hardware acceptance host is another executable.
            TrustActions? trust = Trust(arguments, log);
            var dispatcher = new Dispatcher(
                identity, log, certificates: null, signer: Signer(arguments, providers, log), pkcs11: Pkcs11Modules.Verified.Count > 0,
                trust: trust, selection: Selection(arguments, providers, log, trust), inventory: InventoryAccess.Refused);
            return HostSession.Run(streams.Input, streams.Output, policy.Allows(arguments), dispatcher, log);
        }
#pragma warning disable CA1031 // Last resort: no runtime dump, one sanitized record, a fixed exit code.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            log.Write(HostEvent.Unhandled, "INTERNAL_ERROR", exception: exception);
            return ProcessFailures.ExitCode;
        }
    }

    /// <summary>Null while the stage gate is closed: signHash is then refused before anything is read from it.</summary>
    private static SigningPipeline? Signer(string[] arguments, FallbackProvider providers, HostLog log) =>
        StageGates.OperationalSigning
            ? SigningServices.Create(
                new TrustStore(DataDirectory()),
                providers,
                new WpfConsentPrompt(ParentWindow(arguments), TimeProvider.System),
                log,
                TrustProvisioner.CreateHandler)
            : null;

    /// <summary>
    /// The two trust actions of protocol 2 (plan P3 §6.2): read the status of one issuer, remove one installation
    /// after a native confirmation. They can only reduce trust; enrollment and keys stay with the trust command,
    /// which a browser launch never reaches. Without a usable data directory there is no protocol 2.
    /// </summary>
    private static TrustActions? Trust(string[] arguments, HostLog log)
    {
        try
        {
            return new TrustActions(new TrustStore(DataDirectory()), new WpfTrustRemovalPrompt(ParentWindow(arguments)), log);
        }
        catch (TrustStoreException exception)
        {
            log.Write(HostEvent.ConfigurationRejected, "NO_TRUST_ACTIONS", exception: exception);
            return null;
        }
    }

    /// <summary>
    /// The certificate selection service (ADR-0021, ADR-0022): public certificate data and one native window, under the session's
    /// signing turn. It exists only beside the trust actions (one store, protocol 2). It opens no key, asks no PIN and signs nothing.
    /// </summary>
    private static SelectionService? Selection(string[] arguments, FallbackProvider providers, HostLog log, TrustActions? trust) =>
        trust is null
            ? null
            : new SelectionService(
                new TrustStore(DataDirectory()),
                new CatalogSelectionProvider(providers, TimeProvider.System),
                new WpfSelectionPrompt(ParentWindow(arguments)),
                SigningTurn.Named(SigningTurn.SessionName),
                log);

    /// <summary>The browser's window, or 0 when the caller is a service worker or says nothing usable.</summary>
    private static nint ParentWindow(string[] arguments)
    {
        const string Prefix = "--parent-window=";
        string? value = arguments.FirstOrDefault(a => a.StartsWith(Prefix, StringComparison.Ordinal));
        return value is not null
            && long.TryParse(value.AsSpan(Prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out long handle)
                ? (nint)handle
                : 0;
    }

    private static int Provision(string[] arguments, StandardStreams streams, HostLog log)
    {
        using var output = new StreamWriter(streams.Output, leaveOpen: true) { AutoFlush = true };
        return TrustCommandLine.RunAsync(
            arguments, new TrustStore(DataDirectory()), TrustProvisioner.CreateHandler, output, log, SigningTurn.Named(SigningTurn.SessionName)).GetAwaiter().GetResult();
    }

    private static string DataDirectory() => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SignPort");

    private static string ConfigurationPath() => Path.Combine(DataDirectory(), "host.json");

    private static string ApplicationVersion() =>
        typeof(Program).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion;
}
