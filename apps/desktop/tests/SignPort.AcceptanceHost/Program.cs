// SPDX-License-Identifier: GPL-3.0-or-later
// The synthetic acceptance host of ADR-0023 (option 1B), for a person on their own machine: protocol 2 with the
// trust actions, the certificate selection and the real signing pipeline, while the product host keeps its gate
// closed. Its own host name and data directory, one marked certificate for a few hours, an installation on
// localhost. It never enumerates certificates for a browser. Never referenced by src/ and never distributed.
using System.Globalization;
using System.IO;
using SignPort.Consent;
using SignPort.Core;
using SignPort.Cryptography;
using SignPort.Security;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

namespace SignPort.AcceptanceHost;

internal static class Program
{
    private const int UnsafeEnvironment = 78;

    private static int Main(string[] arguments)
    {
        CrashReporting.Harden();
        StandardStreams streams = StandardStreams.Claim();
        string directory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SignPort-SyntheticAcceptance");
        Directory.CreateDirectory(directory);

        // The browser discards standard error; the sanitized records are kept as campaign evidence.
        using var record = new FileStream(
            Path.Combine(directory, "host.log"), FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
        var log = new HostLog(record);
        ProcessFailures.Install(log);
        try
        {
            if (!CallerPolicy.IsBrowserLaunch(arguments))
            {
                if (arguments is ["trust", ..] && OnlyLoopbackIssuers(arguments))
                {
                    using var output = new StreamWriter(streams.Output, leaveOpen: true) { AutoFlush = true };
                    return TrustCommandLine.RunAsync(
                        arguments, new TrustStore(directory), TrustProvisioner.CreateHandler, output, log,
                        SigningTurn.Named(SigningTurn.SessionName)).GetAwaiter().GetResult();
                }

                streams.Error.Write("Test host: a browser extension, or the trust command with a https://localhost issuer.\n"u8);
                return TrustCommandLine.Usage;
            }

            if (CrashReporting.RuntimeDumpConfigured())
            {
                log.Write(HostEvent.ConfigurationRejected, "RUNTIME_DUMPS_CONFIGURED");
                return UnsafeEnvironment;
            }

            if (Campaign.Load(Path.Combine(directory, "session.json"), TimeProvider.System) is not { } campaign)
            {
                log.Write(HostEvent.ConfigurationRejected, "NO_CAMPAIGN_SESSION");
                return UnsafeEnvironment;
            }

            CallerPolicy policy = CallerPolicy.Load(Path.Combine(directory, "host.json"), log);
            using FallbackProvider providers = SigningServices.Providers();
            var trust = new TrustStore(directory);
            var bounds = new Bounds(
                campaign,
                () => trust.Load().Instances.All(instance => Bounds.IsLoopbackIssuer(instance.Issuer)),
                TimeProvider.System);
            var signer = new PinnedSigner(
                bounds,
                sha256 => providers.WithPrivateKey().FirstOrDefault(found => found.Sha256 == sha256)?.Der,
                SigningServices.Create(
                    trust, providers, new WpfConsentPrompt(ParentWindow(arguments), TimeProvider.System), log,
                    TrustProvisioner.CreateHandler),
                log);
            var selection = new SelectionService(
                trust,
                new PinnedSelection(bounds, new CatalogSelectionProvider(providers, TimeProvider.System)),
                new WpfSelectionPrompt(ParentWindow(arguments)),
                SigningTurn.Named(SigningTurn.SessionName),
                log);
            var dispatcher = new Dispatcher(
                new HostIdentity("0.1.0-dev", "windows-x64"), log, certificates: null, signer: signer,
                trust: new TrustActions(trust, new WpfTrustRemovalPrompt(ParentWindow(arguments)), log),
                selection: selection, inventory: InventoryAccess.Refused);
            log.Write(HostEvent.Started, "OK");
            return HostSession.Run(streams.Input, streams.Output, policy.Allows(arguments), dispatcher, log);
        }
#pragma warning disable CA1031 // Last resort, as in the product host: one sanitized record, a fixed exit code.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            log.Write(HostEvent.Unhandled, "INTERNAL_ERROR", exception: exception);
            return ProcessFailures.ExitCode;
        }
    }

    /// <summary>The host can only ever trust a development Hub reached as localhost.</summary>
    private static bool OnlyLoopbackIssuers(string[] arguments)
    {
        for (int i = 0; i < arguments.Length; i++)
        {
            if (arguments[i].StartsWith("--issuer", StringComparison.Ordinal)
                && !(arguments[i] == "--issuer" && i + 1 < arguments.Length && Bounds.IsLoopbackIssuer(arguments[i + 1])))
            {
                return false;
            }
        }

        return true;
    }

    private static nint ParentWindow(string[] arguments)
    {
        const string Prefix = "--parent-window=";
        string? value = arguments.FirstOrDefault(a => a.StartsWith(Prefix, StringComparison.Ordinal));
        return value is not null
            && long.TryParse(value.AsSpan(Prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out long handle)
                ? (nint)handle
                : 0;
    }
}
