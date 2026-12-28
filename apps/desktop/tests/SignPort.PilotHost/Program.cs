// SPDX-License-Identifier: GPL-3.0-or-later
// The pilot host of ADR-0025, for one person on one machine, for a few hours: protocol 2 with the trust actions, the
// certificate selection and the real signing pipeline, while the product host keeps its gate closed. Its own host name
// and data directory, one pinned certificate, one test document and one installation on localhost. It never enumerates
// certificates for a browser. Never referenced by src/ and never distributed.
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32;
using SignPort.Consent;
using SignPort.Core;
using SignPort.Cryptography;
using SignPort.Security;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

namespace SignPort.PilotHost;

internal static class Program
{
    private const int UnsafeEnvironment = 78;

    private static int Main(string[] arguments)
    {
        CrashReporting.Harden();
        StandardStreams streams = StandardStreams.Claim();
        string directory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SignPort-Pilot");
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
                // Read before a session exists, so that what will be signed can be reviewed and approved.
                if (arguments is ["increment", var file, var document, var attributes, var certificate])
                {
                    using X509Certificate2 approved = X509CertificateLoader.LoadCertificateFromFile(certificate);
                    if (PreparationBinding.Review(
                        File.ReadAllBytes(file), File.ReadAllBytes(attributes), document, approved) is not { } found)
                    {
                        streams.Error.Write("Not a preparation of that document for that certificate, or a real certificate, which this version refuses.\n"u8);
                        return TrustCommandLine.Usage;
                    }

                    // The bytes are the Engine's: a control sequence must not hide from the person what the hash keeps.
                    string readable = string.Concat(found.Increment.Select(
                        value => value is (byte)'\n' or (>= 32 and < 127) ? $"{(char)value}" : $"\\x{value:x2}"));
                    streams.Output.Write(Encoding.ASCII.GetBytes(
                        $"{readable}\npolicy: {found.Policy.Oid}\npolicy hash (SHA-256): {found.Policy.Sha256}\n"
                        + $"policy address: {found.Policy.Uri}\nincrementSha256: {found.IncrementSha256}\n"
                        + $"attributesSha256: {found.AttributesSha256}\n"));
                    return 0;
                }

                if (arguments is ["trust", ..] && OnlyLoopbackIssuers(arguments))
                {
                    using var output = new StreamWriter(streams.Output, leaveOpen: true) { AutoFlush = true };
                    return TrustCommandLine.RunAsync(
                        arguments, new TrustStore(directory), TrustProvisioner.CreateHandler, output, log,
                        SigningTurn.Named(SigningTurn.SessionName)).GetAwaiter().GetResult();
                }

                streams.Error.Write("Pilot host: a browser extension, or the trust command with a https://localhost issuer.\n"u8);
                return TrustCommandLine.Usage;
            }

            if (CrashReporting.RuntimeDumpConfigured())
            {
                log.Write(HostEvent.ConfigurationRejected, "RUNTIME_DUMPS_CONFIGURED");
                return UnsafeEnvironment;
            }

            if (PilotSession.Load(Path.Combine(directory, "session.json"), TimeProvider.System) is not { } session)
            {
                log.Write(HostEvent.ConfigurationRejected, "NO_CAMPAIGN_SESSION");
                return UnsafeEnvironment;
            }

            CallerPolicy policy = CallerPolicy.Load(Path.Combine(directory, "host.json"), log);
            using FallbackProvider providers = SigningServices.Providers();
            var trust = new TrustStore(directory);
            var catalog = new CertificateCatalog(providers, TimeProvider.System);
            var bounds = new Bounds(session, trust.Load, MachineId, sha => catalog.Find(sha)?.Der, TimeProvider.System);
            var signer = new PilotSigner(
                bounds,
                session,
                trust.Load,
                Path.Combine(directory, "binding"),
                SigningServices.Create(
                    trust, providers, new WpfConsentPrompt(ParentWindow(arguments), TimeProvider.System), log,
                    TrustProvisioner.CreateHandler),
                log,
                TimeProvider.System,
                VerificationPolicy.Default);
            var selection = new SelectionService(
                trust,
                new PinnedSelection(bounds, new CatalogSelectionProvider(providers, TimeProvider.System)),
                new PinnedPrompt(bounds, new WpfSelectionPrompt(ParentWindow(arguments)), TimeProvider.System),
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

    /// <summary>The fingerprint of this Windows installation, as the registration script computes it.</summary>
    private static string? MachineId() =>
        Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography", "MachineGuid", null) is string guid
            ? Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(guid)))
            : null;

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
