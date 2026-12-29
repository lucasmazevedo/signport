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

    /// <summary>The answer "no" of "authorized", apart from every failure: pilot.ps1 takes nothing else for a refusal.</summary>
    private const int NotAuthorized = 3;

    private const int MaxCertificateText = 65_536;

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
        var files = new PilotAuthorizationFiles(directory);
        var authorization = new PilotAuthorization(PilotGate.AuthorizedCommitment, PilotGate.AuthorizedUntil, files);
        try
        {
            // Before any command too: a dump of "authorize" would hold the secret.
            if (CrashReporting.RuntimeDumpConfigured())
            {
                log.Write(HostEvent.ConfigurationRejected, "RUNTIME_DUMPS_CONFIGURED");
                return UnsafeEnvironment;
            }

            if (!CallerPolicy.IsBrowserLaunch(arguments))
            {
                if (arguments is ["authorize", _] or ["authorized"])
                {
                    return Authorization(arguments, files, authorization, streams);
                }

                // Read before a session exists, so that what will be signed can be reviewed and approved.
                if (arguments is ["increment", var file, var document, var attributes, var certificate])
                {
                    using X509Certificate2 approved = X509CertificateLoader.LoadCertificateFromFile(certificate);
                    if (PreparationBinding.Review(
                        File.ReadAllBytes(file), File.ReadAllBytes(attributes), document, approved,
                        real => authorization.Covers(real, MachineId(), TimeProvider.System.GetUtcNow())) is not { } found)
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

            if (PilotSession.Load(Path.Combine(directory, "session.json"), TimeProvider.System) is not { } session)
            {
                log.Write(HostEvent.ConfigurationRejected, "NO_CAMPAIGN_SESSION");
                return UnsafeEnvironment;
            }

            CallerPolicy policy = CallerPolicy.Load(Path.Combine(directory, "host.json"), log);
            using FallbackProvider providers = SigningServices.Providers();
            var trust = new TrustStore(directory);
            var catalog = new CertificateCatalog(providers, TimeProvider.System);
            var bounds = new Bounds(session, trust.Load, MachineId, sha => catalog.Find(sha)?.Der, TimeProvider.System, authorization);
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

    /// <summary>
    /// "authorize HOURS" makes the private half and prints the public one; "authorized" asks whether this build and this
    /// machine authorize that certificate. The public certificate comes in base64 on standard input, so that no file and no
    /// command line holds it. Nothing printed names the certificate, and the secret is never printed.
    /// </summary>
    private static int Authorization(
        string[] arguments, PilotAuthorizationFiles files, PilotAuthorization authorization, StandardStreams streams)
    {
        DateTimeOffset now = TimeProvider.System.GetUtcNow();
        using X509Certificate2? certificate = Asked(streams.Input);
        if (certificate is not null && arguments is ["authorized"])
        {
            return authorization.Covers(certificate, MachineId(), now) ? 0 : NotAuthorized;
        }

        if (certificate is not null && arguments is ["authorize", var hours]
            && int.TryParse(hours, NumberStyles.None, CultureInfo.InvariantCulture, out int count)
            && count >= 1 && count <= PilotAuthorization.LongestValidity.TotalHours && MachineId() is { } machine)
        {
            if (files.Exists)
            {
                streams.Error.Write("There is already an authorization on this machine.\n"u8);
                return TrustCommandLine.Usage;
            }

            // Whole seconds: the date is part of what the commit says.
            DateTimeOffset until = DateTimeOffset.FromUnixTimeSeconds(now.AddHours(count).ToUnixTimeSeconds());
            string commitment = files.Create(certificate, machine, until);
            streams.Output.Write(Encoding.ASCII.GetBytes(
                $"AuthorizedCommitment: {commitment}\nAuthorizedUntil: "
                + $"{until.UtcDateTime.ToString(PilotAuthorization.Format, CultureInfo.InvariantCulture)}\n"));
            return 0;
        }

        streams.Error.Write("authorize HOURS (72 at most), or authorized, with the public certificate in base64 on standard input.\n"u8);
        return TrustCommandLine.Usage;
    }

    /// <summary>Null for anything but one public certificate. Windows PowerShell may write a byte order mark before it.</summary>
    private static X509Certificate2? Asked(Stream input)
    {
        var text = new byte[MaxCertificateText + 1];
        int length = input.ReadAtLeast(text, text.Length, throwOnEndOfStream: false);
        if (length > MaxCertificateText)
        {
            return null;
        }

        try
        {
            return X509CertificateLoader.LoadCertificate(
                Convert.FromBase64String(Encoding.UTF8.GetString(text, 0, length).TrimStart('\uFEFF')));
        }
        catch (Exception exception) when (exception is FormatException or CryptographicException)
        {
            return null;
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
