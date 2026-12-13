// SPDX-License-Identifier: GPL-3.0-or-later
// Hardware acceptance harness of plan P2 D7, for a person on their own machine. The product host composes no
// signer while the stage gate is closed; this separate test executable composes the same providers, consent
// window, consume client and pipeline, under its own host name and data directory. It adds restrictions and
// replaces nothing: one certificate, for a few hours, and an installation on localhost. Never referenced by
// src/ and never distributed.
using System.Globalization;
using System.IO;
using System.Text.Json;
using SignPort.Consent;
using SignPort.Contracts;
using SignPort.Core;
using SignPort.Cryptography;
using SignPort.Security;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

namespace SignPort.HardwareHost;

internal static class Program
{
    private const int UnsafeEnvironment = 78;

    private static int Main(string[] arguments)
    {
        CrashReporting.Harden();
        StandardStreams streams = StandardStreams.Claim();
        string directory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SignPort-HardwareAcceptance");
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
                    return TrustCommandLine.RunAsync(arguments, new TrustStore(directory), TrustProvisioner.CreateHandler, output, log)
                        .GetAwaiter().GetResult();
                }

                streams.Error.Write("Test harness: a browser extension, or the trust command with a https://localhost issuer.\n"u8);
                return TrustCommandLine.Usage;
            }

            if (CrashReporting.RuntimeDumpConfigured())
            {
                log.Write(HostEvent.ConfigurationRejected, "RUNTIME_DUMPS_CONFIGURED");
                return UnsafeEnvironment;
            }

            if (Campaign.Load(Path.Combine(directory, "session.json")) is not { } campaign)
            {
                log.Write(HostEvent.ConfigurationRejected, "NO_CAMPAIGN_SESSION");
                return UnsafeEnvironment;
            }

            CallerPolicy policy = CallerPolicy.Load(Path.Combine(directory, "host.json"), log);
            using FallbackProvider providers = SigningServices.Providers();
            var trust = new TrustStore(directory);
            var signer = new PinnedSigner(
                campaign,
                () => trust.Load().Instances.All(instance => IsLoopbackIssuer(instance.Issuer)),
                SigningServices.Create(
                    trust, providers, new WpfConsentPrompt(ParentWindow(arguments), TimeProvider.System), log,
                    TrustProvisioner.CreateHandler),
                log);
            var dispatcher = new Dispatcher(
                new HostIdentity("0.1.0-dev", "windows-x64"), log, new CertificateCatalog(providers, TimeProvider.System), signer);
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

    /// <summary>The harness can only ever trust a development Hub reached as localhost.</summary>
    private static bool OnlyLoopbackIssuers(string[] arguments)
    {
        for (int i = 0; i < arguments.Length; i++)
        {
            if (arguments[i].StartsWith("--issuer", StringComparison.Ordinal)
                && !(arguments[i] == "--issuer" && i + 1 < arguments.Length && IsLoopbackIssuer(arguments[i + 1])))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsLoopbackIssuer(string value) =>
        Uri.TryCreate(value, UriKind.Absolute, out Uri? issuer)
        && issuer.Scheme == Uri.UriSchemeHttps && issuer.Host == "localhost";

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

/// <summary>The one certificate the campaign signs with, and until when. Written by the registration script.</summary>
internal sealed record Campaign(string CertificateSha256, DateTimeOffset ExpiresAt)
{
    private static readonly TimeSpan Longest = TimeSpan.FromHours(24);

    public static Campaign? Load(string path)
    {
        if (!File.Exists(path)
            || !StrictJson.TryParse(File.ReadAllBytes(path), maxDepth: 2, out JsonElement root)
            || Member(root, "certificateSha256") is not { } certificate
            || !DateTimeOffset.TryParse(
                Member(root, "expiresAt"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset until))
        {
            return null;
        }

        TimeSpan left = until - DateTimeOffset.UtcNow;
        return left > TimeSpan.Zero && left <= Longest ? new Campaign(certificate, until) : null;
    }

    private static string? Member(JsonElement root, string name) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty(name, out JsonElement value)
        && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}

/// <summary>Refuses before the pipeline sees the command; everything it lets through is verified as usual.</summary>
internal sealed class PinnedSigner(Campaign campaign, Func<bool> onlyLoopbackTrust, ISigner pipeline, HostLog log) : ISigner
{
    public SigningResult Execute(string requestId, SignHashCommand command, CancellationToken cancel)
    {
        // The consume request goes to the pinned issuer, so one foreign record in the store refuses everything.
        if (command.CertificateSha256 != campaign.CertificateSha256 || DateTimeOffset.UtcNow >= campaign.ExpiresAt
            || !onlyLoopbackTrust())
        {
            log.Write(HostEvent.Authorization, "OUTSIDE_CAMPAIGN", requestId);
            return new SigningResult(ErrorCodes.DriverUnavailable, null);
        }

        return pipeline.Execute(requestId, command, cancel);
    }
}
