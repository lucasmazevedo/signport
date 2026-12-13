// SPDX-License-Identifier: GPL-3.0-or-later
using System.Reflection;
using System.Runtime.InteropServices;
using SignPort.Core;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

namespace SignPort.NativeHost;

internal static class Program
{
    private const int UsageError = 64;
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
            // Only a browser launch is served. Command-line provisioning does not exist yet (D2).
            if (!CallerPolicy.IsBrowserLaunch(arguments))
            {
                streams.Error.Write("SignPort native host: started by a browser extension only.\n"u8);
                return UsageError;
            }

            if (CrashReporting.RuntimeDumpConfigured())
            {
                log.Write(HostEvent.ConfigurationRejected, "RUNTIME_DUMPS_CONFIGURED");
                return UnsafeEnvironment;
            }

            CallerPolicy policy = CallerPolicy.Load(ConfigurationPath(), log);
            var identity = new HostIdentity(ApplicationVersion(), "windows-x64");
            log.Write(HostEvent.Started, "OK");
            return HostSession.Run(streams.Input, streams.Output, policy.Allows(arguments), new Dispatcher(identity, log), log);
        }
#pragma warning disable CA1031 // Last resort: no runtime dump, one sanitized record, a fixed exit code.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            log.Write(HostEvent.Unhandled, "INTERNAL_ERROR", exception: exception);
            return ProcessFailures.ExitCode;
        }
    }

    private static string ConfigurationPath() => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SignPort", "host.json");

    private static string ApplicationVersion() =>
        typeof(Program).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion;
}
