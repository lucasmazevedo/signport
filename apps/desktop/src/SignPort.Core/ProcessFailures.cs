// SPDX-License-Identifier: GPL-3.0-or-later
namespace SignPort.Core;

/// <summary>Sends process-level failures to the sanitized sink and suppresses the runtime's stack dump.</summary>
public static class ProcessFailures
{
    public const int ExitCode = 70;

    public static void Install(HostLog log)
    {
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            log.Write(HostEvent.Unhandled, "INTERNAL_ERROR", exception: args.ExceptionObject as Exception);
            // Leaving here would let the runtime print the message and stack trace of the exception.
            Environment.Exit(ExitCode);
        };
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            log.Write(HostEvent.Unobserved, "INTERNAL_ERROR", exception: args.Exception);
            args.SetObserved();
        };
    }
}
