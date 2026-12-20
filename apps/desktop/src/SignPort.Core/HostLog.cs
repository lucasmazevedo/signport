// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.RegularExpressions;
using SignPort.Contracts;

namespace SignPort.Core;

public enum HostEvent
{
    Started = 1000,
    Request = 1001,
    Framing = 1002,
    CallerDenied = 1003,
    ConfigurationRejected = 1004,
    Failure = 1005,
    Unhandled = 1006,
    Unobserved = 1007,
    TrustStoreRejected = 1008,
    Authorization = 1009,
    Provisioning = 1010,
    TrustStatus = 1011,
    TrustRemoval = 1012,
    TrustMigration = 1013,
    TrustRecovery = 1014,
    Selection = 1015,
}

/// <summary>
/// The only diagnostic sink. A record holds a fixed event id, the request id, exception type names,
/// numeric HResults and an outcome code. Exception messages, stack traces and request content never
/// reach it: there is no parameter that could carry them (plan P2 §6.3).
/// </summary>
public sealed partial class HostLog(Stream sink)
{
    private const int MaxExceptions = 8;
    private readonly Lock gate = new();

    [GeneratedRegex(@"^[A-Z_]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Code();

    public void Write(HostEvent id, string outcome, string? requestId = null, Exception? exception = null)
    {
        var line = new StringBuilder(128);
        // Only codes and canonical ids: a caller passing free text by mistake writes none of it.
        line.Append("ev=").Append((int)id).Append(" outcome=").Append(Code().IsMatch(outcome) ? outcome : "INVALID_OUTCOME");
        if (requestId is not null && Patterns.Uuid().IsMatch(requestId))
        {
            line.Append(" rid=").Append(requestId);
        }

        if (exception is not null)
        {
            var pending = new Queue<Exception>([exception]);
            for (int count = 0; count < MaxExceptions && pending.TryDequeue(out Exception? current); count++)
            {
                line.Append(" ex=").Append(current.GetType().FullName)
                    .Append(" hr=0x").Append(current.HResult.ToString("X8", System.Globalization.CultureInfo.InvariantCulture));
                if (current is AggregateException aggregate)
                {
                    foreach (Exception inner in aggregate.InnerExceptions)
                    {
                        pending.Enqueue(inner);
                    }
                }
                else if (current.InnerException is { } inner)
                {
                    pending.Enqueue(inner);
                }
            }
        }

        line.Append('\n');
        byte[] bytes = Encoding.UTF8.GetBytes(line.ToString());
        lock (gate)
        {
            try
            {
                sink.Write(bytes);
                sink.Flush();
            }
            catch (Exception failure) when (failure is IOException or ObjectDisposedException or NotSupportedException)
            {
                // A closed diagnostic pipe must not change the outcome of a request.
            }
        }
    }
}
