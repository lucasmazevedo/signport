// SPDX-License-Identifier: GPL-3.0-or-later
using SignPort.Security;

namespace SignPort.Core;

/// <summary>What the disclosure gate decided.</summary>
public enum DisclosureDecision
{
    Disclose,
    Refused,
    Expired,
    Failed,
    Cancelled,
}

/// <summary>
/// The disclosure gate (ADR-0021, ADR-0022 point 7), separate from the signing release gate and changing nothing in it. It takes the
/// writer lock of the store, reads the pair and decides while the lock is held: the record the operation started under must still
/// be there with the same store, keys and pins, the authorization must not be over (strictly: at <c>exp</c> and after it nothing is
/// released) and the request must not be cancelled. The lock is held for that read only, never during the window, an enumeration,
/// hardware, a PIN, the network or the output write, and never at all by the caller afterwards.
/// </summary>
public sealed class DisclosureGate(TrustStore store, TimeProvider time, TimeSpan? deadline = null, Action<TrustSnapshot>? underLock = null)
{
    public DisclosureDecision Decide(TrustRecordBinding binding, long? expiresUnix, CancellationToken cancel)
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (cancel.IsCancellationRequested)
        {
            return DisclosureDecision.Cancelled;
        }

        bool expired = false;
        bool cancelled = false;
        try
        {
            bool holds = store.Authorize(
                snapshot =>
                {
                    underLock?.Invoke(snapshot);
                    if (cancel.IsCancellationRequested)
                    {
                        cancelled = true;
                        return false;
                    }

                    if (expiresUnix is { } limit && time.GetUtcNow().ToUnixTimeSeconds() >= limit)
                    {
                        expired = true;
                        return false;
                    }

                    return binding.Holds(snapshot);
                },
                deadline ?? TrustReleaseGate.Deadline,
                cancel);
            return holds ? DisclosureDecision.Disclose : cancelled ? DisclosureDecision.Cancelled : expired ? DisclosureDecision.Expired : DisclosureDecision.Refused;
        }
        catch (OperationCanceledException)
        {
            return DisclosureDecision.Cancelled;
        }
        catch (TrustStoreException)
        {
            return DisclosureDecision.Failed;
        }
    }
}
