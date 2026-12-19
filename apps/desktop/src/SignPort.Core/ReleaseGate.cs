// SPDX-License-Identifier: GPL-3.0-or-later
using SignPort.Security;

namespace SignPort.Core;

/// <summary>What the release gate decided about one result.</summary>
public enum ReleaseDecision
{
    /// <summary>The pin the operation was bound to is still trusted: the result may be handed off.</summary>
    Released,

    /// <summary>The pin is gone: the result is discarded.</summary>
    Refused,

    /// <summary>The store or its lock could not be had in time, or the store is inconsistent: the result is discarded.</summary>
    Failed,

    /// <summary>The connection ended while waiting: the result is discarded.</summary>
    Cancelled,
}

/// <summary>
/// The last step before a signing result leaves the pipeline (ADR-0019, guarantee G1). It is a decision to
/// <b>authorize the hand-off</b>, not the hand-off and not delivery: after it the host still has to write the
/// frame, and nothing here can make the browser read it or take it back.
/// </summary>
public interface IReleaseGate
{
    ReleaseDecision Decide(TrustBinding binding, CancellationToken cancel);
}

/// <summary>
/// The gate over the trust store. It takes the writer lock of <see cref="TrustStore"/>, reads the store and decides
/// while the lock is held, so that the decision is ordered against every removal: a removal committed before the
/// read refuses the release; one committed after it cannot recall a decision already taken. The whole call is bounded by
/// <see cref="Deadline"/>. The lock is held for that read only, never during consent, network, key use, PIN entry,
/// signing or the output write.
/// </summary>
/// <param name="store">The trust store.</param>
/// <param name="deadline">The total time for the lock wait and the read; <see cref="Deadline"/> in the product.</param>
/// <param name="underLock">A test seam, called with the snapshot while the lock is held. Never set in the product.</param>
public sealed class TrustReleaseGate(TrustStore store, TimeSpan deadline, Action<TrustSnapshot>? underLock = null) : IReleaseGate
{
    /// <summary>Approved total deadline of the gate (ADR-0019).</summary>
    public static readonly TimeSpan Deadline = TimeSpan.FromSeconds(3);

    public ReleaseDecision Decide(TrustBinding binding, CancellationToken cancel)
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (cancel.IsCancellationRequested)
        {
            return ReleaseDecision.Cancelled;
        }

        try
        {
            return store.Authorize(
                snapshot =>
                {
                    underLock?.Invoke(snapshot);
                    return snapshot.Holds(binding);
                },
                deadline,
                cancel)
                ? ReleaseDecision.Released
                : ReleaseDecision.Refused;
        }
        catch (OperationCanceledException)
        {
            return ReleaseDecision.Cancelled;
        }
        catch (TrustStoreException)
        {
            return ReleaseDecision.Failed;
        }
    }
}
