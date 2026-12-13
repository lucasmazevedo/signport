// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;

namespace SignPort.Core;

/// <summary>Waits for the right to run the one signing operation of the session; null if it was not obtained.</summary>
public delegate IDisposable? OperationTurn(TimeSpan wait, CancellationToken cancel);

/// <summary>
/// One signing operation at a time across the host processes of a logon session (plan P2 §6.4), taken
/// before consent, so that no consumed authorization waits for it and no window opens over another.
/// </summary>
public static class SigningTurn
{
    public const string SessionName = @"Local\SignPort.Signing";

    private static readonly TimeSpan Slice = TimeSpan.FromMilliseconds(100);

    /// <summary>Waits in slices: a named mutex cannot be waited on together with another handle everywhere.</summary>
    public static OperationTurn Named(string name) => (wait, cancel) =>
    {
        var mutex = new Mutex(initiallyOwned: false, name);
        var waited = Stopwatch.StartNew();
        while (!cancel.IsCancellationRequested)
        {
            TimeSpan left = wait - waited.Elapsed;
            try
            {
                if (mutex.WaitOne(left <= TimeSpan.Zero ? TimeSpan.Zero : left < Slice ? left : Slice))
                {
                    return new Held(mutex);
                }
            }
            catch (AbandonedMutexException)
            {
                // The previous holder ended without releasing: the turn is ours.
                return new Held(mutex);
            }

            if (left <= TimeSpan.Zero)
            {
                break;
            }
        }

        mutex.Dispose();
        return null;
    };

    /// <summary>Released by the thread that took it: the pipeline is synchronous.</summary>
    private sealed class Held(Mutex mutex) : IDisposable
    {
        public void Dispose()
        {
            mutex.ReleaseMutex();
            mutex.Dispose();
        }
    }
}
