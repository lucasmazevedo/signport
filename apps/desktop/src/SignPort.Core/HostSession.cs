// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Text.Json;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core;

/// <summary>
/// The life of one host process: answer framed messages until the browser closes the pipe. A separate
/// thread reads it, so that the end of input is seen while a request is being served and cancels it.
/// </summary>
public static class HostSession
{
    public const int Ok = 0;
    public const int ProtocolFailure = 65;
    public const int Denied = 77;

    /// <summary>Requests that may wait behind the one being served.</summary>
    public const int MaxPending = 64;

    private sealed record Received(FrameStatus Status, byte[] Message, IOException? Failure, bool Overflow = false);

    public static int Run(Stream input, Stream output, bool callerAllowed, Dispatcher dispatcher, HostLog log)
    {
        // Neither is disposed: the reader may still be blocked on the pipe when the process ends.
        var received = new BlockingCollection<Received>(boundedCapacity: MaxPending);
        var disconnected = new CancellationTokenSource();
        new Thread(() => Read(input, received, disconnected)) { IsBackground = true }.Start();
        try
        {
            while (true)
            {
                Received next = received.Take();
                if (next.Overflow)
                {
                    log.Write(HostEvent.Framing, "OVERFLOW");
                    return ProtocolFailure;
                }

                switch (next.Status)
                {
                    case FrameStatus.End:
                        return Ok;
                    case FrameStatus.Truncated when next.Failure is { } failure:
                        log.Write(HostEvent.Framing, "PIPE_CLOSED", exception: failure);
                        return ProtocolFailure;
                    case FrameStatus.Truncated:
                        log.Write(HostEvent.Framing, "TRUNCATED");
                        return ProtocolFailure;
                    case FrameStatus.Oversize:
                        log.Write(HostEvent.Framing, "OVERSIZE");
                        Frame.Write(output, Responses.Failure(null, ErrorCodes.InvalidMessage));
                        return ProtocolFailure;
                }

                if (!callerAllowed)
                {
                    // One correlated refusal; nothing else of the message is used.
                    log.Write(HostEvent.CallerDenied, ErrorCodes.OriginDenied);
                    string? requestId = StrictJson.TryParse(next.Message, Protocol.MaxJsonDepth, out JsonElement request)
                        ? Dispatcher.RequestIdOf(request)
                        : null;
                    Frame.Write(output, Responses.Failure(requestId, ErrorCodes.OriginDenied));
                    return Denied;
                }

                Frame.Write(output, dispatcher.Handle(next.Message, disconnected.Token));
            }
        }
        catch (IOException exception)
        {
            log.Write(HostEvent.Framing, "PIPE_CLOSED", exception: exception);
            return ProtocolFailure;
        }
    }

    private static void Read(Stream input, BlockingCollection<Received> received, CancellationTokenSource disconnected)
    {
        Received next;
        do
        {
            try
            {
                FrameStatus status = Frame.Read(input, out byte[] message);
                next = new Received(status, message, null);
            }
            catch (IOException exception)
            {
                next = new Received(FrameStatus.Truncated, [], exception);
            }
#pragma warning disable CA1031 // Handed to the serving thread as a failed read; nothing else may escape here.
            catch (Exception)
#pragma warning restore CA1031
            {
                next = new Received(FrameStatus.Truncated, [], new IOException("read failed"));
            }

            if (next.Status != FrameStatus.Message)
            {
                disconnected.Cancel();
            }

            // The pipe is never left unread while a request is served, or its end would go unseen: a
            // caller that outruns the queue ends the session instead.
            if (!received.TryAdd(next))
            {
                disconnected.Cancel();
                received.Add(next.Status == FrameStatus.Message ? next with { Overflow = true } : next);
                return;
            }
        }
        while (next.Status == FrameStatus.Message);
    }
}
