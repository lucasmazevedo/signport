// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core;

/// <summary>The life of one host process: answer framed messages until the browser closes the pipe.</summary>
public static class HostSession
{
    public const int Ok = 0;
    public const int ProtocolFailure = 65;
    public const int Denied = 77;

    public static int Run(Stream input, Stream output, bool callerAllowed, Dispatcher dispatcher, HostLog log)
    {
        try
        {
            while (true)
            {
                FrameStatus status = Frame.Read(input, out byte[] message);
                switch (status)
                {
                    case FrameStatus.End:
                        return Ok;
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
                    string? requestId = StrictJson.TryParse(message, Protocol.MaxJsonDepth, out JsonElement request)
                        ? Dispatcher.RequestIdOf(request)
                        : null;
                    Frame.Write(output, Responses.Failure(requestId, ErrorCodes.OriginDenied));
                    return Denied;
                }

                Frame.Write(output, dispatcher.Handle(message));
            }
        }
        catch (IOException exception)
        {
            log.Write(HostEvent.Framing, "PIPE_CLOSED", exception: exception);
            return ProtocolFailure;
        }
    }
}
