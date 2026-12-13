// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using SignPort.Contracts;

namespace SignPort.Core;

public enum FrameStatus
{
    /// <summary>A complete message was read.</summary>
    Message,

    /// <summary>The stream ended between messages.</summary>
    End,

    /// <summary>The stream ended inside a length prefix or a body.</summary>
    Truncated,

    /// <summary>The declared length exceeds the limit; the stream cannot be resynchronized.</summary>
    Oversize,
}

/// <summary>
/// Native Messaging framing: a 32-bit length in native byte order (little-endian on the only supported
/// platform, x64) followed by that many bytes.
/// </summary>
public static class Frame
{
    public static FrameStatus Read(Stream input, out byte[] message)
    {
        message = [];
        Span<byte> prefix = stackalloc byte[4];
        int read = input.ReadAtLeast(prefix, prefix.Length, throwOnEndOfStream: false);
        if (read == 0)
        {
            return FrameStatus.End;
        }

        if (read < prefix.Length)
        {
            return FrameStatus.Truncated;
        }

        uint length = BinaryPrimitives.ReadUInt32LittleEndian(prefix);
        if (length > Protocol.MaxMessageBytes)
        {
            return FrameStatus.Oversize;
        }

        var body = new byte[length];
        if (input.ReadAtLeast(body, body.Length, throwOnEndOfStream: false) < body.Length)
        {
            return FrameStatus.Truncated;
        }

        message = body;
        return FrameStatus.Message;
    }

    public static void Write(Stream output, ReadOnlySpan<byte> message)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(message.Length, Protocol.MaxMessageBytes);
        var frame = new byte[4 + message.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(frame, (uint)message.Length);
        message.CopyTo(frame.AsSpan(4));
        output.Write(frame);
        output.Flush();
    }
}
