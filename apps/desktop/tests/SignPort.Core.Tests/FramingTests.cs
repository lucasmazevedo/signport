// SPDX-License-Identifier: GPL-3.0-or-later
using SignPort.Contracts;

namespace SignPort.Core.Tests;

public sealed class FramingTests
{
    [Fact]
    public void Reads_frames_delivered_one_byte_at_a_time()
    {
        var input = new Trickle(TestData.Framed("first", "", "second"));

        Assert.Equal(FrameStatus.Message, Frame.Read(input, out byte[] first));
        Assert.Equal("first"u8.ToArray(), first);
        Assert.Equal(FrameStatus.Message, Frame.Read(input, out byte[] empty));
        Assert.Empty(empty);
        Assert.Equal(FrameStatus.Message, Frame.Read(input, out byte[] second));
        Assert.Equal("second"u8.ToArray(), second);
        Assert.Equal(FrameStatus.End, Frame.Read(input, out _));
    }

    [Theory]
    [InlineData(new byte[] { 1 })]
    [InlineData(new byte[] { 1, 0, 0 })]
    [InlineData(new byte[] { 2, 0, 0, 0 })]
    [InlineData(new byte[] { 2, 0, 0, 0, 123 })]
    public void Partial_end_of_stream_is_truncation(byte[] bytes)
    {
        Assert.Equal(FrameStatus.Truncated, Frame.Read(new MemoryStream(bytes), out byte[] message));
        Assert.Empty(message);
    }

    [Theory]
    [InlineData(Protocol.MaxMessageBytes + 1u)]
    [InlineData(0x7FFF_FFFFu)]
    [InlineData(0xFFFF_FFFFu)]
    public void Oversize_length_is_refused_before_any_body_allocation(uint length)
    {
        var input = new MemoryStream(BitConverter.GetBytes(length));

        long before = GC.GetAllocatedBytesForCurrentThread();
        FrameStatus status = Frame.Read(input, out _);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.Equal(FrameStatus.Oversize, status);
        Assert.True(allocated < 4096, $"allocated {allocated} bytes");
    }

    [Fact]
    public void The_largest_message_is_accepted_and_nothing_larger_is_written()
    {
        var input = new MemoryStream(TestData.Framed(new[] { new byte[Protocol.MaxMessageBytes] }));

        Assert.Equal(FrameStatus.Message, Frame.Read(input, out byte[] message));
        Assert.Equal(Protocol.MaxMessageBytes, message.Length);
        Assert.Throws<ArgumentOutOfRangeException>(() => Frame.Write(new MemoryStream(), new byte[Protocol.MaxMessageBytes + 1]));
    }

    private sealed class Trickle(byte[] bytes) : MemoryStream(bytes)
    {
        public override int Read(byte[] buffer, int offset, int count) => base.Read(buffer, offset, Math.Min(count, 1));

        public override int Read(Span<byte> buffer) => base.Read(buffer[..Math.Min(buffer.Length, 1)]);
    }
}
