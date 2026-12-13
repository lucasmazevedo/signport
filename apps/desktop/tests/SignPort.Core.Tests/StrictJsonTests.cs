// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.Json;
using SignPort.Security;

namespace SignPort.Core.Tests;

public sealed class StrictJsonTests
{
    [Theory]
    [InlineData("""{"a":1,"b":[true,null,"é",-5,9007199254740991],"c":{"a":2}}""")]
    [InlineData("""{"a":"😀"}""")]
    [InlineData("""  {}  """)]
    public void Accepts(string text) => Assert.True(Parse(Encoding.UTF8.GetBytes(text)));

    [Theory]
    [InlineData("""{"a":1,"a":2}""")]
    [InlineData("""{"a":1,"\u0061":2}""")]
    [InlineData("""{"x":{"k":1,"k":1}}""")]
    [InlineData("""{"a":"\ud800"}""")]
    [InlineData("""{"\udc00":1}""")]
    [InlineData("""{"a":1} {}""")]
    [InlineData("""{"a":1}x""")]
    [InlineData("""{"a":1,}""")]
    [InlineData("""{"a":1/*c*/}""")]
    [InlineData("""{"a":1.0}""")]
    [InlineData("""{"a":1e3}""")]
    [InlineData("""{"a":9007199254740992}""")]
    [InlineData("""{"a":NaN}""")]
    [InlineData("""{"a":"unterminated""")]
    [InlineData("{\"a\":\"\u0001\"}")]
    [InlineData("""[[[[[[[[[1]]]]]]]]]""")]
    [InlineData("")]
    [InlineData("   ")]
    public void Rejects(string text) => Assert.False(Parse(Encoding.UTF8.GetBytes(text)));

    [Fact]
    public void Rejects_a_byte_order_mark_and_malformed_utf8()
    {
        Assert.False(Parse([0xEF, 0xBB, 0xBF, .. "{}"u8]));
        Assert.False(Parse([.. "{\"a\":\""u8, 0xC0, 0xAF, .. "\"}"u8]));
        Assert.False(Parse([.. "{\"a\":\""u8, 0xED, 0xA0, 0x80, .. "\"}"u8]));
    }

    [Fact]
    public void Random_bytes_never_throw()
    {
        var random = new Random(20261213);
        byte[] alphabet = "{}[]\",:\\ud800 1.e-tfn"u8.ToArray();
        for (int round = 0; round < 20_000; round++)
        {
            var bytes = new byte[random.Next(0, 40)];
            for (int i = 0; i < bytes.Length; i++)
            {
                bytes[i] = random.Next(8) == 0 ? (byte)random.Next(256) : alphabet[random.Next(alphabet.Length)];
            }

            _ = Parse(bytes);
        }
    }

    private static bool Parse(byte[] utf8) => StrictJson.TryParse(utf8, 8, out JsonElement _);
}
