// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SignPort.Security;

namespace SignPort.Core.Tests;

public sealed class CanonicalFormTests
{
    [Fact]
    public void Canonical_json_matches_the_cross_language_vectors()
    {
        JsonArray cases = Vectors.Load("jcs.vectors.json")["cases"]!.AsArray();

        Assert.Equal(4, cases.Count);
        foreach (JsonNode? entry in cases)
        {
            using JsonDocument input = JsonDocument.Parse((string)entry!["input_json"]!);

            string canonical = Jcs.Canonicalize(input.RootElement);

            Assert.Equal((string)entry["canonical"]!, canonical);
            Assert.Equal(
                (string)entry["canonical_utf8_sha256"]!,
                Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))));
        }
    }

    /// <summary>RFC 8785 Appendix B.</summary>
    [Theory]
    [InlineData(0x0000000000000000UL, "0")]
    [InlineData(0x8000000000000000UL, "0")]
    [InlineData(0x0000000000000001UL, "5e-324")]
    [InlineData(0x8000000000000001UL, "-5e-324")]
    [InlineData(0x7fefffffffffffffUL, "1.7976931348623157e+308")]
    [InlineData(0x4340000000000000UL, "9007199254740992")]
    [InlineData(0x4430000000000000UL, "295147905179352830000")]
    [InlineData(0x44b52d02c7e14af5UL, "9.999999999999997e+22")]
    [InlineData(0x44b52d02c7e14af6UL, "1e+23")]
    [InlineData(0x444b1ae4d6e2ef4eUL, "999999999999999700000")]
    [InlineData(0x444b1ae4d6e2ef50UL, "1e+21")]
    [InlineData(0x3eb0c6f7a0b5ed8cUL, "9.999999999999997e-7")]
    [InlineData(0x3eb0c6f7a0b5ed8dUL, "0.000001")]
    [InlineData(0x41b3de4355555555UL, "333333333.3333333")]
    [InlineData(0xbecbf647612f3696UL, "-0.0000033333333333333333")]
    [InlineData(0x43143ff3c1cb0959UL, "1424953923781206.2")]
    public void Numbers_are_written_as_ECMAScript_writes_them(ulong bits, string expected) =>
        Assert.Equal(expected, Jcs.FormatNumber(BitConverter.UInt64BitsToDouble(bits)));

    [Theory]
    [InlineData("AA", new byte[] { 0 })]
    [InlineData("AAA", new byte[] { 0, 0 })]
    [InlineData("-_8", new byte[] { 0xFB, 0xFF })]
    public void Canonical_base64url_decodes(string text, byte[] expected) => Assert.Equal(expected, Base64UrlStrict.Decode(text));

    [Theory]
    [InlineData("")]
    [InlineData("A")]
    [InlineData("AAAAA")]
    [InlineData("AB")]
    [InlineData("AAB")]
    [InlineData("AA==")]
    [InlineData("AA ")]
    [InlineData(" AA")]
    [InlineData("AA\n")]
    [InlineData("+/8")]
    [InlineData("AÃ")]
    public void Anything_else_is_refused(string text) => Assert.Null(Base64UrlStrict.Decode(text));
}
