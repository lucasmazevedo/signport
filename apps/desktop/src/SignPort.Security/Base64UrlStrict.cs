// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Text;

namespace SignPort.Security;

/// <summary>
/// Canonical unpadded Base64url (RFC 7515 §2): that alphabet only, a possible length and zero unused
/// bits, checked by re-encoding. Returns null for anything else.
/// </summary>
public static class Base64UrlStrict
{
    public static byte[]? Decode(string text)
    {
        if (text.Length == 0 || text.Length % 4 == 1)
        {
            return null;
        }

        foreach (char c in text)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            {
                return null;
            }
        }

        byte[] bytes;
        try
        {
            bytes = Base64Url.DecodeFromChars(text);
        }
        catch (FormatException)
        {
            return null;
        }

        return string.Equals(Base64Url.EncodeToString(bytes), text, StringComparison.Ordinal) ? bytes : null;
    }
}
