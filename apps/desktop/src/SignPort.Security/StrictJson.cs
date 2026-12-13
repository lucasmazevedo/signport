// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using System.Text.Unicode;

namespace SignPort.Security;

/// <summary>
/// Strict profile for untrusted JSON: well-formed UTF-8 without BOM, one value, no comments or trailing
/// commas, bounded depth, unique member names after unescaping, no lone surrogates, and numbers limited
/// to plain integers that survive a round trip through an IEEE double (RFC 7493).
/// </summary>
public static class StrictJson
{
    private const long MaxSafeInteger = 9_007_199_254_740_991;

    /// <summary>Returns false for anything outside the profile; never throws on hostile input.</summary>
    public static bool TryParse(ReadOnlyMemory<byte> utf8, int maxDepth, out JsonElement root)
    {
        root = default;
        ReadOnlySpan<byte> span = utf8.Span;
        if (!Utf8.IsValid(span) || span.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]))
        {
            return false;
        }

        try
        {
            if (!HasStrictShape(span, maxDepth))
            {
                return false;
            }

            using JsonDocument document = JsonDocument.Parse(utf8, new JsonDocumentOptions { MaxDepth = maxDepth });
            root = document.RootElement.Clone();
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            // Utf8JsonReader.GetString reports an escaped lone surrogate this way.
            return false;
        }
    }

    private static bool HasStrictShape(ReadOnlySpan<byte> utf8, int maxDepth)
    {
        var reader = new Utf8JsonReader(utf8, new JsonReaderOptions { MaxDepth = maxDepth });
        var names = new Stack<HashSet<string>>();
        bool any = false;
        while (reader.Read())
        {
            any = true;
            switch (reader.TokenType)
            {
                case JsonTokenType.StartObject:
                    names.Push(new HashSet<string>(StringComparer.Ordinal));
                    break;
                case JsonTokenType.EndObject:
                    names.Pop();
                    break;
                case JsonTokenType.PropertyName:
                    if (!names.Peek().Add(reader.GetString()!))
                    {
                        return false;
                    }

                    break;
                case JsonTokenType.String:
                    _ = reader.GetString();
                    break;
                case JsonTokenType.Number:
                    if (reader.ValueSpan.IndexOfAny((byte)'.', (byte)'e', (byte)'E') >= 0
                        || !reader.TryGetInt64(out long number)
                        || number is > MaxSafeInteger or < -MaxSafeInteger)
                    {
                        return false;
                    }

                    break;
            }
        }

        return any;
    }
}
