// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SignPort.Contracts;

/// <summary>Building blocks of the hand-written closed validators.</summary>
internal static class Shape
{
    public const long MaxUnixTime = 253_402_300_799;

    /// <summary>An object with every required member and nothing outside required and optional.</summary>
    public static bool Closed(JsonElement value, ReadOnlySpan<string> required, ReadOnlySpan<string> optional = default)
    {
        if (value.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        int found = 0;
        foreach (JsonProperty member in value.EnumerateObject())
        {
            if (required.Contains(member.Name))
            {
                found++;
            }
            else if (!optional.Contains(member.Name))
            {
                return false;
            }
        }

        return found == required.Length;
    }

    public static bool Matches(JsonElement value, Regex pattern, int maxLength = 128, int minLength = 1) =>
        value.ValueKind == JsonValueKind.String
        && value.GetString() is { } text
        && text.Length >= minLength && text.Length <= maxLength
        && pattern.IsMatch(text);

    public static bool Constant(JsonElement value, string expected) =>
        value.ValueKind == JsonValueKind.String && value.ValueEquals(expected);

    /// <summary>ShortText and DisplayText: no C0 control or DEL; length counted in code points.</summary>
    public static bool Text(JsonElement value, int maxCodePoints)
    {
        if (value.ValueKind != JsonValueKind.String || value.GetString() is not { Length: > 0 } text)
        {
            return false;
        }

        int count = 0;
        foreach (System.Text.Rune rune in text.EnumerateRunes())
        {
            if (rune.Value < 0x20 || rune.Value == 0x7F || ++count > maxCodePoints)
            {
                return false;
            }
        }

        return true;
    }

    public static bool Integer(JsonElement value, long minimum, long maximum) =>
        value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out long number) && number >= minimum && number <= maximum;
}
