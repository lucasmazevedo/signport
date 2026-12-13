// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace SignPort.Security;

/// <summary>
/// RFC 8785 JSON Canonicalization Scheme over an already parsed document: members ordered by UTF-16 code
/// units, ECMAScript number formatting, minimal string escaping. Checked against jcs.vectors.json and
/// differentially against the Protocol's canonicalize (tests/diff-jcs.mjs).
/// </summary>
public static class Jcs
{
    public static string Canonicalize(JsonElement value)
    {
        var output = new StringBuilder(512);
        Write(output, value);
        return output.ToString();
    }

    private static void Write(StringBuilder output, JsonElement value)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                output.Append('{');
                bool first = true;
                foreach (JsonProperty member in value.EnumerateObject().OrderBy(m => m.Name, StringComparer.Ordinal))
                {
                    if (!first)
                    {
                        output.Append(',');
                    }

                    first = false;
                    WriteString(output, member.Name);
                    output.Append(':');
                    Write(output, member.Value);
                }

                output.Append('}');
                break;
            case JsonValueKind.Array:
                output.Append('[');
                int index = 0;
                foreach (JsonElement item in value.EnumerateArray())
                {
                    if (index++ > 0)
                    {
                        output.Append(',');
                    }

                    Write(output, item);
                }

                output.Append(']');
                break;
            case JsonValueKind.String:
                WriteString(output, value.GetString()!);
                break;
            case JsonValueKind.Number:
                output.Append(FormatNumber(value.GetDouble()));
                break;
            case JsonValueKind.True:
                output.Append("true");
                break;
            case JsonValueKind.False:
                output.Append("false");
                break;
            case JsonValueKind.Null:
                output.Append("null");
                break;
            default:
                throw new ArgumentException("Not a JSON value.", nameof(value));
        }
    }

    private static void WriteString(StringBuilder output, string text)
    {
        output.Append('"');
        foreach (char c in text)
        {
            switch (c)
            {
                case '"':
                    output.Append('\\').Append('"');
                    break;
                case '\\':
                    output.Append('\\').Append('\\');
                    break;
                case '\b':
                    output.Append('\\').Append('b');
                    break;
                case '\t':
                    output.Append('\\').Append('t');
                    break;
                case '\n':
                    output.Append('\\').Append('n');
                    break;
                case '\f':
                    output.Append('\\').Append('f');
                    break;
                case '\r':
                    output.Append('\\').Append('r');
                    break;
                case < ' ':
                    output.Append('\\').Append('u').Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    break;
                default:
                    output.Append(c);
                    break;
            }
        }

        output.Append('"');
    }

    /// <summary>Number::toString of ECMA-262, from the shortest round-trip digits .NET produces.</summary>
    public static string FormatNumber(double number)
    {
        if (!double.IsFinite(number))
        {
            throw new ArgumentException("Not a finite number.", nameof(number));
        }

        if (number == 0)
        {
            return "0";
        }

        string shortest = Math.Abs(number).ToString("R", CultureInfo.InvariantCulture);
        int exponentAt = shortest.IndexOf('E', StringComparison.Ordinal);
        int exponent = exponentAt < 0 ? 0 : int.Parse(shortest.AsSpan(exponentAt + 1), CultureInfo.InvariantCulture);
        string mantissa = exponentAt < 0 ? shortest : shortest[..exponentAt];
        int point = mantissa.IndexOf('.', StringComparison.Ordinal);
        string all = point < 0 ? mantissa : mantissa.Remove(point, 1);

        // position: where the decimal point falls relative to the first significant digit (n of ECMA-262).
        int leading = all.Length - all.TrimStart('0').Length;
        int position = (point < 0 ? mantissa.Length : point) + exponent - leading;
        string digits = all.Trim('0');
        int count = digits.Length;

        var output = new StringBuilder(32);
        if (number < 0)
        {
            output.Append('-');
        }

        if (count <= position && position <= 21)
        {
            output.Append(digits).Append('0', position - count);
        }
        else if (position is > 0 and <= 21)
        {
            output.Append(digits.AsSpan(0, position)).Append('.').Append(digits.AsSpan(position));
        }
        else if (position is > -6 and <= 0)
        {
            output.Append("0.").Append('0', -position).Append(digits);
        }
        else
        {
            output.Append(digits[0]);
            if (count > 1)
            {
                output.Append('.').Append(digits.AsSpan(1));
            }

            int power = position - 1;
            output.Append('e').Append(power < 0 ? '-' : '+').Append(Math.Abs(power).ToString(CultureInfo.InvariantCulture));
        }

        return output.ToString();
    }
}
