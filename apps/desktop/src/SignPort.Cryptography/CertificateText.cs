// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace SignPort.Cryptography;

/// <summary>
/// The minimized form of a certificate name (plan P2 §4.2, P2-D8): the common name only, with what
/// follows a colon, long digit sequences and e-mail addresses masked. No other attribute is shown.
/// </summary>
public static partial class CertificateText
{
    private const string CommonNameOid = "2.5.4.3";
    private const string Unnamed = "(sem nome comum)";
    private const int MaxLength = 200;

    public static string CommonName(X500DistinguishedName name)
    {
        ArgumentNullException.ThrowIfNull(name);
        foreach (X500RelativeDistinguishedName part in name.EnumerateRelativeDistinguishedNames(reversed: false))
        {
            if (!part.HasMultipleElements && part.GetSingleElementType().Value == CommonNameOid)
            {
                return Mask(part.GetSingleElementValue() ?? "");
            }
        }

        return Unnamed;
    }

    public static string Mask(string commonName)
    {
        ArgumentNullException.ThrowIfNull(commonName);
        var clean = new StringBuilder(commonName.Length);
        foreach (Rune rune in commonName.EnumerateRunes())
        {
            // Control and format characters, including the bidirectional overrides, never reach a screen.
            if (Rune.GetUnicodeCategory(rune) is not (UnicodeCategory.Control or UnicodeCategory.Format))
            {
                clean.Append(rune.ToString());
            }
        }

        string text = clean.ToString();
        int colon = text.IndexOfAny([':', '：']);
        if (colon >= 0)
        {
            text = text[..colon] + ":***";
        }

        text = Email().Replace(Digits().Replace(text, "***"), "***").Trim();
        if (text.Length > MaxLength)
        {
            text = text[..(char.IsHighSurrogate(text[MaxLength - 1]) ? MaxLength - 1 : MaxLength)];
        }

        return text.Length == 0 ? Unnamed : text;
    }

    /// <summary>Nine or more digits, however punctuated: CPF, CNPJ, RG, NIS and the like.</summary>
    [GeneratedRegex(@"\p{Nd}(?:[ ./_-]{0,2}\p{Nd}){8,}", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex Digits();

    [GeneratedRegex(@"[^\s@]+@[^\s@]+", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex Email();
}
