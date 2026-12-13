// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Text;
using SignPort.Contracts;
using SignPort.Security;

namespace SignPort.Core;

/// <summary>
/// What the user is asked to approve. The installation is the trust record whose key verified the
/// signature: its issuer is what the operator pinned. The manifest is what that Hub says.
/// </summary>
public sealed record ConsentRequest(TrustedInstance Installation, ConsentManifest Manifest, string CertificateName, DateTimeOffset ExpiresAt)
{
    public override string ToString() => nameof(ConsentRequest);
}

/// <summary>An approval, held open until the signature ends.</summary>
public interface IConsentSession : IDisposable
{
    /// <summary>The window a provider may use as the parent of its PIN window; 0 for none.</summary>
    nint WindowHandle { get; }

    /// <summary>The user took the approval back, for example by closing the window.</summary>
    bool Withdrawn { get; }
}

public interface IConsentPrompt
{
    /// <summary>Null on cancel, close, expiry or disconnection. Only an explicit approval returns a session.</summary>
    IConsentSession? Confirm(ConsentRequest request, CancellationToken cancel);
}

public sealed record ConsentLine(string Label, string Value);

public sealed record ConsentSection(string Heading, IReadOnlyList<ConsentLine> Lines);

/// <summary>The text of the native window, built here so that it is tested without one.</summary>
public static class ConsentText
{
    public const string Title = "SignPort — confirmar assinatura";

    public static IReadOnlyList<ConsentSection> Sections(ConsentRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        ConsentManifest manifest = request.Manifest;
        return
        [
            new("Instalação confiada neste computador",
            [
                new("Endereço fixado (issuer)", Visible(request.Installation.Issuer)),
                new("Identificador", Visible(request.Installation.InstanceId)),
            ]),
            new("Operação",
            [
                new("Tipo", "Assinatura digital (RSA SHA-256) de um documento"),
                new("Finalidade", Visible(manifest.Purpose)),
                new("Documento", Visible(manifest.DocumentTitle)),
                new("Versão", manifest.DocumentVersion.ToString(CultureInfo.InvariantCulture)),
                new("SHA-256 do documento", manifest.DocumentSha256),
            ]),
            new("Informado pela instalação",
            [
                new("Nome", Visible(manifest.InstanceName)),
                new("Página", Visible(manifest.InstanceOrigin)),
                new("Assinante", Visible(manifest.SignerDisplayName)),
            ]),
            new("Certificado neste computador",
            [
                new("Titular", Visible(request.CertificateName)),
                new("Descrição", Visible(manifest.CertificateSubject)),
                new("SHA-256", manifest.CertificateSha256),
            ]),
        ];
    }

    /// <summary>Invisible, bidirectional and unusual space characters are shown as their code points.</summary>
    public static string Visible(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var shown = new StringBuilder(text.Length);
        foreach (Rune rune in text.EnumerateRunes())
        {
            UnicodeCategory category = Rune.GetUnicodeCategory(rune);
            bool hidden = category is UnicodeCategory.Format or UnicodeCategory.Control or UnicodeCategory.LineSeparator
                or UnicodeCategory.ParagraphSeparator or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned
                || (category == UnicodeCategory.SpaceSeparator && rune.Value != ' ')
                || rune.Value is >= 0xFE00 and <= 0xFE0F or >= 0xE0100 and <= 0xE01EF or 0x034F or 0x115F or 0x1160 or 0x3164 or 0xFFA0;
            shown.Append(hidden ? $"⟨U+{rune.Value:X4}⟩" : rune.ToString());
        }

        return shown.ToString();
    }
}
