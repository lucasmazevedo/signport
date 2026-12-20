// SPDX-License-Identifier: GPL-3.0-or-later
using SignPort.Core;

namespace SignPort.Core.Tests;

/// <summary>The text of the selection window: Brazilian Portuguese, truthful about the disclosure, and neutral to hostile input.</summary>
public sealed class SelectionTextTests
{
    private static SelectionRequest Request(SelectionPurpose purpose, string? title = "Contrato de teste") => new(
        purpose, "https://app.example.invalid", "https://app.example.invalid", title, TimeSpan.FromSeconds(60),
        [new SelectionOffer(new string('a', 64), "TITULAR SINTETICO", new DateTime(2027, 6, 30, 0, 0, 0, DateTimeKind.Utc), "RSA")]);

    [Fact]
    public void The_title_is_its_own_and_distinct_from_the_other_native_windows()
    {
        Assert.NotEqual(ConsentText.Title, SelectionText.Title);
        Assert.NotEqual(TrustRemovalText.Title, SelectionText.Title);
        Assert.Contains("certificado", SelectionText.Title, StringComparison.Ordinal);
    }

    [Fact]
    public void An_identification_says_that_the_site_gets_no_name_no_certificate_and_no_key()
    {
        string text = SelectionText.Disclosure(Request(SelectionPurpose.Identify));

        Assert.Contains("https://app.example.invalid", text, StringComparison.Ordinal);
        Assert.Contains("parcialmente oculto", text, StringComparison.Ordinal);
        Assert.Contains("tipo da chave", text, StringComparison.Ordinal);
        Assert.DoesNotContain("apenas", text, StringComparison.Ordinal);
        Assert.Contains("não recebe o seu nome", text, StringComparison.Ordinal);
        Assert.DoesNotContain("certificado completo", text, StringComparison.Ordinal);
    }

    [Fact]
    public void A_signing_selection_says_that_the_page_and_its_server_get_the_whole_certificate_with_name_and_document()
    {
        string text = SelectionText.Disclosure(Request(SelectionPurpose.Signing));

        Assert.Contains("https://app.example.invalid", text, StringComparison.Ordinal);
        Assert.Contains("a página e o servidor dela", text, StringComparison.Ordinal);
        Assert.Contains("certificado completo", text, StringComparison.Ordinal);
        Assert.Contains("nome", text, StringComparison.Ordinal);
        Assert.Contains("CPF ou CNPJ", text, StringComparison.Ordinal);
        Assert.Contains("não recebe a sua chave privada nem a sua senha", text, StringComparison.Ordinal);
    }

    [Fact]
    public void A_selection_is_never_presented_as_a_signature()
    {
        Assert.Contains("não assina nada", SelectionText.NotSigning, StringComparison.Ordinal);
        Assert.DoesNotContain("Assinar", SelectionText.ChooseLabel, StringComparison.Ordinal);
        Assert.DoesNotContain("assinar", SelectionText.Question(Request(SelectionPurpose.Identify)), StringComparison.Ordinal);
    }

    [Fact]
    public void Hostile_text_is_shown_as_code_points_and_the_document_title_is_quoted()
    {
        SelectionRequest request = Request(SelectionPurpose.Signing, "Contrato‮oculto​");

        string title = SelectionText.Lines(request).Single(l => l.Label.StartsWith("Documento", StringComparison.Ordinal)).Value;

        Assert.StartsWith("«", title, StringComparison.Ordinal);
        Assert.EndsWith("»", title, StringComparison.Ordinal);
        Assert.Contains("⟨U+202E⟩", title, StringComparison.Ordinal);
        Assert.Contains("⟨U+200B⟩", title, StringComparison.Ordinal);
        Assert.DoesNotContain("‮", title, StringComparison.Ordinal);
    }

    [Fact]
    public void An_identification_shows_no_document_line()
    {
        Assert.DoesNotContain(SelectionText.Lines(Request(SelectionPurpose.Identify, title: "Segredo")), l => l.Value.Contains("Segredo", StringComparison.Ordinal));
    }

    [Fact]
    public void An_offer_shows_the_holder_and_the_validity_in_the_Brazilian_format()
    {
        string text = SelectionText.Offer(Request(SelectionPurpose.Identify).Offers[0]);

        Assert.Equal("TITULAR SINTETICO — válido até 30/06/2027", text);
    }
}
