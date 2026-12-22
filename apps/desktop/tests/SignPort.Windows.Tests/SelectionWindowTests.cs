// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Windows.Automation;
using SignPort.Consent;
using SignPort.Core;

namespace SignPort.Windows.Tests;

/// <summary>
/// The real selection window (ADR-0021, ADR-0022), driven through UI Automation in this process. Automated evidence of its
/// behaviour only: whether it gets the foreground when a browser starts the host on Windows 11, focus behaviour with the real
/// provider and screen-reader use are hardware evidence and are NOT established here.
/// </summary>
[Collection(NativeWindows.Name)]
public sealed class SelectionWindowTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);
    private static readonly string FirstSha = new('a', 64);
    private static readonly string SecondSha = new('b', 64);

    private static SelectionRequest Request(SelectionPurpose purpose = SelectionPurpose.Signing, TimeSpan? lifetime = null) => new(
        purpose, "https://app.example.invalid", "https://app.example.invalid", purpose == SelectionPurpose.Signing ? "Contrato de teste" : null,
        lifetime ?? TimeSpan.FromSeconds(60),
        [
            new SelectionOffer(FirstSha, "PRIMEIRO TITULAR SINTETICO", "EMISSOR SINTETICO", new DateTime(2027, 6, 30, 0, 0, 0, DateTimeKind.Utc), "RSA"),
            new SelectionOffer(SecondSha, "SEGUNDO TITULAR SINTETICO", "EMISSOR SINTETICO", new DateTime(2028, 1, 31, 0, 0, 0, DateTimeKind.Utc), "RSA"),
        ]);

    [Theory]
    [InlineData("cancel")]
    [InlineData("close")]
    public async Task Cancel_or_close_chooses_nothing(string how)
    {
        Task<string?> answer = Task.Run(() => new WpfSelectionPrompt(0).Choose(Request(), CancellationToken.None), TestContext.Current.CancellationToken);
        AutomationElement window = Await();
        if (how == "cancel")
        {
            Press(window, WpfSelectionPrompt.CancelId);
        }
        else
        {
            ((WindowPattern)window.GetCurrentPattern(WindowPattern.Pattern)).Close();
        }

        Assert.Null(await answer.WaitAsync(Patience, TestContext.Current.CancellationToken));
        Assert.False(Open());
    }

    [Fact]
    public async Task Focus_is_on_cancel_nothing_is_chosen_by_default_and_the_text_is_truthful()
    {
        Task<string?> answer = Task.Run(() => new WpfSelectionPrompt(0).Choose(Request(), CancellationToken.None), TestContext.Current.CancellationToken);
        AutomationElement window = Await();
        bool cancelFocused = WaitFor(() => Element(window, WpfSelectionPrompt.CancelId).Current.HasKeyboardFocus);
        string text = Texts(window);
        bool chooseEnabledWithoutChoice = Element(window, WpfSelectionPrompt.ChooseId).Current.IsEnabled;
        int selected = ((SelectionPattern)Element(window, WpfSelectionPrompt.OffersId).GetCurrentPattern(SelectionPattern.Pattern)).Current.GetSelection().Length;

        Press(window, WpfSelectionPrompt.CancelId);
        await answer.WaitAsync(Patience, TestContext.Current.CancellationToken);

        Assert.True(cancelFocused, "focus was not on Cancel");
        Assert.False(chooseEnabledWithoutChoice);
        Assert.Equal(0, selected);
        Assert.Contains("https://app.example.invalid", text, StringComparison.Ordinal);
        Assert.Contains("certificado completo", text, StringComparison.Ordinal);
        Assert.Contains("não assina nada", text, StringComparison.Ordinal);
        Assert.Contains("Contrato de teste", text, StringComparison.Ordinal);
        Assert.Contains("válido até 30/06/2027", text, StringComparison.Ordinal);
        Assert.NotEqual(ConsentText.Title, SelectionText.Title);
    }

    [Fact]
    public async Task The_chosen_certificate_is_the_one_selected_in_the_list()
    {
        Task<string?> answer = Task.Run(() => new WpfSelectionPrompt(0).Choose(Request(), CancellationToken.None), TestContext.Current.CancellationToken);
        AutomationElement window = Await();

        ((SelectionItemPattern)Element(window, WpfSelectionPrompt.OfferId(1)).GetCurrentPattern(SelectionItemPattern.Pattern)).Select();
        Press(window, WpfSelectionPrompt.ChooseId);

        Assert.Equal(SecondSha, await answer.WaitAsync(Patience, TestContext.Current.CancellationToken));
        Assert.True(WaitFor(() => !Open()), "the window stayed open");
    }

    /// <summary>The delay is longer than any observation here, so the disabled state does not depend on how fast the window appeared.</summary>
    [Fact]
    public async Task Choosing_is_impossible_before_the_delay_even_with_a_selection()
    {
        var prompt = new WpfSelectionPrompt(0, TimeSpan.FromMinutes(10));
        Task<string?> answer = Task.Run(() => prompt.Choose(Request(), CancellationToken.None), TestContext.Current.CancellationToken);
        AutomationElement window = Await();

        ((SelectionItemPattern)Element(window, WpfSelectionPrompt.OfferId(0)).GetCurrentPattern(SelectionItemPattern.Pattern)).Select();
        Thread.Sleep(WpfSelectionPrompt.EnableDelay * 2);
        AutomationElement choose = Element(window, WpfSelectionPrompt.ChooseId);

        Assert.False(choose.Current.IsEnabled, "enabled after the product delay although the window was given another one");
        Assert.Throws<ElementNotEnabledException>(() => ((InvokePattern)choose.GetCurrentPattern(InvokePattern.Pattern)).Invoke());
        Assert.False(answer.IsCompleted, "the window closed or answered without a click");
        Press(window, WpfSelectionPrompt.CancelId);
        Assert.Null(await answer.WaitAsync(Patience, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_disconnection_closes_the_window_with_no_choice()
    {
        using var disconnect = new CancellationTokenSource();
        Task<string?> answer = Task.Run(() => new WpfSelectionPrompt(0).Choose(Request(), disconnect.Token), TestContext.Current.CancellationToken);
        _ = Await();

        disconnect.Cancel();

        Assert.Null(await answer.WaitAsync(Patience, TestContext.Current.CancellationToken));
        Assert.True(WaitFor(() => !Open()), "the window stayed open");
    }

    [Fact]
    public async Task The_window_closes_by_itself_at_the_end_of_its_lifetime_with_no_choice()
    {
        Task<string?> answer = Task.Run(() => new WpfSelectionPrompt(0).Choose(Request(lifetime: TimeSpan.FromSeconds(2)), CancellationToken.None), TestContext.Current.CancellationToken);
        _ = Await();

        Assert.Null(await answer.WaitAsync(Patience, TestContext.Current.CancellationToken));
        Assert.True(WaitFor(() => !Open()), "the window stayed open");
    }

    [Fact]
    public void A_request_with_no_time_or_no_offer_opens_no_window()
    {
        var prompt = new WpfSelectionPrompt(0);

        Assert.Null(prompt.Choose(Request(lifetime: TimeSpan.Zero), CancellationToken.None));
        Assert.Null(prompt.Choose(Request() with { Offers = [] }, CancellationToken.None));
        Assert.False(Open());
    }

    [Fact]
    public async Task The_identification_window_never_speaks_of_the_whole_certificate()
    {
        Task<string?> answer = Task.Run(() => new WpfSelectionPrompt(0).Choose(Request(SelectionPurpose.Identify), CancellationToken.None), TestContext.Current.CancellationToken);
        AutomationElement window = Await();
        string text = Texts(window);

        Press(window, WpfSelectionPrompt.CancelId);
        await answer.WaitAsync(Patience, TestContext.Current.CancellationToken);

        Assert.Contains("parcialmente oculto", text, StringComparison.Ordinal);
        Assert.DoesNotContain("certificado completo", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Contrato de teste", text, StringComparison.Ordinal);
    }

    private static string Texts(AutomationElement window) => string.Join("\n", window.FindAll(TreeScope.Descendants, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Text))
        .Cast<AutomationElement>().Concat(window.FindAll(TreeScope.Descendants, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.ListItem)).Cast<AutomationElement>())
        .Select(e => e.Current.Name));

    private static AutomationElement Await()
    {
        AutomationElement? found = null;
        Assert.True(WaitFor(() =>
        {
            found = AutomationElement.RootElement.FindFirst(TreeScope.Children, Mine());
            return found?.FindFirst(TreeScope.Descendants, Id(WpfSelectionPrompt.CancelId)) is not null;
        }), "The selection window did not appear.");
        return found!;
    }

    private static bool Open() => AutomationElement.RootElement.FindFirst(TreeScope.Children, Mine()) is not null;

    private static AndCondition Mine() => new(
        new PropertyCondition(AutomationElement.ProcessIdProperty, Environment.ProcessId),
        new PropertyCondition(AutomationElement.NameProperty, SelectionText.Title));

    private static AutomationElement Element(AutomationElement window, string id) => window.FindFirst(TreeScope.Descendants, Id(id));

    private static void Press(AutomationElement window, string id)
    {
        Assert.True(WaitFor(() => Element(window, id).Current.IsEnabled), $"{id} stayed disabled.");
        ((InvokePattern)Element(window, id).GetCurrentPattern(InvokePattern.Pattern)).Invoke();
    }

    private static bool WaitFor(Func<bool> condition)
    {
        var wait = Stopwatch.StartNew();
        while (wait.Elapsed < Patience)
        {
            if (condition())
            {
                return true;
            }

            Thread.Sleep(50);
        }

        return false;
    }

    private static PropertyCondition Id(string id) => new(AutomationElement.AutomationIdProperty, id);
}
