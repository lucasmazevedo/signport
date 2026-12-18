// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Windows.Automation;
using SignPort.Consent;
using SignPort.Contracts;
using SignPort.Core;
using SignPort.Security;

namespace SignPort.Windows.Tests;

/// <summary>
/// The real trust removal window (plan P3 §6.2), driven through UI Automation in this process. Automated
/// evidence of its behaviour only: whether it gets the foreground when a browser starts the host on Windows 11
/// is hardware evidence and is NOT established here.
/// </summary>
[Collection(NativeWindows.Name)]
public sealed class TrustRemovalWindowTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    private static TrustRemovalRequest Request() => new(new TrustedInstance(
        "01936f3c-0000-7000-8000-0000000000aa", "https://a.example.invalid", [new PublicJwk("kid-a", new string('A', 43), new string('B', 43))]));

    [Theory]
    [InlineData("cancel")]
    [InlineData("close")]
    public void Cancel_or_close_is_a_refusal(string how)
    {
        Task<bool> answer = Task.Run(() => new WpfTrustRemovalPrompt(0).Confirm(Request(), CancellationToken.None), TestContext.Current.CancellationToken);
        AutomationElement window = Await();
        if (how == "cancel")
        {
            Press(window, WpfTrustRemovalPrompt.CancelId);
        }
        else
        {
            ((WindowPattern)window.GetCurrentPattern(WindowPattern.Pattern)).Close();
        }

        Assert.True(answer.Wait(Patience, TestContext.Current.CancellationToken));
        Assert.False(answer.Result);
        Assert.False(Open());
    }

    [Fact]
    public void Removal_is_disabled_at_first_focus_is_on_cancel_and_the_text_is_the_stored_record()
    {
        var shown = Stopwatch.StartNew();
        Task<bool> answer = Task.Run(() => new WpfTrustRemovalPrompt(0).Confirm(Request(), CancellationToken.None), TestContext.Current.CancellationToken);
        AutomationElement window = Await();
        bool enabledAtOnce = Element(window, WpfTrustRemovalPrompt.ConfirmId).Current.IsEnabled;
        bool early = shown.Elapsed < WpfTrustRemovalPrompt.EnableDelay;
        bool cancelFocused = WaitFor(() => Element(window, WpfTrustRemovalPrompt.CancelId).Current.HasKeyboardFocus);
        string text = string.Join("\n", window.FindAll(TreeScope.Descendants, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Text))
            .Cast<AutomationElement>().Select(e => e.Current.Name));

        Press(window, WpfTrustRemovalPrompt.ConfirmId);

        Assert.True(answer.Wait(Patience, TestContext.Current.CancellationToken));
        Assert.True(answer.Result);
        Assert.True(!early || !enabledAtOnce, "the removal button was enabled before the delay");
        Assert.True(cancelFocused, "focus was not on Cancel");
        Assert.Contains("https://a.example.invalid", text, StringComparison.Ordinal);
        Assert.Contains("01936f3c-0000-7000-8000-0000000000aa", text, StringComparison.Ordinal);
        Assert.DoesNotContain(new string('A', 43), text, StringComparison.Ordinal);
        Assert.NotEqual(ConsentText.Title, TrustRemovalText.Title);
    }

    [Fact]
    public void A_disconnection_closes_the_window_as_a_refusal()
    {
        using var disconnect = new CancellationTokenSource();
        Task<bool> answer = Task.Run(() => new WpfTrustRemovalPrompt(0).Confirm(Request(), disconnect.Token), TestContext.Current.CancellationToken);
        _ = Await();

        disconnect.Cancel();

        Assert.True(answer.Wait(Patience, TestContext.Current.CancellationToken));
        Assert.False(answer.Result);
        Assert.True(WaitFor(() => !Open()), "the window stayed open");
    }

    private static AutomationElement Await()
    {
        AutomationElement? found = null;
        Assert.True(WaitFor(() =>
        {
            found = AutomationElement.RootElement.FindFirst(TreeScope.Children, Mine());
            return found?.FindFirst(TreeScope.Descendants, Id(WpfTrustRemovalPrompt.CancelId)) is not null;
        }), "The removal window did not appear.");
        return found!;
    }

    private static bool Open() => AutomationElement.RootElement.FindFirst(TreeScope.Children, Mine()) is not null;

    private static AndCondition Mine() => new(
        new PropertyCondition(AutomationElement.ProcessIdProperty, Environment.ProcessId),
        new PropertyCondition(AutomationElement.NameProperty, TrustRemovalText.Title));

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

/// <summary>Tests that show a native window of this process never run at the same time: focus is global.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class NativeWindows
{
    public const string Name = "native windows";
}
