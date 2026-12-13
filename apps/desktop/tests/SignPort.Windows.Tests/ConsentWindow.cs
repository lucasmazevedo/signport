// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Windows.Automation;
using SignPort.Consent;
using SignPort.Core;

namespace SignPort.Windows.Tests;

/// <summary>Drives the real consent window of this process through UI Automation.</summary>
internal static class ConsentWindow
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    public static AutomationElement Await() => Await(Environment.ProcessId);

    public static AutomationElement Await(int process)
    {
        var wait = Stopwatch.StartNew();
        var mine = new AndCondition(
            new PropertyCondition(AutomationElement.ProcessIdProperty, process),
            new PropertyCondition(AutomationElement.NameProperty, ConsentText.Title));
        while (wait.Elapsed < Patience)
        {
            if (AutomationElement.RootElement.FindFirst(TreeScope.Children, mine) is { } window
                && window.FindFirst(TreeScope.Descendants, Id(WpfConsentPrompt.CancelId)) is not null)
            {
                return window;
            }

            Thread.Sleep(50);
        }

        throw new TimeoutException("The consent window did not appear.");
    }

    public static bool Open() => AutomationElement.RootElement.FindFirst(TreeScope.Children, new AndCondition(
        new PropertyCondition(AutomationElement.ProcessIdProperty, Environment.ProcessId),
        new PropertyCondition(AutomationElement.NameProperty, ConsentText.Title))) is not null;

    public static bool Enabled(AutomationElement window, string id) =>
        window.FindFirst(TreeScope.Descendants, Id(id)).Current.IsEnabled;

    public static void Press(AutomationElement window, string id)
    {
        var wait = Stopwatch.StartNew();
        while (!Enabled(window, id))
        {
            Assert.True(wait.Elapsed < Patience, $"{id} stayed disabled.");
            Thread.Sleep(50);
        }

        AutomationElement button = window.FindFirst(TreeScope.Descendants, Id(id));
        ((InvokePattern)button.GetCurrentPattern(InvokePattern.Pattern)).Invoke();
    }

    public static void Close(AutomationElement window) =>
        ((WindowPattern)window.GetCurrentPattern(WindowPattern.Pattern)).Close();

    private static PropertyCondition Id(string id) => new(AutomationElement.AutomationIdProperty, id);
}
