// SPDX-License-Identifier: GPL-3.0-or-later
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Threading;
using Dispatcher = System.Windows.Threading.Dispatcher;
using SignPort.Core;

namespace SignPort.Consent;

/// <summary>
/// The native window that confirms the removal of one trusted installation (plan P3 §6.2): its own STA thread,
/// top-most, its own title, text from the stored record only, focus and default on Cancel, the removal button
/// enabled after a delay, closed at the end of its lifetime or when the connection ends. Anything but a click on
/// the removal button is a refusal, also a failure of the window itself. Windows decides whether it comes to the
/// foreground; that is hardware evidence, not established here.
/// </summary>
public sealed class WpfTrustRemovalPrompt(nint owner, TimeSpan? enableDelay = null) : ITrustRemovalPrompt
{
    /// <summary>The product delay. Only tests pass another one, to observe the disabled state without a race.</summary>
    public static readonly TimeSpan EnableDelay = TimeSpan.FromMilliseconds(1500);

    /// <summary>The window closes by itself after this long, as a refusal.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(120);

    public const string ConfirmId = "remove";
    public const string CancelId = "cancel";

    public bool Confirm(TrustRemovalRequest request, CancellationToken cancel)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (cancel.IsCancellationRequested)
        {
            return false;
        }

        var decision = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        Window? window = null;
        var thread = new Thread(() =>
        {
            try
            {
                Dispatcher.CurrentDispatcher.UnhandledException += (_, failure) =>
                {
                    failure.Handled = true;
                    decision.TrySetResult(false);
                    window?.Close();
                };
                Window built = Build(request, decision);
                window = built;
                if (!decision.Task.IsCompleted)
                {
                    built.ShowDialog();
                }
            }
#pragma warning disable CA1031 // A window that cannot be shown is a refusal, never a confirmation.
            catch (Exception)
#pragma warning restore CA1031
            {
            }
            finally
            {
                decision.TrySetResult(false);
                window = null;
                Dispatcher.CurrentDispatcher.InvokeShutdown();
            }
        })
        { IsBackground = true, Name = "trust-removal" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();

        void Close()
        {
            decision.TrySetResult(false);
            Window? open = window;
            open?.Dispatcher.BeginInvoke(open.Close);
        }

        using (cancel.Register(Close))
        {
            // Bounded even if the window never renders and so never starts its own timer.
            if (!decision.Task.Wait(Lifetime + TimeSpan.FromSeconds(5), CancellationToken.None))
            {
                Close();
            }
        }

        bool confirmed = decision.Task.GetAwaiter().GetResult();
        Close();
        thread.Join(TimeSpan.FromSeconds(5));
        return confirmed && !cancel.IsCancellationRequested;
    }

    private Window Build(TrustRemovalRequest request, TaskCompletionSource<bool> decision)
    {
        var content = new StackPanel { Margin = new Thickness(16) };
        content.Children.Add(Text(TrustRemovalText.Question, FontWeights.Bold, new Thickness(0, 0, 0, 8)));
        foreach (ConsentLine line in TrustRemovalText.Lines(request))
        {
            content.Children.Add(Text(line.Label, FontWeights.SemiBold, new Thickness(0, 4, 0, 0)));
            content.Children.Add(Text(line.Value, FontWeights.Normal, new Thickness(0)));
        }

        content.Children.Add(Text(TrustRemovalText.Effect, FontWeights.Normal, new Thickness(0, 12, 0, 8)));

        var remove = Button(TrustRemovalText.ConfirmLabel, ConfirmId);
        remove.IsEnabled = false;
        var refuse = Button(TrustRemovalText.CancelLabel, CancelId);
        refuse.IsCancel = true;
        refuse.IsDefault = true;
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(16) };
        buttons.Children.Add(remove);
        buttons.Children.Add(refuse);

        var layout = new DockPanel();
        DockPanel.SetDock(buttons, Dock.Bottom);
        layout.Children.Add(buttons);
        layout.Children.Add(new ScrollViewer { Content = content, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });

        var built = new Window
        {
            Title = TrustRemovalText.Title,
            Content = layout,
            Width = 560,
            Height = 420,
            WindowStartupLocation = WindowStartupLocation.CenterScreen,
            Topmost = true,
            ShowActivated = true,
        };
        var interop = new WindowInteropHelper(built);
        if (owner != 0)
        {
            interop.Owner = owner;
        }

        _ = interop.EnsureHandle();

        var enable = new DispatcherTimer { Interval = enableDelay ?? EnableDelay };
        enable.Tick += (_, _) =>
        {
            enable.Stop();
            remove.IsEnabled = !decision.Task.IsCompleted;
        };
        var expiry = new DispatcherTimer { Interval = Lifetime };
        expiry.Tick += (_, _) =>
        {
            expiry.Stop();
            built.Close();
        };

        remove.Click += (_, _) =>
        {
            if (decision.TrySetResult(true))
            {
                built.Close();
            }
        };
        refuse.Click += (_, _) => built.Close();
        built.ContentRendered += (_, _) =>
        {
            built.Activate();
            Keyboard.Focus(refuse);
            enable.Start();
            expiry.Start();
        };
        // Closing before the removal button was pressed is a refusal.
        built.Closing += (_, _) => decision.TrySetResult(false);
        return built;
    }

    private static TextBlock Text(string value, FontWeight weight, Thickness margin) =>
        new() { Text = value, FontWeight = weight, Margin = margin, TextWrapping = TextWrapping.Wrap };

    private static Button Button(string label, string id)
    {
        var button = new Button { Content = label, Margin = new Thickness(8, 0, 0, 0), Padding = new Thickness(16, 4, 16, 4) };
        AutomationProperties.SetAutomationId(button, id);
        return button;
    }
}
