// SPDX-License-Identifier: GPL-3.0-or-later
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Threading;
using SignPort.Core;
using Dispatcher = System.Windows.Threading.Dispatcher;

namespace SignPort.Consent;

/// <summary>
/// The native window that lets the user choose one certificate for a selection (ADR-0021, ADR-0022): its own STA thread,
/// top-most, its own title, the requesting origin and the real disclosure in Brazilian Portuguese, focus and default on Cancel, no
/// certificate chosen by default, the choose button enabled only after a delay AND a choice, closed at the end of its lifetime
/// (never longer than the request allows) or when the connection ends. Anything but a click on the choose button is a refusal,
/// a failure of the window itself included. It asks for no secret, opens no key and signs nothing. Whether Windows brings it to the
/// foreground when a browser starts the host is hardware evidence and is not established by automated tests.
/// </summary>
public sealed class WpfSelectionPrompt(nint owner, TimeSpan? enableDelay = null) : ISelectionPrompt
{
    /// <summary>The product delay. Only tests pass another one.</summary>
    public static readonly TimeSpan EnableDelay = TimeSpan.FromMilliseconds(1500);

    public const string ChooseId = "choose";
    public const string CancelId = "cancel";
    public const string OffersId = "offers";

    public static string OfferId(int index) => "offer-" + index.ToString(System.Globalization.CultureInfo.InvariantCulture);

    public string? Choose(SelectionRequest request, CancellationToken cancel)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (cancel.IsCancellationRequested || request.Lifetime <= TimeSpan.Zero || request.Offers.Count == 0)
        {
            return null;
        }

        var decision = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        Window? window = null;
        var thread = new Thread(() =>
        {
            try
            {
                Dispatcher.CurrentDispatcher.UnhandledException += (_, failure) =>
                {
                    failure.Handled = true;
                    decision.TrySetResult(null);
                    window?.Close();
                };
                Window built = Build(request, decision);
                window = built;
                if (!decision.Task.IsCompleted)
                {
                    built.ShowDialog();
                }
            }
#pragma warning disable CA1031 // A window that cannot be shown is a refusal, never a choice.
            catch (Exception)
#pragma warning restore CA1031
            {
            }
            finally
            {
                decision.TrySetResult(null);
                window = null;
                Dispatcher.CurrentDispatcher.InvokeShutdown();
            }
        })
        { IsBackground = true, Name = "selection" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();

        void Close()
        {
            decision.TrySetResult(null);
            Window? open = window;
            open?.Dispatcher.BeginInvoke(open.Close);
        }

        using (cancel.Register(Close))
        {
            // Bounded even if the window never renders and so never starts its own timer.
            if (!decision.Task.Wait(request.Lifetime + TimeSpan.FromSeconds(5), CancellationToken.None))
            {
                Close();
            }
        }

        string? chosen = decision.Task.GetAwaiter().GetResult();
        Close();
        thread.Join(TimeSpan.FromSeconds(5));
        return cancel.IsCancellationRequested ? null : chosen;
    }

    private Window Build(SelectionRequest request, TaskCompletionSource<string?> decision)
    {
        var content = new StackPanel { Margin = new Thickness(16) };
        content.Children.Add(Text(SelectionText.Question(request), FontWeights.Bold, new Thickness(0, 0, 0, 8)));
        foreach (ConsentLine line in SelectionText.Lines(request))
        {
            content.Children.Add(Text(line.Label, FontWeights.SemiBold, new Thickness(0, 4, 0, 0)));
            content.Children.Add(Text(line.Value, FontWeights.Normal, new Thickness(0)));
        }

        content.Children.Add(Text(SelectionText.Disclosure(request), FontWeights.Normal, new Thickness(0, 12, 0, 4)));
        content.Children.Add(Text(SelectionText.NotSigning, FontWeights.SemiBold, new Thickness(0, 4, 0, 8)));

        var list = new ListBox { MinHeight = 90, MaxHeight = 180, HorizontalContentAlignment = HorizontalAlignment.Stretch };
        ScrollViewer.SetHorizontalScrollBarVisibility(list, ScrollBarVisibility.Disabled);
        AutomationProperties.SetAutomationId(list, OffersId);
        AutomationProperties.SetName(list, SelectionText.OffersName);
        for (int index = 0; index < request.Offers.Count; index++)
        {
            // A wrapping text, so that the issuer and the short fingerprint that tell twin offers apart are never pushed off screen.
            var item = new ListBoxItem
            {
                Content = new TextBlock { Text = SelectionText.Offer(request.Offers[index]), TextWrapping = TextWrapping.Wrap },
                Tag = request.Offers[index].Sha256,
            };
            AutomationProperties.SetAutomationId(item, OfferId(index));
            list.Items.Add(item);
        }

        content.Children.Add(list);

        var choose = Button(SelectionText.ChooseLabel, ChooseId);
        choose.IsEnabled = false;
        var refuse = Button(SelectionText.CancelLabel, CancelId);
        refuse.IsCancel = true;
        refuse.IsDefault = true;
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(16) };
        buttons.Children.Add(choose);
        buttons.Children.Add(refuse);

        var layout = new DockPanel();
        DockPanel.SetDock(buttons, Dock.Bottom);
        layout.Children.Add(buttons);
        layout.Children.Add(new ScrollViewer { Content = content, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });

        var built = new Window
        {
            Title = SelectionText.Title,
            Content = layout,
            Width = 600,
            Height = 560,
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

        bool delayed = false;
        void Refresh() => choose.IsEnabled = delayed && list.SelectedItem is not null && !decision.Task.IsCompleted;
        var enable = new DispatcherTimer { Interval = enableDelay ?? EnableDelay };
        enable.Tick += (_, _) =>
        {
            enable.Stop();
            delayed = true;
            Refresh();
        };
        var expiry = new DispatcherTimer { Interval = request.Lifetime };
        expiry.Tick += (_, _) =>
        {
            expiry.Stop();
            built.Close();
        };

        list.SelectionChanged += (_, _) => Refresh();
        choose.Click += (_, _) =>
        {
            if (list.SelectedItem is ListBoxItem { Tag: string sha } && decision.TrySetResult(sha))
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
        // Closing before the choose button was pressed is a refusal.
        built.Closing += (_, _) => decision.TrySetResult(null);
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
