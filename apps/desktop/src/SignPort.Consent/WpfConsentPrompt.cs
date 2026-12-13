// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Threading;
using Dispatcher = System.Windows.Threading.Dispatcher;
using SignPort.Core;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

namespace SignPort.Consent;

/// <summary>
/// The native consent window (plan P2 §4.5): its own STA thread, top-most, focus and default on Cancel,
/// approval enabled after a short delay, closed at the expiry. Anything but a click on the approval button
/// denies, also a failure of the window itself. Windows decides whether it comes to the foreground.
/// </summary>
public sealed class WpfConsentPrompt(nint owner, TimeProvider time) : IConsentPrompt
{
    public static readonly TimeSpan EnableDelay = TimeSpan.FromMilliseconds(1500);
    public const string ApproveId = "approve";
    public const string CancelId = "cancel";

    public IConsentSession? Confirm(ConsentRequest request, CancellationToken cancel)
    {
        ArgumentNullException.ThrowIfNull(request);
        var session = new Session(request, owner, request.ExpiresAt - time.GetUtcNow());
        if (session.Ask(cancel))
        {
            return session;
        }

        session.Dispose();
        return null;
    }

    private sealed class Session(ConsentRequest request, nint owner, TimeSpan remaining) : IConsentSession
    {
        private readonly TaskCompletionSource<bool> decision = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private Thread? thread;
        private volatile Window? window;
        private volatile bool approved;
        private volatile bool withdrawn;
        private volatile bool ending;

        public nint WindowHandle { get; private set; }

        public bool Withdrawn => withdrawn;

        public bool Ask(CancellationToken cancel)
        {
            if (remaining <= TimeSpan.Zero || cancel.IsCancellationRequested)
            {
                return false;
            }

            thread = new Thread(Show) { IsBackground = true, Name = "consent" };
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            using CancellationTokenRegistration registration = cancel.Register(() => Close(forced: false));
            // Bounded even if the window never renders and so never starts its own expiry timer.
            if (!decision.Task.Wait(remaining < TimeSpan.FromDays(1) ? remaining : TimeSpan.FromDays(1), CancellationToken.None))
            {
                Close(forced: false);
            }

            bool approvedByUser = decision.Task.GetAwaiter().GetResult();
            return approvedByUser && !cancel.IsCancellationRequested;
        }

        public void Dispose()
        {
            Close(forced: true);
            thread?.Join(TimeSpan.FromSeconds(5));
        }

        private void Close(bool forced)
        {
            ending |= forced;
            Window? open = window;
            open?.Dispatcher.BeginInvoke(open.Close);
            if (!approved)
            {
                decision.TrySetResult(false);
            }
        }

        private void Show()
        {
            try
            {
                Dispatcher.CurrentDispatcher.UnhandledException += (_, failure) =>
                {
                    failure.Handled = true;
                    withdrawn = true;
                    decision.TrySetResult(false);
                    window?.Close();
                };
                Window built = Build();
                window = built;

                // Decided (cancelled or expired) before the window existed: show nothing.
                if (!decision.Task.IsCompleted)
                {
                    built.ShowDialog();
                }
            }
#pragma warning disable CA1031 // A window that cannot be shown is a refusal, never an approval.
            catch (Exception)
#pragma warning restore CA1031
            {
                withdrawn = true;
            }
            finally
            {
                // A window that went away without closing normally takes the approval back too.
                if (approved && !ending)
                {
                    withdrawn = true;
                }

                decision.TrySetResult(false);
                window = null;
                Dispatcher.CurrentDispatcher.InvokeShutdown();
            }
        }

        private Window Build()
        {
            var content = new StackPanel { Margin = new Thickness(16) };
            foreach (ConsentSection section in ConsentText.Sections(request))
            {
                content.Children.Add(Text(section.Heading, FontWeights.Bold, new Thickness(0, 8, 0, 4)));
                foreach (ConsentLine line in section.Lines)
                {
                    content.Children.Add(Text(line.Label, FontWeights.SemiBold, new Thickness(0, 4, 0, 0)));
                    content.Children.Add(Text(line.Value, FontWeights.Normal, new Thickness(0)));
                }
            }

            string expires = request.ExpiresAt.ToLocalTime().ToString("HH:mm:ss zzz", CultureInfo.InvariantCulture);
            var status = Text($"Expira às {expires}. Nada é assinado sem a sua confirmação.", FontWeights.Normal, new Thickness(0, 12, 0, 8));

            var approve = Button("Assinar", ApproveId);
            approve.IsEnabled = false;
            var refuse = Button("Cancelar", CancelId);
            refuse.IsCancel = true;
            refuse.IsDefault = true;
            var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
            buttons.Children.Add(approve);
            buttons.Children.Add(refuse);
            var bottom = new StackPanel { Margin = new Thickness(16, 0, 16, 16) };
            bottom.Children.Add(status);
            bottom.Children.Add(buttons);

            var layout = new DockPanel();
            DockPanel.SetDock(bottom, Dock.Bottom);
            layout.Children.Add(bottom);
            layout.Children.Add(new ScrollViewer { Content = content, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });

            var built = new Window
            {
                Title = ConsentText.Title,
                Content = layout,
                Width = 620,
                Height = 640,
                WindowStartupLocation = WindowStartupLocation.CenterScreen,
                Topmost = true,
                ShowActivated = true,
            };
            var interop = new WindowInteropHelper(built);
            if (owner != 0)
            {
                interop.Owner = owner;
            }

            WindowHandle = interop.EnsureHandle();

            var enable = new DispatcherTimer { Interval = EnableDelay };
            enable.Tick += (_, _) =>
            {
                enable.Stop();
                approve.IsEnabled = !approved;
            };
            var expiry = new DispatcherTimer
            {
                Interval = remaining < TimeSpan.FromDays(1) ? remaining : TimeSpan.FromDays(1),
            };
            expiry.Tick += (_, _) =>
            {
                expiry.Stop();
                if (!approved)
                {
                    built.Close();
                }
            };

            approve.Click += (_, _) =>
            {
                if (decision.Task.IsCompleted)
                {
                    return;
                }

                approved = true;
                expiry.Stop();
                approve.IsEnabled = false;
                refuse.Content = "Cancelar operação";
                status.Text = "Confirmando a autorização e assinando. O PIN, se pedido, é do seu dispositivo.";
                decision.TrySetResult(true);
            };
            refuse.Click += (_, _) => built.Close();
            built.ContentRendered += (_, _) =>
            {
                built.Activate();
                Keyboard.Focus(refuse);
                enable.Start();
                expiry.Start();
            };
            built.Closing += (_, _) =>
            {
                // Closing after an approval takes it back; closing before it is a refusal.
                if (!ending)
                {
                    withdrawn = approved;
                }

                decision.TrySetResult(false);
            };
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
}
