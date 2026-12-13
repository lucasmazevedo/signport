// SPDX-License-Identifier: GPL-3.0-or-later
// D1 feasibility spike, not product code: a WPF window on a dedicated STA thread while the main thread
// reads the Native Messaging pipe. It shows nothing real and signs nothing. It reports what it observed
// about focus as one frame and closes on a timeout, on end of input or on user action.
using System.Globalization;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Threading;
using SignPort.Core;
using Frame = SignPort.Core.Frame;

namespace SignPort.FocusSpike;

internal static partial class Program
{
    private static int Main(string[] arguments)
    {
        StandardStreams streams = StandardStreams.Claim();
        var log = new HostLog(streams.Error);
        ProcessFailures.Install(log);

        int closeAfter = Number(arguments, "--close-after-ms=", 30_000);
        long parent = Number(arguments, "--parent-window=", 0);

        var report = new Report { ParentWindow = parent };
        using var ready = new ManualResetEventSlim();
        Window? window = null;
        var ui = new Thread(() =>
        {
            report.StaThread = Thread.CurrentThread.GetApartmentState() == ApartmentState.STA;
            window = Build(report, closeAfter);
            ready.Set();
            window.ShowDialog();
        });
        ui.SetApartmentState(ApartmentState.STA);
        ui.Start();
        ready.Wait();

        // The pipe stays with this thread; its end cancels the window.
        var reader = new Thread(() =>
        {
            while (Frame.Read(streams.Input, out _) == FrameStatus.Message)
            {
            }

            window!.Dispatcher.BeginInvoke(() => Close(window, report, "stdin-end"));
        })
        { IsBackground = true };
        reader.Start();
        ui.Join();

        Frame.Write(streams.Output, JsonSerializer.SerializeToUtf8Bytes(report, ReportContext.Default.Report));
        return 0;
    }

    private static Window Build(Report report, int closeAfter)
    {
        var cancel = new Button { Content = "Cancel", IsCancel = true, IsDefault = true, Margin = new Thickness(8), Padding = new Thickness(16, 4, 16, 4) };
        var sign = new Button { Content = "Sign (inactive)", IsEnabled = false, Margin = new Thickness(8), Padding = new Thickness(16, 4, 16, 4) };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        buttons.Children.Add(sign);
        buttons.Children.Add(cancel);
        var content = new StackPanel { Margin = new Thickness(16) };
        content.Children.Add(new TextBlock { Text = "SignPort focus feasibility spike. Nothing is signed.", Margin = new Thickness(8) });
        content.Children.Add(buttons);

        var window = new Window
        {
            Title = "SignPort (spike)",
            Content = content,
            SizeToContent = SizeToContent.WidthAndHeight,
            WindowStartupLocation = WindowStartupLocation.CenterScreen,
            Topmost = true,
            ShowActivated = true,
        };
        if (report.ParentWindow != 0)
        {
            new WindowInteropHelper(window).Owner = checked((nint)report.ParentWindow);
        }

        cancel.Click += (_, _) => Close(window, report, "user");
        window.ContentRendered += (_, _) =>
        {
            window.Activate();
            Keyboard.Focus(cancel);
            report.Shown = true;
            report.Topmost = window.Topmost;
            report.Foreground = NativeMethods.GetForegroundWindow() == new WindowInteropHelper(window).Handle;
            report.CancelFocused = cancel.IsKeyboardFocused;
        };
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(closeAfter) };
        timer.Tick += (_, _) => Close(window, report, "timeout");
        timer.Start();
        return window;
    }

    private static void Close(Window window, Report report, string reason)
    {
        report.ClosedBy ??= reason;
        window.Close();
    }

    private static int Number(string[] arguments, string prefix, int fallback) =>
        arguments.FirstOrDefault(a => a.StartsWith(prefix, StringComparison.Ordinal)) is { } argument
        && int.TryParse(argument.AsSpan(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out int value)
            ? value
            : fallback;

    private static partial class NativeMethods
    {
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        [System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.System32)]
        public static extern nint GetForegroundWindow();
    }
}

internal sealed class Report
{
    public bool StaThread { get; set; }
    public bool Shown { get; set; }
    public bool Topmost { get; set; }
    public bool Foreground { get; set; }
    public bool CancelFocused { get; set; }
    public long ParentWindow { get; set; }
    public string? ClosedBy { get; set; }
}

[System.Text.Json.Serialization.JsonSourceGenerationOptions(PropertyNamingPolicy = System.Text.Json.Serialization.JsonKnownNamingPolicy.CamelCase)]
[System.Text.Json.Serialization.JsonSerializable(typeof(Report))]
internal sealed partial class ReportContext : System.Text.Json.Serialization.JsonSerializerContext;
