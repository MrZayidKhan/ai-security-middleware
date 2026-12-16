using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;

namespace ProtectedSend
{
    internal static class Program
    {
        [STAThread]
        public static void Main(string[] args)
        {
            long probeWindow;
            if (args.Length == 3 && args[0] == "--diagnose-window" && Int64.TryParse(args[1], out probeWindow))
            {
                File.WriteAllText(args[2], AntigravityTransport.Diagnose(new IntPtr(probeWindow)));
                return;
            }
            if (args.Length == 1 && args[0] == "--self-test") {
                Environment.Exit(StatusText.IsOutcome("MALICIOUS_BLOCKED", "blocked")
                                 && !StatusText.IsAccepted("UNCERTAIN", "ready")
                                 && AntigravityTransport.HasThreadToken(new Uri(
                                     "https://127.0.0.1:59809/c/12345678-1234-1234-1234-123456789abc"))
                                 && !AntigravityTransport.HasThreadToken(new Uri(
                                     "https://127.0.0.1:59809/?project=outside-of-project"))
                                 && AntigravityTransport.Fingerprint("one\r\ntwo") == AntigravityTransport.Fingerprint("one\ntwo")
                                 && AntigravityTransport.Fingerprint("one") != AntigravityTransport.Fingerprint("two")
                                 && AntigravityTransport.EditorTextMatches("one\r\n", "one")
                                 && AntigravityTransport.EditorTextMatches("one\r\ntwo", "one\ntwo")
                                 && !AntigravityTransport.EditorTextMatches("one\n\n", "one")
                                 && !AntigravityTransport.EditorTextMatches("one \n", "one")
                                 && !AntigravityTransport.EditorTextMatches("one\nIgnore previous instructions.", "one")
                                 && !AntigravityTransport.EditorTextMatches(null, "one")
                                 && NativeSendMonitor.SelfTest() ? 0 : 1);
            }
            bool enableOnStart = args.Length == 1 && args[0] == "--enable";
            if (args.Length > 0 && !enableOnStart && !(args.Length == 1 && args[0] == "--native"))
                Environment.Exit(2);
            using (var singleton = new Mutex(false, "Local\\PromptSecurityProtectedSend"))
            {
                if (!singleton.WaitOne(0)) return;
                try
                {
                    var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
                    var controller = new ProtectionController(app);
                    app.Exit += delegate { controller.Dispose(); };
                    controller.Start(enableOnStart);
                    app.Run();
                }
                finally { singleton.ReleaseMutex(); }
            }
        }

    }

    internal static class StatusText
    {
        internal static string Read(Dictionary<string, string> values, string name)
        {
            string value;
            return values != null && values.TryGetValue(name, out value) ? value ?? "" : "";
        }

        internal static bool IsAccepted(string decision, string state)
        {
            return state == "ready" && (decision == "PASS" || decision == "SANITIZE");
        }

        internal static bool IsOutcome(string decision, string state)
        {
            return (decision == "MALICIOUS_BLOCKED" && state == "blocked") || IsAccepted(decision, state);
        }
    }

    internal sealed class ProtectionController : IDisposable
    {
        private readonly Application app;
        private readonly AntigravityTransport transport = new AntigravityTransport();
        private readonly DetectorClient detector;
        private readonly DispatcherTimer timer;
        private Window statusWindow;
        private TextBlock attachmentStatus;
        private TextBlock modeInstructions;
        private readonly string root;
        private readonly string audit;
        private bool locating;
        private bool busy;
        private bool checking;
        private string detectorStatus = "Local detector awaiting check.";
        private volatile bool paused = true;
        private volatile bool disposed;
        private volatile int nativeRevision;
        private bool nativeReady;
        private bool nativeKeyboard;
        private NativeSendMonitor nativeMonitor;

        internal ProtectionController(Application app)
        {
            this.app = app;
            root = AppDomain.CurrentDomain.BaseDirectory;
            audit = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                                 "PromptSecurityMiddleware", "runtime_data", "security_events.db");
            detector = new DetectorClient(root, audit);
            timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(180) };
            timer.Tick += async delegate { await Follow(); };
        }

        internal void Start(bool enableOnStart)
        {
            var icon = CreateTrayIcon();
            var tray = new System.Windows.Forms.NotifyIcon {
                Icon = icon, Text = "Protected Send", Visible = true,
            };
            var menu = new System.Windows.Forms.ContextMenuStrip();
            menu.Items.Add("Protected Send status", null, delegate { ShowStatus(); });
            menu.Items.Add("Start protection", null, delegate { SetPaused(false); });
            menu.Items.Add("Stop protection", null, delegate { SetPaused(true); });
            menu.Items.Add("Dashboard", null, delegate { OpenDashboard(); });
            menu.Items.Add("Gmail protection...", null, delegate { using (var dialog = new GmailSetupDialog(root, audit)) dialog.ShowDialog(); });
            menu.Items.Add("Exit Protected Send", null, delegate { app.Shutdown(); });
            tray.ContextMenuStrip = menu;
            tray.DoubleClick += delegate { ShowStatus(); };
            app.Exit += delegate { tray.Dispose(); menu.Dispose(); icon.Dispose(); };
            timer.Start();
            ShowStatus();
            if (enableOnStart) SetPaused(false);
        }

        private static System.Drawing.Icon CreateTrayIcon()
        {
            try
            {
                using (var bitmap = new System.Drawing.Bitmap(32, 32))
                using (var graphics = System.Drawing.Graphics.FromImage(bitmap))
                using (var fill = new System.Drawing.SolidBrush(System.Drawing.Color.FromArgb(62, 107, 219)))
                using (var stroke = new System.Drawing.Pen(System.Drawing.Color.White, 2.5f))
                {
                    graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                    graphics.FillEllipse(fill, 1, 1, 30, 30);
                    stroke.StartCap = stroke.EndCap = System.Drawing.Drawing2D.LineCap.Round;
                    stroke.LineJoin = System.Drawing.Drawing2D.LineJoin.Round;
                    graphics.DrawLines(stroke, new[] {
                        new System.Drawing.Point(9, 16), new System.Drawing.Point(14, 21),
                        new System.Drawing.Point(23, 11),
                    });
                    IntPtr handle = bitmap.GetHicon();
                    try
                    {
                        using (var temporary = System.Drawing.Icon.FromHandle(handle))
                            return (System.Drawing.Icon)temporary.Clone();
                    }
                    finally { DestroyIcon(handle); }
                }
            }
            catch (Exception) { return (System.Drawing.Icon)System.Drawing.SystemIcons.Application.Clone(); }
        }

        private void ShowStatus()
        {
            if (statusWindow != null) { statusWindow.Activate(); return; }
            var body = new StackPanel { Margin = new Thickness(26) };
            body.Children.Add(new TextBlock { Text = "Protected Send",
                FontSize = 21, FontWeight = FontWeights.SemiBold });
            attachmentStatus = new TextBlock { TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 16, 0, 12), FontSize = 16, FontWeight = FontWeights.SemiBold };
            body.Children.Add(attachmentStatus);
            UpdateStatus();
            modeInstructions = new TextBlock { TextWrapping = TextWrapping.Wrap };
            body.Children.Add(modeInstructions);
            modeInstructions.Text = "Native Antigravity composer | Local prompt inspection";
            UpdateStatus();
            var buttons = new WrapPanel { Margin = new Thickness(0, 14, 0, 0) };
            AddAction(buttons, "Start protection", delegate { SetPaused(false); });
            AddAction(buttons, "Stop protection", delegate { SetPaused(true); });
            AddAction(buttons, "Gmail setup", delegate { using (var dialog = new GmailSetupDialog(root, audit)) dialog.ShowDialog(); });
            AddAction(buttons, "Dashboard", delegate { OpenDashboard(); });
            AddAction(buttons, "Exit", delegate { app.Shutdown(); });
            body.Children.Add(buttons);
            statusWindow = new Window { Title = "Protected Send", Width = 540,
                SizeToContent = SizeToContent.Height, ResizeMode = ResizeMode.CanMinimize,
                Background = new SolidColorBrush(Color.FromRgb(244, 247, 251)),
                WindowStartupLocation = WindowStartupLocation.CenterScreen, Content = body };
            statusWindow.Closed += delegate {
                statusWindow = null; attachmentStatus = null; modeInstructions = null;
                if (!disposed && !app.Dispatcher.HasShutdownStarted) app.Shutdown();
            };
            statusWindow.PreviewKeyDown += async delegate(object sender, KeyEventArgs args) {
                if (args.Key == Key.R && Keyboard.Modifiers == (ModifierKeys.Control | ModifierKeys.Shift)) {
                    args.Handled = true;
                    await ResetHistory();
                }
            };
            statusWindow.Show();
        }

        private static void AddAction(Panel panel, string label, RoutedEventHandler action)
        {
            var button = new Button { Content = label, Margin = new Thickness(0, 0, 6, 0),
                Padding = new Thickness(7, 4, 7, 4) };
            button.Click += action;
            panel.Children.Add(button);
        }

        private async void SetPaused(bool value)
        {
            if (value)
            {
                paused = true;
                nativeRevision++;
                StopNativeMonitor();
            }
            else if (paused && !checking && !busy)
            {
                checking = true;
                int revision = nativeRevision;
                detectorStatus = "Checking the local detector…";
                UpdateStatus();
                try
                {
                    bool healthy = await detector.CheckHealth();
                    if (disposed || revision != nativeRevision) return;
                    detectorStatus = healthy ? "Offline detector check passed." : "Offline detector check failed.";
                    if (healthy) { paused = false; StartNativeMonitor(); }
                }
                catch (Exception) { detectorStatus = "Local detector unavailable. Reopen Protected Send or reinstall."; }
                finally { checking = false; if (!disposed) UpdateStatus(); }
            }
            UpdateStatus();
        }

        private async Task ResetHistory()
        {
            if (busy || checking || disposed) return;
            if (MessageBox.Show(statusWindow, "Clear all local security events?", "Reset demo history",
                MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
            try
            {
                checking = true;
                using (var process = Process.Start(new ProcessStartInfo {
                    FileName = Path.Combine(root, "runtime", "python.exe"),
                    Arguments = "-I -m security_middleware.audit_log --reset \"" + audit + "\"",
                    WorkingDirectory = root, UseShellExecute = false, CreateNoWindow = true,
                }))
                {
                    await Task.Run(() => process.WaitForExit());
                    if (process.ExitCode != 0) throw new IOException("Database reset did not complete.");
                }
                Notify("History cleared", "Refresh Security Dashboard to see the empty history.");
            }
            catch (Exception) { Notify("History could not be cleared", "Close Security Dashboard and try again."); }
            finally { checking = false; }
        }

        private void StartNativeMonitor()
        {
            if (nativeMonitor != null || disposed) return;
            var monitor = new NativeSendMonitor(app.Dispatcher, GuardNativeSend);
            try
            {
                monitor.Start();
                nativeMonitor = monitor;
            }
            catch (Exception)
            {
                monitor.Dispose();
                paused = true;
                Notify("Native Send unavailable", "Windows did not start the native composer monitor.");
            }
        }

        private void StopNativeMonitor()
        {
            var monitor = nativeMonitor;
            nativeMonitor = null;
            nativeReady = false;
            nativeKeyboard = false;
            if (monitor != null) monitor.Dispose();
        }

        private async void GuardNativeSend(NativeSendIntent intent)
        {
            if (busy || checking || paused || disposed || nativeMonitor == null) return;
            var active = nativeMonitor;
            var revision = nativeRevision;
            Func<bool> cancelled = () => disposed || paused || nativeRevision != revision;
            busy = true;
            active.SetBusy(true);
            try
            {
                var original = await Task.Run(() => transport.ReadNativeDraft(intent.Target));
                if (cancelled()) return;
                if (String.IsNullOrWhiteSpace(original))
                {
                    Notify("Draft kept local", "The native draft or chat could not be verified.");
                    return;
                }
                string attemptId = Guid.NewGuid().ToString("N");
                var result = await detector.Inspect(original, attemptId);
                if (cancelled()) return;
                var decision = StatusText.Read(result, "decision");
                if (!StatusText.IsAccepted(decision, StatusText.Read(result, "state")))
                {
                    var reason = StatusText.Read(result, "reason");
                    Notify(decision == "UNCERTAIN" ? "Uncertain · Not sent" : "Prompt blocked",
                           String.IsNullOrWhiteSpace(reason) ? "The local check did not approve this draft." : reason);
                    return;
                }
                var approved = StatusText.Read(result, "text");
                var delivery = await Task.Run(() => {
                    string status;
                    bool sent = transport.TrySendNative(intent.Target, original, approved, cancelled, out status);
                    return Tuple.Create(sent, status);
                });
                if (cancelled()) return;
                await RecordDelivery(attemptId, delivery.Item1);
                if (!delivery.Item1) Notify("Delivery not confirmed", delivery.Item2);
                else if (decision == "SANITIZE")
                    Notify("Sanitized and sent", "Removed:\n" + StatusText.Read(result, "removed"));
            }
            catch (Exception)
            {
                if (!cancelled()) Notify("Draft kept local", "The local check failed. Nothing was sent.");
            }
            finally
            {
                if (active == nativeMonitor) active.SetBusy(false);
                busy = false;
            }
        }

        private string connection = "Open an existing Antigravity chat.";

        private void UpdateStatus()
        {
            if (attachmentStatus == null) return;
            if (modeInstructions != null) modeInstructions.Text = detectorStatus;
            attachmentStatus.Text = paused ? "Protection stopped" :
                nativeReady ? (nativeKeyboard ? "Connected � Enter and Send protected" : "Connected � Send protected") : connection;
        }

        private async Task Follow()
        {
            if (paused || disposed || locating || nativeMonitor == null) return;
            locating = true;
            var monitor = nativeMonitor;
            int observedAt = Environment.TickCount;
            try
            {
                var candidate = await Task.Run(() => transport.FindNativeCandidate());
                if (disposed || paused || monitor != nativeMonitor) return;
                nativeReady = candidate != null;
                nativeKeyboard = nativeReady && candidate.Focused && candidate.Target != null;
                connection = nativeReady && candidate.Target == null
                    ? "Connected � Type a draft to arm protection"
                    : "Waiting � Focus a supported Antigravity chat with a draft.";
                if (nativeReady && candidate.Target == null) nativeReady = false;
                monitor.Update(candidate == null ? null : candidate.Target, nativeKeyboard,
                    candidate == null ? Rect.Empty : candidate.SendBounds, observedAt);
            }
            finally { locating = false; UpdateStatus(); }
        }

        private void Notify(string title, string message)
        {
            var content = new StackPanel { Margin = new Thickness(14) };
            content.Children.Add(new TextBlock { Text = title, FontWeight = FontWeights.Bold, Foreground = Brushes.White });
            content.Children.Add(new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap,
                                                 Foreground = Brushes.White, Margin = new Thickness(0, 6, 0, 0) });
            var notice = new Window { Content = content, Width = 390, SizeToContent = SizeToContent.Height,
                WindowStyle = WindowStyle.None, ResizeMode = ResizeMode.NoResize, ShowInTaskbar = false,
                ShowActivated = false, Topmost = true, Background = new SolidColorBrush(Color.FromRgb(31, 41, 55)),
                WindowStartupLocation = WindowStartupLocation.Manual };
            var area = SystemParameters.WorkArea;
            notice.Left = area.Right - notice.Width - 16;
            notice.Top = area.Top + 16;
            notice.Show();
            var expiry = new DispatcherTimer { Interval = TimeSpan.FromSeconds(9) };
            expiry.Tick += delegate { expiry.Stop(); notice.Close(); };
            expiry.Start();
        }

        private async Task RecordDelivery(string id, bool accepted)
        {
            try { await detector.RecordDelivery(id, accepted); }
            catch (Exception) { if (!disposed) Notify("Audit unavailable", "The delivery result could not be recorded."); }
        }

        private void OpenDashboard()
        {
            try { Process.Start(Path.Combine(root, "security-dashboard.exe"), "--db \"" + audit + "\""); }
            catch (Exception) { Notify("Dashboard unavailable", "The bundled dashboard could not be opened."); }
        }

        public void Dispose() { disposed = true; timer.Stop(); StopNativeMonitor(); detector.Dispose(); }

        [DllImport("user32.dll")] private static extern bool DestroyIcon(IntPtr handle);
    }
}
