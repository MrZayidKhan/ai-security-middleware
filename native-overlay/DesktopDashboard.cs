using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace ProtectedSend
{
    internal static class DesktopTheme
    {
        internal static readonly Brush Canvas = Brush("#101620");
        internal static readonly Brush Panel = Brush("#192433");
        internal static readonly Brush Text = Brush("#F0F4FA");
        internal static readonly Brush Muted = Brush("#A9BDD5");
        internal static readonly Brush Accent = Brush("#89C6FF");

        private static Brush Brush(string color)
        {
            return (Brush)new BrushConverter().ConvertFromString(color);
        }

        internal static TextBlock Label(string text, double size = 15)
        {
            return new TextBlock { Text = text, FontSize = size, Foreground = Text,
                TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 9) };
        }

        internal static Button Button(string text, RoutedEventHandler action)
        {
            var button = new Button { Content = text, Padding = new Thickness(13, 7, 13, 7),
                Margin = new Thickness(0, 0, 9, 8), MinHeight = 36 };
            button.Click += action;
            return button;
        }
    }

    internal static class LocalCommand
    {
        internal static string Quote(string value)
        {
            if (value.IndexOfAny(new[] { '"', '\r', '\n' }) >= 0) throw new ArgumentException("Invalid field characters.");
            return "\"" + value + "\"";
        }

        internal static Task<string> Run(string root, string arguments)
        {
            return Task.Run(() => {
                using (var child = Process.Start(new ProcessStartInfo {
                    FileName = Path.Combine(root, "runtime", "python.exe"),
                    Arguments = "-I -X utf8 " + arguments, WorkingDirectory = root,
                    UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
                    RedirectStandardError = true, StandardOutputEncoding = System.Text.Encoding.UTF8,
                    StandardErrorEncoding = System.Text.Encoding.UTF8
                })) {
                    var output = child.StandardOutput.ReadToEndAsync();
                    var errors = child.StandardError.ReadToEndAsync();
                    if (!child.WaitForExit(15000)) {
                        child.Kill();
                        child.WaitForExit();
                        throw new IOException("Local operation timed out.");
                    }
                    if (child.ExitCode != 0) throw new IOException(errors.GetAwaiter().GetResult().Trim());
                    return output.GetAwaiter().GetResult();
                }
            });
        }
    }

    internal sealed class AuditDashboard
    {
        private readonly string root, database;
        private readonly TextBox search = new TextBox { MinWidth = 220, Margin = new Thickness(0, 0, 10, 8) };
        private readonly ComboBox filter = new ComboBox { MinWidth = 155, Margin = new Thickness(0, 0, 10, 8) };
        private readonly ListBox cases = new ListBox { Background = DesktopTheme.Panel, Foreground = DesktopTheme.Text };
        private readonly StackPanel detail = new StackPanel { Margin = new Thickness(17) };
        private readonly TextBlock totals = DesktopTheme.Label("", 18);
        private readonly TextBlock status = DesktopTheme.Label("");
        private bool loading;

        internal AuditDashboard(string root, string database) { this.root = root; this.database = database; }

        internal FrameworkElement Create()
        {
            var body = new DockPanel { Margin = new Thickness(26) };
            var header = new StackPanel();
            header.Children.Add(DesktopTheme.Label("Security Dashboard", 28));
            header.Children.Add(totals);
            var tools = new WrapPanel();
            search.ToolTip = "Find a case, finding, or message";
            search.KeyDown += async delegate(object sender, System.Windows.Input.KeyEventArgs e) {
                if (e.Key == System.Windows.Input.Key.Enter) await Refresh();
            };
            tools.Children.Add(search);
            foreach (var entry in new[] { "All events", "Prompt inspections", "Email inspections", "Email actions", "Delivery" })
                filter.Items.Add(entry);
            filter.SelectedIndex = 0;
            filter.SelectionChanged += async delegate { await Refresh(); };
            tools.Children.Add(filter);
            tools.Children.Add(DesktopTheme.Button("Refresh / search", async delegate { await Refresh(); }));
            header.Children.Add(tools);
            header.Children.Add(status);
            DockPanel.SetDock(header, Dock.Top);
            body.Children.Add(header);
            var split = new Grid();
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star) });
            split.Children.Add(cases);
            var evidence = new ScrollViewer { Content = detail, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Background = DesktopTheme.Panel, Margin = new Thickness(12, 0, 0, 0) };
            Grid.SetColumn(evidence, 1);
            split.Children.Add(evidence);
            body.Children.Add(split);
            cases.SelectionChanged += delegate { ShowCase(cases.SelectedItem as ListBoxItem); };
            ShowCase(null);
            return body;
        }

        internal async Task Refresh()
        {
            if (loading) return;
            loading = true;
            status.Text = "Reading local events…";
            try {
                var selected = cases.SelectedItem as ListBoxItem;
                string id = selected == null ? "" : Field(selected.Tag as Dictionary<string, object>, "id");
                var eventTypes = new[] { "", "middleware_inspection", "mail_content_inspection", "mail_action_policy", "middleware_forward" };
                var payload = await LocalCommand.Run(root, "-m security_middleware.desktop_dashboard " + LocalCommand.Quote(database)
                    + " --search=" + LocalCommand.Quote(search.Text) + " --event=" + eventTypes[Math.Max(0, filter.SelectedIndex)]);
                var document = new JavaScriptSerializer { MaxJsonLength = 64 * 1024 * 1024 }
                    .Deserialize<Dictionary<string, object>>(payload);
                var counts = document["counts"] as Dictionary<string, object>;
                totals.Text = String.Format("Allowed {0}     Sanitized {1}     Held {2}     Blocked {3}",
                    Count(counts, "PASS") + Count(counts, "RELEASED"), Count(counts, "SANITIZE"),
                    Count(counts, "UNCERTAIN") + Count(counts, "HOLD_FOR_REVIEW"),
                    Count(counts, "MALICIOUS_BLOCKED") + Count(counts, "DENY") + Count(counts, "BLOCKED"));
                cases.Items.Clear();
                foreach (var value in (System.Collections.IEnumerable)document["events"]) {
                    var row = (Dictionary<string, object>)value;
                    var caption = DesktopTheme.Label("#" + Field(row, "id") + "  " + Field(row, "decision") +
                         "\n" + Field(row, "reason"), 14);
                    var item = new ListBoxItem { Content = caption, Tag = row, HorizontalContentAlignment = HorizontalAlignment.Stretch,
                        Padding = new Thickness(12, 8, 10, 3) };
                    cases.Items.Add(item);
                    if (Field(row, "id") == id) cases.SelectedItem = item;
                }
                if (cases.SelectedIndex < 0 && cases.Items.Count > 0) cases.SelectedIndex = 0;
                status.Text = cases.Items.Count == 0 ? "No matching events." : cases.Items.Count + " recent events";
            } catch (Exception) { status.Text = "The local audit database could not be read."; }
            finally { loading = false; }
        }

        private void ShowCase(ListBoxItem selection)
        {
            detail.Children.Clear();
            var row = selection == null ? null : selection.Tag as Dictionary<string, object>;
            if (row == null) { detail.Children.Add(DesktopTheme.Label("Select an event to see its evidence.")); return; }
            detail.Children.Add(DesktopTheme.Label(Field(row, "reason"), 23));
            detail.Children.Add(DesktopTheme.Label(Field(row, "decision") + "  •  " + Field(row, "created_at")));
            Add("Task ID", Field(row, "task_id"));
            Dictionary<string, object> data;
            try { data = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 }
                .Deserialize<Dictionary<string, object>>(Field(row, "details_json")); }
            catch (ArgumentException) { return; }
            var mail = Nested(data, "mail_review");
            if (mail != null) {
                Add("Email finding", Field(mail, "category"));
                Add("Action", Field(mail, "action"));
                Add("From", Field(mail, "sender"));
                Add("Reply-To", Field(mail, "reply_to"));
                Add("Message ID", Field(mail, "message_id"));
                foreach (var signal in Items(mail, "signals")) Add("Signal", Convert.ToString(signal));
            }
            var review = Nested(data, "prompt_review");
            if (review != null) {
                foreach (var finding in Items(review, "findings")) {
                    var matched = finding as Dictionary<string, object>;
                    Add(Field(matched, "rule_id"), Field(matched, "matched_text"));
                }
                Add("Cleaned text", Field(review, "cleaned"));
                Add("Original text", Field(review, "original"));
            }
        }

        private void Add(string title, string text)
        {
            if (String.IsNullOrEmpty(text)) return;
            var label = DesktopTheme.Label(title, 14);
            label.Foreground = DesktopTheme.Accent;
            detail.Children.Add(label);
            detail.Children.Add(new TextBox { Text = text, IsReadOnly = true, TextWrapping = TextWrapping.Wrap,
                Background = DesktopTheme.Canvas, Foreground = DesktopTheme.Text, BorderThickness = new Thickness(0),
                Padding = new Thickness(7), Margin = new Thickness(0, 0, 0, 13), MaxHeight = 260,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        }

        internal static string Field(Dictionary<string, object> data, string key)
        {
            object value;
            return data != null && data.TryGetValue(key, out value) ? Convert.ToString(value) : "";
        }

        private static int Count(Dictionary<string, object> data, string key)
        {
            int value;
            return Int32.TryParse(Field(data, key), out value) ? value : 0;
        }

        private static Dictionary<string, object> Nested(Dictionary<string, object> data, string key)
        {
            object value;
            return data != null && data.TryGetValue(key, out value) ? value as Dictionary<string, object> : null;
        }

        private static System.Collections.IEnumerable Items(Dictionary<string, object> data, string key)
        {
            object value;
            return data.TryGetValue(key, out value) && value is System.Collections.IEnumerable
                ? (System.Collections.IEnumerable)value : new object[0];
        }
    }
}
