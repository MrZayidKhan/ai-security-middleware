using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;

namespace ProtectedSend
{
    internal static class DesktopTheme
    {
        internal static readonly Brush Canvas = Brush("#101319");
        internal static readonly Brush Panel = Brush("#181E29");
        internal static readonly Brush Line = Brush("#303B4D");
        internal static readonly Brush Text = Brush("#F0F4FA");
        internal static readonly Brush Muted = Brush("#A9BDD5");
        internal static readonly Brush Accent = Brush("#89C6FF");

        internal static Brush Brush(string color)
        {
            return (Brush)new BrushConverter().ConvertFromString(color);
        }

        internal static TextBlock Label(string text, double size = 15)
        {
            return new TextBlock { Text = text, FontSize = size, Foreground = Text,
                TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 9) };
        }

        internal static ControlTemplate Chrome(Type type, CornerRadius radius, bool tab = false)
        {
            var frame = new FrameworkElementFactory(typeof(Border));
            frame.Name = "Frame";
            frame.SetValue(Border.CornerRadiusProperty, radius);
            frame.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            frame.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            frame.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            frame.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));
            var presenter = new FrameworkElementFactory(typeof(ContentPresenter));
            presenter.SetValue(ContentPresenter.ContentSourceProperty, tab ? "Header" : "Content");
            presenter.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
            frame.AppendChild(presenter);
            var template = new ControlTemplate(type) { VisualTree = frame };
            var hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BorderBrushProperty, Accent, "Frame"));
            template.Triggers.Add(hover);
            if (tab) {
                var active = new Trigger { Property = TabItem.IsSelectedProperty, Value = true };
                active.Setters.Add(new Setter(Border.BackgroundProperty, Brush("#243956"), "Frame"));
                active.Setters.Add(new Setter(Border.BorderBrushProperty, Accent, "Frame"));
                template.Triggers.Add(active);
            } else if (type == typeof(ListBoxItem)) {
                var active = new Trigger { Property = ListBoxItem.IsSelectedProperty, Value = true };
                active.Setters.Add(new Setter(Border.BackgroundProperty, Brush("#243956"), "Frame"));
                active.Setters.Add(new Setter(Border.BorderBrushProperty, Accent, "Frame"));
                template.Triggers.Add(active);
            }
            return template;
        }

        internal static Border Surface(UIElement content, Thickness padding)
        {
            return new Border { Child = content, Padding = padding, Background = Panel,
                BorderBrush = Line, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10) };
        }

        internal static Button Button(string text, RoutedEventHandler action, string tone = "secondary")
        {
            var button = new Button { Content = text, Padding = new Thickness(15, 8, 15, 8),
                Margin = new Thickness(0, 0, 9, 8), MinHeight = 38, FontSize = 14,
                FontWeight = FontWeights.SemiBold, Cursor = System.Windows.Input.Cursors.Hand,
                Background = tone == "primary" ? Brush("#244B78") : tone == "danger" ? Brush("#512935") : Panel,
                Foreground = Text, BorderBrush = Line, BorderThickness = new Thickness(1),
                Template = Chrome(typeof(Button), new CornerRadius(7)) };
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
        private readonly TextBlock[] totals = new TextBlock[4];
        private readonly Grid outcomeBar = new Grid { Height = 6, Margin = new Thickness(0, 0, 0, 17) };
        private readonly Brush[] colors = { DesktopTheme.Brush("#70DAB1"), DesktopTheme.Brush("#FFC978"),
            DesktopTheme.Brush("#BEAFFB"), DesktopTheme.Brush("#FF9199") };
        private readonly TextBlock status = DesktopTheme.Label("");
        private bool loading;

        internal AuditDashboard(string root, string database) { this.root = root; this.database = database; }

        internal FrameworkElement Create()
        {
            var body = new DockPanel { Margin = new Thickness(26) };
            var header = new StackPanel();
            header.Children.Add(DesktopTheme.Label("Security Dashboard", 30));
            var metrics = new System.Windows.Controls.Primitives.UniformGrid { Columns = 4, Margin = new Thickness(0, 2, 0, 13) };
            var names = new[] { "Passed", "Sanitized", "Uncertain · Held", "Malicious · Blocked" };
            for (int i = 0; i < names.Length; i++) {
                var card = new StackPanel();
                var title = DesktopTheme.Label(names[i], 14);
                title.Foreground = DesktopTheme.Muted;
                card.Children.Add(title);
                totals[i] = DesktopTheme.Label("0", 31);
                totals[i].Foreground = colors[i];
                totals[i].Margin = new Thickness(0);
                card.Children.Add(totals[i]);
                var tile = DesktopTheme.Surface(card, new Thickness(16, 12, 16, 12));
                if (i < names.Length - 1) tile.Margin = new Thickness(0, 0, 10, 0);
                metrics.Children.Add(tile);
            }
            header.Children.Add(metrics);
            header.Children.Add(outcomeBar);
            var tools = new WrapPanel();
            header.Children.Add(DesktopTheme.Label("Case monitor", 20));
            search.ToolTip = "Find a case, finding, or message";
            search.Background = DesktopTheme.Panel;
            search.Foreground = DesktopTheme.Text;
            search.CaretBrush = DesktopTheme.Text;
            search.BorderBrush = DesktopTheme.Line;
            search.Padding = new Thickness(10, 6, 10, 6);
            search.MinHeight = 38;
            AutomationProperties.SetName(search, "Search cases");
            search.KeyDown += async delegate(object sender, System.Windows.Input.KeyEventArgs e) {
                if (e.Key == System.Windows.Input.Key.Enter) await Refresh();
            };
            tools.Children.Add(search);
            foreach (var entry in new[] { "All events", "Prompt inspections", "Email inspections", "Email actions", "Delivery" })
                filter.Items.Add(entry);
            filter.SelectedIndex = 0;
            filter.SelectionChanged += async delegate { await Refresh(); };
            tools.Children.Add(filter);
            tools.Children.Add(DesktopTheme.Button("Refresh / search", async delegate { await Refresh(); }, "primary"));
            header.Children.Add(tools);
            header.Children.Add(status);
            DockPanel.SetDock(header, Dock.Top);
            body.Children.Add(header);
            var split = new Grid();
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
            split.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3, GridUnitType.Star) });
            cases.BorderThickness = new Thickness(0);
            cases.Padding = new Thickness(8);
            ScrollViewer.SetHorizontalScrollBarVisibility(cases, ScrollBarVisibility.Disabled);
            split.Children.Add(DesktopTheme.Surface(cases, new Thickness(0)));
            var evidence = DesktopTheme.Surface(new ScrollViewer { Content = detail,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto }, new Thickness(0));
            evidence.Margin = new Thickness(12, 0, 0, 0);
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
                var amounts = new[] {
                    Count(counts, "PASS") + Count(counts, "RELEASED"), Count(counts, "SANITIZE"),
                    Count(counts, "UNCERTAIN") + Count(counts, "HOLD_FOR_REVIEW"),
                    Count(counts, "MALICIOUS_BLOCKED") + Count(counts, "DENY") + Count(counts, "BLOCKED")
                };
                outcomeBar.Children.Clear();
                outcomeBar.ColumnDefinitions.Clear();
                for (int i = 0; i < amounts.Length; i++) {
                    totals[i].Text = amounts[i].ToString();
                    if (amounts[i] == 0) continue;
                    int column = outcomeBar.ColumnDefinitions.Count;
                    outcomeBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(amounts[i], GridUnitType.Star) });
                    var segment = new Border { Background = colors[i], ToolTip = amounts[i].ToString() };
                    Grid.SetColumn(segment, column);
                    outcomeBar.Children.Add(segment);
                }
                cases.Items.Clear();
                foreach (var value in (System.Collections.IEnumerable)document["events"]) {
                    var row = (Dictionary<string, object>)value;
                    var caption = new StackPanel();
                    var kind = Field(row, "event_type").Replace('_', ' ');
                    var verdict = Field(row, "decision");
                    var title = DesktopTheme.Label("#" + Field(row, "id") + "  " + kind, 15);
                    title.FontWeight = FontWeights.SemiBold;
                    caption.Children.Add(title);
                    var description = DesktopTheme.Label(verdict + "  ·  " + Field(row, "reason"), 13);
                    description.Foreground = DesktopTheme.Muted;
                    caption.Children.Add(description);
                    var item = new ListBoxItem { Content = caption, Tag = row, HorizontalContentAlignment = HorizontalAlignment.Stretch,
                        Margin = new Thickness(0, 0, 0, 6), Background = DesktopTheme.Canvas, BorderBrush = DesktopTheme.Line,
                        BorderThickness = new Thickness(1), Template = DesktopTheme.Chrome(typeof(ListBoxItem), new CornerRadius(7)),
                        Padding = new Thickness(12, 9, 10, 1) };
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
            detail.Children.Add(DesktopTheme.Label(Field(row, "decision") + "  ·  " + Field(row, "created_at")));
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
