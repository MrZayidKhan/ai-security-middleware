using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using System.Collections.Generic;

namespace ProtectedSend
{
    internal sealed class GmailSetupDialog : Form
    {
        private readonly string root, audit, policy;
        private readonly TextBox server = new TextBox(), reads = new TextBox(), writes = new TextBox();
        private readonly Label status = new Label();
        private readonly Button save = new Button(), remove = new Button();
        private readonly CheckBox official = new CheckBox();

        internal GmailSetupDialog(string root, string audit)
        {
            this.root = root; this.audit = audit;
            policy = Path.Combine(Path.GetDirectoryName(Path.GetDirectoryName(audit)), "gmail-policy.json");
            Text = "Gmail protection - Protected Send";
            ClientSize = new Size(650, 425); MinimumSize = MaximumSize = Size;
            FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = false; MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen; Font = new Font("Segoe UI", 10);
            var heading = new Label { Text = "Protect Gmail actions in Antigravity", AutoSize = true,
                Font = new Font("Segoe UI", 15, FontStyle.Bold), Location = new Point(24, 20) };
            var detail = new Label { Text = "Connect Gmail in Antigravity first. Enter its exact MCP server and tool names.\n" +
                "Your agent handles sign-in. Protected Send never stores Gmail credentials.",
                AutoSize = false, Size = new Size(600, 52), Location = new Point(24, 64) };
            Controls.Add(heading); Controls.Add(detail);
            AddField("Connector / MCP server name", server, 126);
            AddField("Read tools (comma separated)", reads, 181);
            AddField("Write tools (always ask first)", writes, 236);
            official.Text = "Official Gmail plugin"; official.SetBounds(420, 123, 205, 24);
            official.CheckedChanged += delegate {
                server.Enabled = !official.Checked;
                if (official.Checked) {
                    server.Text = "gmail";
                    reads.Text = "readonly.search, readonly.read, readonly.get, readonly.threads, readonly.get-thread, readonly.drafts";
                    writes.Text = "mutate.create-draft, mutate.send, mutate.reply";
                }
            };
            Controls.Add(official); official.Checked = true;
            var note = new Label { Text = "Unlisted Gmail tools are blocked. Incoming text is screened before the model sees it.\n" +
                "Requires Antigravity App 2.38.0+. Restart the agent after saving and verify a self-email.",
                Location = new Point(24, 294), Size = new Size(602, 45), ForeColor = Color.DimGray };
            status.SetBounds(24, 343, 602, 24); status.AutoEllipsis = true;
            save.Text = "Save protection"; save.SetBounds(24, 376, 145, 31);
            remove.Text = "Disconnect hooks"; remove.SetBounds(180, 376, 150, 31);
            var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
            close.SetBounds(521, 376, 105, 31); CancelButton = close;
            var connect = new Button { Text = "Gmail in Antigravity" };
            connect.SetBounds(341, 376, 169, 31);
            connect.Click += delegate { Process.Start(new ProcessStartInfo {
                FileName = "https://antigravity.google/docs/marketplace/?plugin=gmail", UseShellExecute = true }); };
            Controls.AddRange(new Control[] { note, status, save, remove, close, connect });
            save.Click += async delegate { await Configure(false); };
            remove.Click += async delegate { await Configure(true); };
            LoadExisting();
        }

        private void AddField(string label, TextBox field, int y)
        {
            Controls.Add(new Label { Text = label, Location = new Point(24, y), AutoSize = true });
            field.SetBounds(24, y + 22, 602, 27); Controls.Add(field);
        }

        private void LoadExisting()
        {
            if (!File.Exists(policy)) { status.Text = "No Gmail hooks configured by this application."; return; }
            try {
                var values = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(policy));
                official.Checked = values.ContainsKey("transport") && Convert.ToString(values["transport"]) == "gmail-cli";
                server.Text = Convert.ToString(values["server"]);
                reads.Text = JoinNames(values["read_tools"]);
                writes.Text = JoinNames(values["write_tools"]);
                status.Text = "Saved policy loaded. Gmail remains connected through your agent.";
            } catch { status.Text = "Saved policy could not be read. Review the fields before saving."; }
        }

        private static string Quote(string value)
        {
            if (value.IndexOfAny(new[] { '"', '\r', '\n' }) >= 0) throw new ArgumentException("Invalid field characters.");
            // All path arguments here end with a filename, never a trailing backslash.
            return "\"" + value + "\"";
        }

        private static string JoinNames(object value)
        {
            var names = new List<string>();
            foreach (object name in (System.Collections.IEnumerable)value) names.Add(Convert.ToString(name));
            return String.Join(", ", names);
        }

        private async Task Configure(bool disconnect)
        {
            save.Enabled = remove.Enabled = false; status.Text = "Updating local Gmail hooks...";
            try {
                string arguments = "-I -X utf8 -m security_middleware.gmail_hooks --policy " + Quote(policy);
                if (disconnect) arguments += " --remove";
                else arguments += " --server " + Quote(server.Text.Trim()) + " --read-tools " + Quote(reads.Text) +
                    " --write-tools " + Quote(writes.Text) + " --model-dir " + Quote(Path.Combine(root, "model")) +
                    " --audit-db " + Quote(audit);
                if (!disconnect && official.Checked) arguments += " --official-gmail";
                var start = new ProcessStartInfo { FileName = Path.Combine(root, "runtime", "python.exe"),
                    Arguments = arguments, WorkingDirectory = root, UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardOutput = true, RedirectStandardError = true };
                string result = await Task.Run(delegate {
                    using (var process = Process.Start(start)) {
                        var output = process.StandardOutput.ReadToEndAsync();
                        var errors = process.StandardError.ReadToEndAsync();
                        if (!process.WaitForExit(15000)) { process.Kill(); throw new IOException("Configuration timed out."); }
                        Task.WaitAll(output, errors);
                        return process.ExitCode == 0 ? output.Result : errors.Result;
                    }
                });
                status.Text = result.Trim();
                MessageBox.Show(this, result.Trim(), "Gmail protection", MessageBoxButtons.OK, MessageBoxIcon.Information);
            } catch (Exception) {
                status.Text = "Could not update Gmail protection. Check the installed application files.";
            } finally { save.Enabled = remove.Enabled = true; }
        }
    }
}
