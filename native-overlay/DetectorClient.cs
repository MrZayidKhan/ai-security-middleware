using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace ProtectedSend
{
    internal sealed class DetectorClient : IDisposable
    {
        private readonly string root;
        private readonly string audit;
        private readonly JavaScriptSerializer json = new JavaScriptSerializer();
        private Process process;

        internal DetectorClient(string root, string audit) { this.root = root; this.audit = audit; }

        internal async Task<bool> CheckHealth()
        {
            var result = await Request(new { operation = "health" }, TimeSpan.FromSeconds(60));
            return StatusText.Read(result, "state") == "available";
        }

        internal async Task<Dictionary<string, string>> Inspect(string text, string target)
        {
            return await Request(new { operation = "inspect", text = text, target = target },
                                 TimeSpan.FromSeconds(text.Length <= 20000 ? 30 : 180));
        }

        internal async Task RecordDelivery(string target, bool accepted)
        {
            var result = await Request(new { operation = "delivery", target = target,
                outcome = accepted ? "COMPOSER_ACCEPTED" : "UNCONFIRMED" }, TimeSpan.FromSeconds(5));
            if (StatusText.Read(result, "state") != "recorded")
                throw new IOException("The delivery event was not recorded.");
        }

        private async Task<Dictionary<string, string>> Request(object frame, TimeSpan timeout)
        {
            if (process == null)
            {
                var start = new ProcessStartInfo {
                    FileName = Path.Combine(root, "runtime", "python.exe"),
                    Arguments = "-I -X utf8 -m security_middleware.overlay_worker --model-dir \"" +
                                Path.Combine(root, "model") + "\" --audit-db \"" + audit + "\"",
                    WorkingDirectory = root, UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                };
                start.StandardOutputEncoding = System.Text.Encoding.UTF8;
                process = Process.Start(start);
                process.BeginErrorReadLine();
            }
            if (process.HasExited)
            {
                Stop();
                throw new IOException("The local detector stopped.");
            }
            string line = json.Serialize(frame);
            // The pipe is UTF-8 on the worker side. Explicitly escape non-ASCII characters
            // so the platform console encoding cannot alter the JSON payload.
            var ascii = new System.Text.StringBuilder();
            foreach (char c in line)
                if (c <= 127) ascii.Append(c); else ascii.Append("\\u").Append(((int)c).ToString("x4"));
            var reply = Exchange(process, ascii.ToString());
            try
            {
                if (await Task.WhenAny(reply, Task.Delay(timeout)) != reply)
                {
                    // Observe any pipe error caused by stopping the timed-out worker.
                    ObserveFailure(reply);
                    throw new TimeoutException("The local detector did not respond.");
                }
                string result = await reply;
                if (result == null) throw new IOException("The local detector returned no result.");
                return json.Deserialize<Dictionary<string, string>>(result);
            }
            catch
            {
                Stop();
                throw;
            }
        }

        private static async Task<string> Exchange(Process worker, string request)
        {
            await worker.StandardInput.WriteLineAsync(request).ConfigureAwait(false);
            await worker.StandardInput.FlushAsync().ConfigureAwait(false);
            return await worker.StandardOutput.ReadLineAsync().ConfigureAwait(false);
        }

        private static void ObserveFailure(Task task)
        {
            task.ContinueWith(failed => { var error = failed.Exception; },
                              TaskContinuationOptions.OnlyOnFaulted);
        }

        private void Stop()
        {
            if (process == null) return;
            try { if (!process.HasExited) process.Kill(); }
            catch (InvalidOperationException) { }
            process.Dispose();
            process = null;
        }

        public void Dispose() { Stop(); }
    }
}
