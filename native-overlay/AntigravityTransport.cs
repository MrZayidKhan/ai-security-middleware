using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows;
using System.Windows.Automation;
using Condition = System.Windows.Automation.Condition;

namespace ProtectedSend
{
    internal sealed class Target
    {
        internal Target(IntPtr window, string threadIdentity, Rect input, Rect action, string draftFingerprint = null)
        {
            WindowHandle = window;
            ThreadIdentity = threadIdentity;
            InputBounds = input;
            ActionBounds = action;
            DraftFingerprint = draftFingerprint;
        }

        internal IntPtr WindowHandle { get; private set; }
        internal string ThreadIdentity { get; private set; }
        internal Rect InputBounds { get; private set; }
        internal Rect ActionBounds { get; private set; }
        internal string DraftFingerprint { get; private set; }
    }

    internal sealed class AntigravityTransport
    {
        internal const int MaxDraft = 256000;
        private const string ComposerName = "Message input";
        private const string Placeholder = "Ask anything, @ to mention, / for actions";
        private const string SendName = "Send message";
        private const string VoiceName = "Start Voice mode";
        private static readonly Regex ThreadToken = new Regex(
            @"^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        private static readonly HashSet<string> ThreadKeys = new HashSet<string>(
            new[] { "conversationId", "conversation", "conversation_id", "threadId", "thread", "thread_id" },
            StringComparer.OrdinalIgnoreCase);
        private readonly object sendLock = new object();

        internal sealed class NativeCandidate
        {
            internal Target Target;
            internal bool Focused;
            internal Rect SendBounds;
        }

        internal NativeCandidate FindNativeCandidate()
        {
            try
            {
                var snapshot = ReadWindow(GetForegroundWindow());
                if (snapshot == null) return null;
                var send = FindButton(snapshot.Scope, SendName);
                if (send == null || !send.Current.IsEnabled) return new NativeCandidate();
                string draft = ReadText(snapshot.Composer);
                if (!CanInsert(draft)) return new NativeCandidate();
                var target = snapshot.Target;
                return new NativeCandidate { Target = new Target(target.WindowHandle, target.ThreadIdentity,
                    target.InputBounds, target.ActionBounds, Fingerprint(draft)), Focused = ComposerHasFocus(snapshot),
                    SendBounds = send.Current.BoundingRectangle };
            }
            catch (Exception) { return null; }
        }

        internal string ReadNativeDraft(Target expected)
        {
            try
            {
                if (GetForegroundWindow() != expected.WindowHandle) return null;
                var snapshot = ReadWindow(expected.WindowHandle);
                if (!SameTarget(expected, snapshot)) return null;
                string text = ReadText(snapshot.Composer);
                return CanInsert(text) && expected.DraftFingerprint != null &&
                    String.Equals(expected.DraftFingerprint, Fingerprint(text), StringComparison.Ordinal) ? text : null;
            }
            catch (Exception) { return null; }
        }

        internal static string Fingerprint(string text)
        {
            using (var hash = SHA256.Create())
                return Convert.ToBase64String(hash.ComputeHash(Encoding.UTF8.GetBytes(NormalizeLineEndings(text))));
        }

        internal bool TrySendNative(Target target, string original, string approved, Func<bool> cancelled,
            out string status)
        {
            lock (sendLock)
            {
                bool invoked = false;
                status = "The conversation or native draft changed. Nothing was sent.";
                try
                {
                    if (cancelled() || !CanInsert(approved) ||
                        GetForegroundWindow() != target.WindowHandle) return false;
                    var before = ReadWindow(target.WindowHandle);
                    if (!SameTarget(target, before) || !MatchesApproved(before.Composer, original)) return false;
                    var ready = before;
                    if (!String.Equals(original, approved, StringComparison.Ordinal))
                    {
                        before.Composer.SetFocus();
                        var focused = ReadWindow(target.WindowHandle);
                        if (!SameComposer(before, focused) || !ComposerHasFocus(focused) ||
                            !MatchesApproved(focused.Composer, original) || cancelled() || ModifiersDown())
                        {
                            status = "The native draft cannot be safely selected for cleanup. Nothing was sent.";
                            return false;
                        }
                        object valuePattern;
                        ready = null;
                        if (focused.Composer.TryGetCurrentPattern(ValuePattern.Pattern, out valuePattern) &&
                            !((ValuePattern)valuePattern).Current.IsReadOnly)
                        {
                            // Chromium can advertise SetValue without applying it to the editor.
                            try { ((ValuePattern)valuePattern).SetValue(approved); }
                            catch (InvalidOperationException) { }
                            catch (COMException) { }
                            ready = WaitForReadback(focused, approved);
                        }
                        if (ready == null)
                        {
                            // Retry only if the exact original draft is still present. A partial
                            // change or focus shift must never trigger a second replacement.
                            var unchanged = ReadWindow(target.WindowHandle);
                            if (cancelled() || !SameComposer(focused, unchanged) ||
                                !ComposerHasFocus(unchanged) || !MatchesApproved(unchanged.Composer, original))
                            {
                                status = "The cleaned text could not be verified in Antigravity. Nothing was sent.";
                                return false;
                            }
                            focused = unchanged;
                            object textPattern;
                            if (!focused.Composer.TryGetCurrentPattern(TextPattern.Pattern, out textPattern) ||
                                !TrySelectNativeDraft(focused, (TextPattern)textPattern, original, cancelled))
                            {
                                status = "The selected draft did not match the checked text. Nothing was sent.";
                                return false;
                            }
                            var selectionTarget = ReadWindow(target.WindowHandle);
                            if (!SameComposer(focused, selectionTarget) || !ComposerHasFocus(selectionTarget) ||
                                !MatchesApproved(selectionTarget.Composer, original) ||
                                !SelectionMatches(selectionTarget.Composer, original) ||
                                cancelled() || ModifiersDown() || !InsertText(approved))
                            {
                                status = "Could not insert the cleaned text into the verified selection. Nothing was sent.";
                                return false;
                            }
                            ready = WaitForReadback(focused, approved);
                        }
                        if (ready == null)
                        {
                            status = "The cleaned text could not be verified in Antigravity. Nothing was sent.";
                            return false;
                        }
                    }
                    var button = FindButton(ready.Scope, SendName);
                    object action;
                    if (button == null || !button.Current.IsEnabled ||
                        !button.TryGetCurrentPattern(InvokePattern.Pattern, out action)) return false;
                    var last = ReadWindow(target.WindowHandle);
                    if (cancelled() || GetForegroundWindow() != target.WindowHandle || !SameComposer(ready, last) ||
                        !MatchesApproved(last.Composer, approved) ||
                        !SameElement(button, FindButton(last.Scope, SendName)) || !button.Current.IsEnabled) return false;
                    invoked = true;
                    ((InvokePattern)action).Invoke();
                    bool consumed = WaitForDraftConsumed(ready);
                    status = consumed ? "Antigravity accepted the checked draft."
                        : "Send was invoked but acceptance was not confirmed. Check Antigravity before retrying.";
                    return consumed;
                }
                catch (Exception)
                {
                    status = invoked ? "Submission could not be confirmed. Check Antigravity before retrying."
                        : "Native draft verification failed. Nothing was sent.";
                    return false;
                }
            }
        }

        private static bool EmptyComposer(Snapshot snapshot)
        {
            if (snapshot == null || HasVisibleButton(snapshot.Scope, SendName)) return false;
            var placeholder = FindUniqueVisible(snapshot.Scope, new AndCondition(
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Text),
                new PropertyCondition(AutomationElement.NameProperty, Placeholder)));
            return ReadText(snapshot.Composer) == "" ||
                (placeholder != null && FindButton(snapshot.Scope, VoiceName) != null);
        }

        private static Snapshot WaitForReadback(Snapshot expected, string approved)
        {
            // Keyboard packets are queued asynchronously. A bounded wait can observe the app's
            // updated accessibility tree; no further input is sent while waiting.
            int attempts = Math.Min(200, 40 + approved.Length / 2048);
            for (int attempt = 0; attempt < attempts; attempt++)
            {
                Snapshot current = ReadWindow(expected.Target.WindowHandle);
                if (!SameComposer(expected, current) || !ComposerHasFocus(current))
                    return null;
                if (MatchesApproved(current.Composer, approved) && FindButton(current.Scope, SendName) != null)
                    return current;
                if (attempt + 1 < attempts)
                    Thread.Sleep(50);
            }
            return null;
        }

        private static bool WaitForDraftConsumed(Snapshot expected)
        {
            // Generating responses can replace Send/Voice with Stop. Confirm consumption
            // without requiring the pre-send mount controls, and never send a second time.
            for (int attempt = 0; attempt < 30; attempt++)
            {
                var window = AutomationElement.FromHandle(expected.Target.WindowHandle);
                var composer = FindUniqueVisible(window, new AndCondition(
                    new PropertyCondition(AutomationElement.NameProperty, ComposerName),
                    new OrCondition(new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.ComboBox),
                                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit))));
                if (!SameElement(expected.Composer, composer)) return false;
                uint owner;
                GetWindowThreadProcessId(expected.Target.WindowHandle, out owner);
                using (var process = Process.GetProcessById(checked((int)owner)))
                {
                    string identity = ConversationIdentity(composer, window, delegate { });
                    string stamp = owner.ToString(CultureInfo.InvariantCulture) + ":" +
                        process.StartTime.ToUniversalTime().Ticks.ToString(CultureInfo.InvariantCulture);
                    if (identity == null || !IsSupportedExecutable(process.MainModule.FileName) ||
                        !String.Equals(expected.Target.ThreadIdentity, stamp + ":" + identity, StringComparison.Ordinal))
                        return false;
                }
                string text = ReadText(composer);
                if (text == "" || text == "\n") return true;
                Thread.Sleep(100);
            }
            return false;
        }

        internal static string Diagnose(IntPtr hwnd)
        {
            var steps = new List<string>();
            try
            {
                var snapshot = ReadWindow(hwnd, steps.Add);
                if (snapshot != null)
                    steps.Add(EmptyComposer(snapshot) ? "Empty composer verified." : "Composer is not recognized as empty.");
            }
            catch (Exception error) { steps.Add(error.GetType().Name + ": " + error.Message); }
            return String.Join(Environment.NewLine, steps);
        }

        private static Snapshot ReadWindow(IntPtr hwnd, Action<string> trace = null)
        {
            trace = trace ?? delegate { };
            trace("Checking native window.");
            if (hwnd == IntPtr.Zero || !IsWindowVisible(hwnd) || IsIconic(hwnd))
                return null;

            uint processId;
            GetWindowThreadProcessId(hwnd, out processId);
            if (processId == 0)
                return null;
            string processStamp;
            using (var process = Process.GetProcessById(checked((int)processId)))
            {
                trace("Checking supported executable.");
                if (!IsSupportedExecutable(process.MainModule.FileName))
                    return null;
                processStamp = processId.ToString(CultureInfo.InvariantCulture) + ":" +
                    process.StartTime.ToUniversalTime().Ticks.ToString(CultureInfo.InvariantCulture);
            }

            AutomationElement window = AutomationElement.FromHandle(hwnd);
            trace("Looking for a unique visible Message input control.");
            AutomationElement composer = FindUniqueVisible(window, new AndCondition(
                new PropertyCondition(AutomationElement.NameProperty, ComposerName),
                new OrCondition(
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.ComboBox),
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit))));
            if (composer != null) trace("Composer enabled=" + composer.Current.IsEnabled +
                "; focusable=" + composer.Current.IsKeyboardFocusable + "; bounds=" + composer.Current.BoundingRectangle);
            if (composer == null || !composer.Current.IsEnabled || !composer.Current.IsKeyboardFocusable ||
                composer.Current.BoundingRectangle.IsEmpty || composer.Current.BoundingRectangle.Width < 20 ||
                composer.Current.BoundingRectangle.Height < 10)
                return null;

            string identity = ConversationIdentity(composer, window, trace);
            trace("Conversation route verified=" + (identity != null));
            AutomationElement scope = FindComposerScope(composer, window);
            trace("Composer controls verified=" + (scope != null));
            if (identity == null || scope == null)
                return null;
            var action = FindButton(scope, SendName) ?? FindButton(scope, VoiceName);
            return new Snapshot(new Target(hwnd, processStamp + ":" + identity,
                composer.Current.BoundingRectangle, action == null ? Rect.Empty : action.Current.BoundingRectangle), composer, scope);
        }

        private static bool IsSupportedExecutable(string path)
        {
            string userInstall = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Programs", "Antigravity", "Antigravity.exe");
            string machineInstall = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "Antigravity", "Antigravity.exe");
            return string.Equals(path, userInstall, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(path, machineInstall, StringComparison.OrdinalIgnoreCase);
        }

        private static string ConversationIdentity(AutomationElement composer, AutomationElement window, Action<string> trace)
        {
            AutomationElement current = composer;
            for (int depth = 0; depth < 100 && current != null && !SameElement(current, window); depth++)
            {
                if (current.Current.ControlType == ControlType.Document)
                {
                    object value;
                    string route = null;
                    if (current.TryGetCurrentPattern(ValuePattern.Pattern, out value))
                        route = ((ValuePattern)value).Current.Value;
                    if (String.IsNullOrWhiteSpace(route))
                    {
                        // UIA_LegacyIAccessibleValuePropertyId. Chromium may expose the
                        // document URL here even when it lacks the managed Value pattern.
                        var legacyValue = AutomationProperty.LookupById(30093);
                        if (legacyValue != null)
                            route = current.GetCurrentPropertyValue(legacyValue, true) as string;
                    }
                    trace("Document route available=" + !String.IsNullOrWhiteSpace(route));
                    Uri uri;
                    if (!Uri.TryCreate(route, UriKind.Absolute, out uri) || !IsConversationRoute(uri))
                        return null;
                    // Use the actual document identity as well as the route, not its mutable window title.
                    return string.Join(".", current.GetRuntimeId()) + ":" + uri.AbsoluteUri;
                }
                current = TreeWalker.RawViewWalker.GetParent(current);
            }
            return null;
        }

        internal static bool HasThreadToken(Uri uri)
        {
            string identified = null;
            foreach (string entry in uri.Query.TrimStart('?').Split('&'))
            {
                string[] parts = entry.Split(new[] { '=' }, 2);
                if (!ThreadKeys.Contains(Uri.UnescapeDataString(parts[0])))
                    continue;
                if (parts.Length != 2 || identified != null)
                    return false;
                identified = Uri.UnescapeDataString(parts[1]);
            }
            if (identified != null)
                return IsThreadToken(identified);

            string[] path = uri.AbsolutePath.Trim('/').Split('/');
            return path.Length == 2 && (path[0] == "c" || ThreadKeys.Contains(path[0].TrimEnd('s'))) &&
                IsThreadToken(path[1]);
        }

        internal static bool IsConversationRoute(Uri uri)
        {
            return uri.IsLoopback && String.IsNullOrEmpty(uri.UserInfo) && HasThreadToken(uri) &&
                (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp);
        }

        private static bool IsThreadToken(string token)
        {
            Guid parsed;
            return ThreadToken.IsMatch(token) && Guid.TryParse(token, out parsed) && parsed != Guid.Empty;
        }

        private static AutomationElement FindComposerScope(AutomationElement composer, AutomationElement window)
        {
            AutomationElement current = TreeWalker.RawViewWalker.GetParent(composer);
            for (int depth = 0; depth < 8 && current != null && !SameElement(current, window); depth++)
            {
                AutomationElement send = FindButton(current, SendName);
                AutomationElement voice = FindButton(current, VoiceName);
                if ((FindButton(current, "Add context") ?? FindButton(current, "Add Context")) != null &&
                    (send != null || voice != null))
                    return current;
                current = TreeWalker.RawViewWalker.GetParent(current);
            }
            return null;
        }

        private static AutomationElement FindButton(AutomationElement root, string name)
        {
            return FindUniqueVisible(root, ButtonCondition(name));
        }

        private static bool HasVisibleButton(AutomationElement root, string name)
        {
            foreach (AutomationElement item in root.FindAll(TreeScope.Descendants, ButtonCondition(name)))
                if (!item.Current.IsOffscreen)
                    return true;
            return false;
        }

        private static Condition ButtonCondition(string name)
        {
            return new AndCondition(
                new PropertyCondition(AutomationElement.NameProperty, name),
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button));
        }

        private static AutomationElement FindUniqueVisible(AutomationElement root, Condition condition)
        {
            AutomationElement found = null;
            foreach (AutomationElement candidate in root.FindAll(TreeScope.Descendants, condition))
            {
                if (candidate.Current.IsOffscreen)
                    continue;
                if (found != null)
                    return null;
                found = candidate;
            }
            return found;
        }

        private static string ReadText(AutomationElement composer)
        {
            object pattern;
            if (composer.TryGetCurrentPattern(TextPattern.Pattern, out pattern))
            {
                var document = ((TextPattern)pattern).DocumentRange;
                string textValue = document.GetText(MaxDraft + 1);
                // A multiline composer can expose paragraph descendants. Read its
                // editable range, but refuse object placeholders and silent truncation.
                if (textValue != null && textValue.Length <= MaxDraft && textValue.IndexOf('\uFFFC') < 0)
                    return NormalizeLineEndings(textValue);
            }

            // Chromium's ValuePattern can stay stale after application input has changed.
            // A single visible text leaf is usable. Unfamiliar rich/multiline trees fail closed.
            AutomationElement text = FindUniqueVisible(composer,
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Text));
            if (text == null)
                return null;
            return text.Current.Name == Placeholder ? "" : text.Current.Name;
        }

        private static bool MatchesApproved(AutomationElement composer, string approved)
        {
            string actual = ReadText(composer);
            return EditorTextMatches(actual, approved);
        }

        internal static bool EditorTextMatches(string actual, string approved)
        {
            if (actual == null || approved == null) return false;
            actual = NormalizeLineEndings(actual);
            approved = NormalizeLineEndings(approved);
            // A text provider may expose one terminal paragraph delimiter which
            // is not an additional user instruction. Never trim other whitespace,
            // internal text, multiple delimiters or an unknown suffix.
            return String.Equals(actual, approved, StringComparison.Ordinal) ||
                   String.Equals(actual, approved + "\n", StringComparison.Ordinal);
        }

        private static string NormalizeLineEndings(string text)
        {
            return text == null ? null : text.Replace("\r\n", "\n");
        }

        internal static bool CanInsert(string text)
        {
            if (string.IsNullOrWhiteSpace(text) || text.Length > MaxDraft)
                return false;
            foreach (char character in text)
            {
                if (char.IsControl(character) && character != '\n' && character != '\r')
                    return false;
            }
            // Lone CR can have Enter semantics. LF is inserted only as a Unicode packet.
            return NormalizeLineEndings(text).IndexOf('\r') < 0;
        }

        private static bool SameTarget(Target expected, Snapshot current)
        {
            return expected != null && current != null && expected.WindowHandle == current.Target.WindowHandle &&
                string.Equals(expected.ThreadIdentity, current.Target.ThreadIdentity, StringComparison.Ordinal);
        }

        private static bool SameComposer(Snapshot expected, Snapshot current)
        {
            return SameTarget(expected.Target, current) && SameElement(expected.Composer, current.Composer);
        }

        private static bool SameElement(AutomationElement first, AutomationElement second)
        {
            return first != null && second != null && Automation.Compare(first, second);
        }

        private static bool ComposerHasFocus(Snapshot snapshot)
        {
            return snapshot != null && GetForegroundWindow() == snapshot.Target.WindowHandle &&
                (snapshot.Composer.Current.HasKeyboardFocus ||
                 SameElement(snapshot.Composer, AutomationElement.FocusedElement));
        }

        private static bool ModifiersDown()
        {
            return (GetAsyncKeyState(0x10) & 0x8000) != 0 || (GetAsyncKeyState(0x11) & 0x8000) != 0 ||
                (GetAsyncKeyState(0x12) & 0x8000) != 0 || (GetAsyncKeyState(0x5B) & 0x8000) != 0 ||
                (GetAsyncKeyState(0x5C) & 0x8000) != 0;
        }

        private bool TrySelectNativeDraft(Snapshot focused, TextPattern pattern, string original, Func<bool> cancelled)
        {
            if (cancelled() || !ComposerHasFocus(focused) || ModifiersDown())
                return false;
            try { pattern.DocumentRange.Select(); }
            catch (InvalidOperationException) { } // The provider may expose text without implementing Select.
            if (WaitForSelection(focused, pattern, original, cancelled))
                return true;

            // Some Chromium composers expose a readable range but fail to select it through UI Automation.
            // Ask the verified editor to select its draft as a user would, then check the entire selection.
            var current = ReadWindow(focused.Target.WindowHandle);
            if (cancelled() || !SameComposer(focused, current) || !ComposerHasFocus(current) ||
                !MatchesApproved(current.Composer, original) || ModifiersDown())
                return false;
            var selectAll = new[] {
                KeyboardPacket('\0', 0, 0x11), KeyboardPacket('\0', 0, 0x41),
                KeyboardPacket('\0', 0x0002, 0x41), KeyboardPacket('\0', 0x0002, 0x11)
            };
            if (SendInput((uint)selectAll.Length, selectAll, Marshal.SizeOf(typeof(INPUT))) != selectAll.Length)
                return false;
            return WaitForSelection(focused, pattern, original, cancelled);
        }

        private static bool WaitForSelection(Snapshot focused, TextPattern pattern, string original, Func<bool> cancelled)
        {
            // Accessibility selection events can lag behind the editor's input processing.
            for (int attempt = 0; attempt < 8; attempt++)
            {
                if (cancelled() || !ComposerHasFocus(focused) || ModifiersDown())
                    return false;
                var current = ReadWindow(focused.Target.WindowHandle);
                if (!SameComposer(focused, current) || !MatchesApproved(current.Composer, original))
                    return false;
                if (SelectionMatches(current.Composer, original))
                    return true;
                Thread.Sleep(20);
            }
            return false;
        }

        private static bool SelectionMatches(AutomationElement composer, string original)
        {
            object value;
            if (!composer.TryGetCurrentPattern(TextPattern.Pattern, out value)) return false;
            var selection = ((TextPattern)value).GetSelection();
            return selection != null && selection.Length == 1 &&
                EditorTextMatches(selection[0].GetText(MaxDraft + 1), original);
        }

        private static bool InsertText(string text)
        {
            string normalized = NormalizeLineEndings(text);
            var input = new INPUT[normalized.Length * 2];
            for (int index = 0; index < normalized.Length; index++)
            {
                input[2 * index] = KeyboardPacket(normalized[index], 0x0004);
                input[2 * index + 1] = KeyboardPacket(normalized[index], 0x0004 | 0x0002);
            }
            return SendInput((uint)input.Length, input, Marshal.SizeOf(typeof(INPUT))) == input.Length;
        }

        private static INPUT KeyboardPacket(char character, uint flags, ushort virtualKey = 0)
        {
            return new INPUT
            {
                Type = 1,
                Value = new InputUnion
                {
                    Keyboard = new KeyboardInput { Scan = character, Flags = flags, VirtualKey = virtualKey },
                },
            };
        }

        private sealed class Snapshot
        {
            internal Snapshot(Target target, AutomationElement composer, AutomationElement scope)
            {
                Target = target;
                Composer = composer;
                Scope = scope;
            }

            internal readonly Target Target;
            internal readonly AutomationElement Composer;
            internal readonly AutomationElement Scope;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct INPUT
        {
            internal uint Type;
            internal InputUnion Value;
        }

        [StructLayout(LayoutKind.Explicit)]
        private struct InputUnion
        {
            // Include the largest Win32 union member so sizeof(INPUT) is correct on x64 and x86.
            [FieldOffset(0)] internal MouseInput Mouse;
            [FieldOffset(0)] internal KeyboardInput Keyboard;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MouseInput
        {
            internal int X, Y;
            internal uint MouseData, Flags, Time;
            internal IntPtr ExtraInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct KeyboardInput
        {
            internal ushort VirtualKey, Scan;
            internal uint Flags, Time;
            internal IntPtr ExtraInfo;
        }

        [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr hwnd);
        [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hwnd);
        [DllImport("user32.dll")] private static extern bool IsIconic(IntPtr hwnd);
        [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint process);
        [DllImport("user32.dll")] private static extern short GetAsyncKeyState(int key);
        [DllImport("user32.dll")] private static extern uint SendInput(uint count, INPUT[] input, int size);
        [DllImport("kernel32.dll")] private static extern uint GetCurrentProcessId();
    }
}
