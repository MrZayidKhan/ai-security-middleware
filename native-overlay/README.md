# Protected Send Windows overlay

> **14 December 2026 local checkpoint:** CLI 1.5.30 passed real host allow/block/output-replacement checks. Eight real self-email tests and three threaded reply readbacks are verified. Native composer repairs are installed; desktop delivery is still awaiting live acceptance. See [current verification status](../docs/LIVE_VERIFICATION.md). Changes are not pushed.

New packages use the local 20% Horizon Small / 80% Base neural ensemble with
rules for removals and policy blocks. The tray's **Gmail protection...** dialog
configures agent-owned Gmail hooks and can disconnect them independently.
See [Gmail setup and limits](../docs/GMAIL_INTEGRATION.md).

The launcher starts in native-composer mode and checks drafts from the existing
Antigravity input. A small Windows overlay remains an explicit alternative.
The agent's conversation remains the only chat. See the
[installed repair and acceptance status](../docs/CLI_NATIVE_REPAIR.md).

- **Allow:** pass the checked text to the original conversation.
- **Sanitize and allow:** pass only the rechecked remainder, and show a local
  popup with the rule-matched text that was removed. The popup carries the
  redaction marker detail, so the agent receives the actual cleaned draft.
- **Block:** keep the draft local and show the reason in a popup. An uncertain
  result also stays local and can be edited and retried.

The status window and tray menu offer **Start protection** and **Stop
protection**. Stop hides the overlay and prevents pending handoffs. Minimize
the status window to keep protection available. Close it or choose **Exit**
to shut down the app. The overlay covers the measured draft field and native
Send area while attached. It leaves the native model selector and neighboring
controls accessible through a region cutout. A small **Protected** label
identifies the draft field. Other agent submission paths are separate.

## Experimental native composer

Native mode starts by default (`--native` is also accepted). It listens only
for submission input against a fresh, verified foreground
Antigravity composer. The monitor consumes unmodified Enter when composer
focus is proven and left clicks in the verified Send region. It does not
record typing or inspect other windows. The native hook remains a separate
backup if enabled.

The status window indicates whether keyboard focus could be verified. A
captured submission snapshots the real draft, runs local rules and Horizon,
then verifies the target and text again. Sanitization prefers a writable
editor replacement operation; otherwise it waits for a matching full selection
and tries Ctrl+A if accessibility selection fails. It checks resulting editable
text independently before invoking Send once, then checks that the same
conversation's composer consumed the draft. A change in focus, draft, or
conversation can halt a handoff. A failed replacement never triggers a second
replacement path. The overlay remains available through **Use overlay** or
`--overlay`.

Live coverage can vary with Antigravity versions and accessibility support.
This experiment does not guarantee interception during unavailable or stale
composer identification, or for other submission methods.

The transport verifies the destination, empty native composer, actual editable
text after insertion, and the Send control before invoking it once. It refuses
unrecognized controls, ambiguous or changed conversations, elevated or
unsupported installations, and blank conversations without an identifiable
thread. The original app's other submission paths remain separate.

The GUI installer uses a per-user application directory and ships the local
Windows x64 Python runtime, classifier, dependency wheels laid out for that
runtime, and dashboard. The Antigravity app is supplied by its vendor. The
overlay uses Windows' built-in .NET Framework, with no separately installed
Python, editor, or agent CLI required. Current packaging targets Windows
10/11 x64; Windows ARM64 and other agents are outside this prototype.

## Long drafts

Protected Send accepts up to 256,000 UTF-16 code units. An oversized overlay
draft stays in the text box and submission is refused with a size-limit notice.
Native composer reads
check for oversize drafts before delivery. The worker scans overlapping text
and token windows. The launcher stops delivery if inspection fails or times
out. Long requests have a 180-second response timeout.

## Verification

The Windows executable builds with `build.ps1`; `--self-test` exercises
the decision classification without opening the interface. Python tests
exercise the worker and protective decision gate. A live end-to-end run
covering overlay attachment, pass, redaction, block, and changing chats
before submission is still required. Keep signed-in chat data out of tests.

The dashboard database is
`%LOCALAPPDATA%\PromptSecurityMiddleware\runtime_data\security_events.db`.
Held and sanitized content can be retained there. Remove installer artifacts
and local data separately according to your retention policy.
