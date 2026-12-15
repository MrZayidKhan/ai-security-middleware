# CLI Gmail and native composer repair — 14 December 2026

These changes are local, on the existing feature branch. Nothing was pushed.

## Gmail CLI: authenticated query verified

The CLI's official plugin manager showed Gmail as needing sign-in while the
user reported the desktop as connected. It also had unfinished first-run
setup. After the user explicitly accepted Google's terms, optional interaction
data sharing was unchecked and the setup completed. The official CLI Gmail
connection flow then confirmed the expected address as signed in.

The subsequent real agent run used the official explicit `AGY_ACCOUNT`
selector and a unique-subject query limited to mail from the confirmed address
to itself, with at most one result. Both production middleware hooks ran.
The Gmail command exited zero and returned an empty results table. No email
body was read and no email was sent. See [probe evidence](live_gmail_probe.json).

The parser now accepts exactly the official one-line PowerShell account
selection prefix before a literal Gmail command. Arbitrary shell composition,
additional commands, substitutions and line breaks remain rejected. Self-test
scope also requires the selected account to match the confirmed self address.
No OAuth credentials were copied into middleware code or configuration.

The earlier certificate repair remains: the official executable was downloaded
with TLS verification, checked against the official plugin's SHA256 manifest,
and prepared in the app/CLI caches before the restricted agent process used it.

## Native composer: repair installed, live acceptance pending

The launcher now starts in native-composer mode by default. The overlay is an
explicit alternative (`--overlay`, or the tray/status control). Native mode
still depends on verified Antigravity accessibility controls and chat identity;
this is not universal interception of every app or submission path.

For a sanitized draft, the transport:

1. Checks the original draft, focused composer, executable and conversation.
2. Uses the writable editor Value pattern when available. Otherwise it selects
   the original draft, rereads selection from a fresh provider, and replaces
   only a matching full selection.
3. Reads the actual editable text independently of stale Value-pattern reads.
   Waits up to approximately 2–10 seconds, depending on draft size, for exact
   readback. A partial or failed replacement never falls through to a second
   replacement attempt.
4. Rechecks the approved text and target, then invokes Send once.
5. Checks that the same composer in the same process/conversation consumed the
   draft. Generating-response controls do not have to match pre-send controls.
   Unconfirmed acceptance is reported without retrying automatically.

The installed launcher and mail-adapter files were updated; prior files are
backed up under ignored `runtime_data`. The installed executable matches the
built SHA256 and its self-test exits zero. See [installed check](native_install_update.json).
The full Python suite passed 240 tests; a later 44-test focused run also passed.

The real-model worker previously verified exact meeting-note sanitization,
allow and block. These are not evidence of desktop delivery. This session's
computer-use inventory exposed no native apps, so live native send/rewrite
acceptance is awaiting the user's test. No screen capture was started.
