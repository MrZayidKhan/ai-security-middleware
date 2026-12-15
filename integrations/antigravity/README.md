# Antigravity integration

> **14 December 2026 local checkpoint:** CLI 1.5.30 passed real host allow/block/output-replacement checks. Eight real self-email tests and three threaded reply readbacks are verified. Native composer repairs are installed; desktop delivery is still awaiting live acceptance. See [current verification status](../../docs/LIVE_VERIFICATION.md). Changes are not pushed.

The primary Windows application is Protected Send. It screens drafts at the
native composer or protected overlay and submits accepted text to the existing
conversation. The agent owns the answering model, authentication and tools.
See [native behavior](../../native-overlay/README.md).

New packages use Rules + the local Horizon Small/Base neural ensemble.
Middleware accuracy is 92.93% on 1,811 established English cases, with the
limitations documented in [the evaluation](../../docs/ACCURACY_TARGET.md).

## Agent-owned Gmail access

Use the tray's **Gmail protection...** dialog to configure the official Gmail
plugin route. This plugin uses an agent-owned CLI, rather than MCP. Pre-tool
hooks screen arguments and require fresh approval for writes; supported
post-tool hooks screen returned text before model exposure. MCP providers
remain an alternative with explicit server/tool names.

Antigravity handles Gmail sign-in. The middleware has no Gmail API client or
credential store. The retired direct-Gmail prototype was deleted.

Incoming replacement requires App 2.38.0+ or CLI 1.5.22+. The local CLI was
found at 1.5.14, so incoming-email enforcement is not live-verified.
See [configuration, scope and self-email acceptance](../../docs/GMAIL_INTEGRATION.md).
Use **Disconnect hooks** in the dialog to remove only the mail policy group.

## Optional MCP Apps panel

Files here retain an optional Protected Send panel for MCP Apps hosts with
conversation messaging and local tool calls. This is a separate submission
surface, not a replacement for the original composer or the default native
application workflow.

The panel submits accepted text only. Held revisions require reinspection,
an originating live panel and explicit send confirmation within the review
window. Canceled or expired requests cannot be released. Actual signed-in
host routing still requires live acceptance.

Run `node --test integrations/antigravity/panel.test.cjs` for payload and
cancellation checks without an external model. Original flagged text and
cleaned text can remain in the private local audit database.
