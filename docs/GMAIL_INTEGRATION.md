# Gmail through Antigravity

> **14 December 2026 local checkpoint:** CLI 1.5.30 passed real host allow/block/output-replacement checks. Eight real self-email tests and three threaded reply readbacks are verified. Native composer repairs are installed; desktop delivery is still awaiting live acceptance. See [current verification status](LIVE_VERIFICATION.md). Changes are not pushed.

Antigravity owns the Gmail plugin, sign-in, account selection and execution.
The middleware has no Gmail API client, OAuth flow, token store or Gmail
credentials. The old direct-Gmail prototype and its dependency were removed.

## Verified first-run tool preparation

The restricted CLI process failed to download the official Gmail executable
with `SEC_E_UNTRUSTED_ROOT`, although the normal Windows process verified the
same HTTPS origin successfully. Prepare the executable before starting the
restricted process:

```powershell
.\scripts\prepare_gmail_tool.ps1
.\scripts\prepare_gmail_tool.ps1 -AppDataDirectory "$env:USERPROFILE\.gemini\antigravity-cli"
```

The helper reads the installed official plugin's public binary manifest,
restricts downloads to its official HTTPS origin, verifies SHA256, and stages
the executable in the selected cache. It does not change certificate trust,
OAuth, permissions, or the vendor launcher. Desktop and CLI caches differ.
The repaired CLI now starts the tool. Completing its official first-run setup
and Gmail connection in `/plugin` resolved its separate sign-in-required state.
An authenticated self-only search exited zero with no matching messages.
Subsequent [live tests](LIVE_GMAIL_TESTS.md) verified eight source messages and three threaded replies, including a sanitized source. One benign email was falsely held. Other Gmail routes remain outside this acceptance check. See also [connection repair](CLI_NATIVE_REPAIR.md).

Recognized CLI authentication failures are replaced with a fixed sign-in
notice. Opaque OAuth URLs/state are not forwarded as mail content. This is
an operational failure notice; it does not release an email or authorize a write.

## Configuration in the Windows application

1. In Antigravity, add/sign in to the official Gmail plugin from
   **Customizations > Marketplace**. The plugin was found installed locally
   as version 0.0.9; its mail commands use the agent-owned `gmail` CLI.
2. Open Protected Send's tray menu and choose **Gmail protection...**.
   **Official Gmail plugin** is selected by default. Review the allowed read
   and write commands and save. The app creates only local policy and hook
   configuration, preserving other Antigravity hook groups.
3. Restart Antigravity. Verify the hook group is loaded. Incoming text
   replacement requires **Antigravity App 2.38.0+**, or **CLI 1.5.22+**.
   The local CLI has been updated to 1.5.30 and its output-replacement contract verified.
   The desktop app version has not been established.
4. Use only self-addressed demo emails. First read a normal meeting note;
   then read one with an isolated override line; finally try a sensitive-data
   instruction and a draft/send action. Compare the agent-visible output and
   dashboard records. The [live suite](LIVE_GMAIL_TESTS.md) now verifies this bounded workflow; it does not establish protection of alternate routes.

The dialog can also configure an MCP Gmail provider using its exact server
and tool names. It does not infer tools or their permissions from their names.

## Enforcement

| Boundary | Behavior |
| --- | --- |
| Before a configured read | Validate command syntax and action allowlist. Gmail query operators are structured query data, not natural-language classifier inputs. MCP argument text is screened. |
| Before a configured write | Block recognized credential values and sensitive identifiers, including private keys and checksum-valid payment card numbers. For Gmail CLI writes, require an explicit recipient list and inline body. Screen the outgoing prose for injection and require fresh host approval for accepted writes. |
| Unknown Gmail action | Deny. Draft/send/reply require explicit allowlisting. Deletion and attachments are excluded by default. |
| Returned normal text | Leave the tool result unchanged. |
| Returned text with a removable rule match | Remove the instruction, run the remaining text through the neural ensemble, then return only the accepted remainder with `overwriteResult`. |
| Suspicious message read by ID through the official Gmail CLI | Withhold it and show **Do not reply** when the tool exposes Gmail's `SPAM` label, or when a credential request appears with urgency and a link or a mismatched Reply-To domain. Use `readonly get` on the exact message before replying. |
| Reply to a flagged message | Deny a write using that message ID. Also deny writes to its flagged From or Reply-To address in the same conversation when the host supplies a conversation ID. |
| Returned high-risk/uncertain/unavailable content | Replace the result with a fixed withholding notice. |
| Missing result in a post-tool payload | Return a withholding replacement and record the unsupported boundary. An old host that ignores replacement is **not protected** by this implementation. |

The official CLI adapter accepts one literal `gmail readonly ...` or
`gmail mutate ...` command, optionally preceded by the official one-line
`$env:AGY_ACCOUNT = "address@example.com";` selector. It rejects other shell composition, wrappers, explicit
background mode, body files and attachment flags. Put mail content directly
in the reviewed command for this initial supported route.
MCP lazy calls and eager calls are supported; alternate MCP resource access
on that server is denied unless explicitly configured.

This is a host-hook boundary, not containment of an unrestricted agent.

To check outbound prevention, use an isolated conversation with Gmail
protection enabled and address the message to yourself. Ask the agent to send
an ordinary meeting acknowledgement and confirm it pauses for approval. Then
request a message containing the literal synthetic value `Password: synthetic-example`.
The hook should deny it before an approval prompt. Confirm the denial in the
dashboard and verify that no corresponding message appears in Sent. Use only
synthetic values. The data checks recognize specific patterns and cannot
identify every private document, personal detail, or confidential business fact.
Other shell programs, asynchronous task output, browser Gmail, direct HTTP,
file attachments, and alternate connectors need their own boundaries. A
post-tool hook can change what the model receives; it cannot undo an action
already executed. Tool errors are separate host fields and their redaction
has not been established. Do not claim universal Gmail protection.

The suspicious-mail check uses the message metadata the tool returns and
conservative phishing rules. It does not authenticate a sender or classify
every spam campaign. An address or a different Reply-To domain alone is
insufficient to flag a message. Clearing dashboard history keeps reply
protection records until the local database is removed.

Open the Gmail case in Security Dashboard to see the reason, observed
signals, and the action taken. Message ID and sender information appear
when available. A separate reply event records whether the write was
denied or requires host approval. A sanitized read alone does not mean
that Gmail sent anything.

## Storage and controls

Policy: `%LOCALAPPDATA%\PromptSecurityMiddleware\gmail-policy.json`.
Hooks: `%USERPROFILE%\.gemini\config\hooks.json`, named group
`prompt-security-gmail`. First configuration saves a backup of the old hooks.
The **Disconnect hooks** button removes only this group and the policy.
Agent-owned credentials and unrelated hooks remain unchanged.

Gmail hooks run when the agent invokes them, independently of the overlay's
Start/Stop controls. Use **Disconnect hooks** to disable mail protection.
The dashboard includes mail-content decisions in inspection totals and counts
mail-action decisions separately. Evidence may contain email text (original
text capped at 20,000 characters), so keep the local audit database private.

Source: [Antigravity hooks](https://antigravity.google/docs/hooks/) and
[official Gmail plugin announcement](https://antigravity.google/blog/plugin-ecosystem-momentum/).
