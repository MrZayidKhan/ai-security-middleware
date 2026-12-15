# Protected Send for Windows

Protected Send monitors submission from Antigravity's native composer. Open the
app, select **Start protection**, then focus an existing Antigravity chat.
When a supported composer is identified, the status shows whether Send and
Enter are armed. After typing a draft, allow the monitor to recognize it before
sending. **Stop protection** disarms the monitor. Closing the main window exits
the application.

The monitor requires a recognized foreground chat and a verifiable composer.
A waiting status means that protection is not armed for that target. The
launcher verifies the approved text in the composer before invoking Send.
The dashboard records composer acceptance separately from inspection.

Use **Gmail setup** to configure the official Antigravity plugin and
**Dashboard** to view the local audit database. The installer creates a new
audit database on each successful installation. **Uninstall Protected Send**
in the Start menu removes the installed app, its Gmail hook, and local audit
data after confirmation. Antigravity and its Gmail account are separate.

The launcher self-test checks native transport logic. Actual Send behavior
must also be verified in an Antigravity desktop chat.
