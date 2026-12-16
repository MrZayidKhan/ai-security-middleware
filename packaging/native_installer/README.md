# Protected Send Windows installer

**Protected-Send-Setup-Windows-x64.exe** installs Protected Send and Security
Dashboard for the current Windows 10/11 x64 user. It bundles CPython, the
local detector, and the dashboard. Setup uses the .NET Framework included
with Windows. The model and runtime are already inside the installer, so
installation has no Python, Ollama, pip, or network setup steps.

1. Run the installer and click **Install**.
2. Setup checks the local classifier, native launcher and SQLite dashboard,
   then opens Protected Send and starts protection. Open and focus an existing
   conversation in Antigravity. Type a draft and wait for **Connected** before
   sending. After reopening Protected Send from Start, select **Start protection**.
3. Select **Dashboard** in the Protected Send window to review decisions.

The install folder is
`%LOCALAPPDATA%\PromptSecurityMiddleware\ProtectedSend`. An update replaces only
that install folder if it has the Protected Send setup marker. Each successful installation creates a fresh security database.
To clear the demo history, choose **Settings → Reset dashboard history**
and confirm. This clears events and retains suspicious-mail reply protections.

Choose **Settings → Uninstall Protected Send** and confirm inside the app.
Windows **Installed apps** and the Start menu also provide an uninstaller.
Uninstall removes the application, its Gmail hook, and its local audit data.

The installer is unsigned. Windows may use its unsigned-app protection prompt.
Agent applications handle their own installation, login, and connectivity.

To use Gmail protection, connect the official Gmail plugin in Antigravity,
enable Gmail protection in Protected Send’s **Settings**, and restart Antigravity. Use the
[self-addressed checks](../../docs/GMAIL_INTEGRATION.md) to verify outbound
blocking and approval before relying on the integration.

In Security Dashboard, use the `middleware_forward` event filter to see
`COMPOSER_ACCEPTED` or `UNCONFIRMED` events. Match the task ID to the inspection
record. Composer acceptance means the verified draft was consumed by the
bound editor. Check the chat transcript for the actual posted message.

## Build on Windows

Use `models/pretrained/horizon-ensemble`, containing `small/`, `base/` and the
fixed ensemble profile. Release packaging requires this profile, authenticates
both models and excludes score caches. Settings includes Gmail configuration;
Antigravity owns its Gmail plugin and account login.

Use an x64 CPython 3.14 build environment with pip. The packager requires:

- A newly built project wheel containing `security_middleware.overlay_worker`.
  Build the wheel from a clean source distribution to keep old build output
  out of the release.
- The reviewed Windows x64 CPython 3.14 offline wheelhouse.
- [Python's official 3.14.10 x64 embeddable ZIP](https://www.python.org/downloads/release/python-31410/).
  The packager verifies its published SHA-256 before unpacking.
- An official, redistributable x64 MSVC runtime directory at least as recent
  as the toolset used for the ONNX Runtime wheel. See Microsoft's
  [deployment and redistribution terms](https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files).
  Supply an approved runtime distribution directory. Do not assemble a
  release by copying DLLs from Windows System32.
- The verified Horizon model directory and the `ProtectedSend.exe` build output.

From the repository root:

    .\.venv\Scripts\python.exe packaging/native_installer/build_installer.py stage-runtime --python-archive PATH_TO_PYTHON_ZIP --wheelhouse PATH_TO_WHEELS --project-wheel PATH_TO_PROJECT_WHEEL --vc-runtime-dir PATH_TO_X64_CRT --output dist/installer-build-inputs/runtime

    .\native-overlay\build.ps1 -OutputDirectory dist/installer-build-inputs/launcher
    .\.venv\Scripts\python.exe packaging/native_installer/build_installer.py build --launcher-dir dist/installer-build-inputs/launcher --runtime-dir dist/installer-build-inputs/runtime --model-dir models/pretrained/horizon-ensemble --output dist/protected-send-current/Protected-Send-Setup-Windows-x64.exe

Use a new runtime and installer output path for each rebuild. After verifying
the replacement, keep the current installer and the offline rebuild inputs.
The installer already contains a compressed payload, so distributing it inside
another ZIP creates a second copy with little size benefit. The native payload
skips NumPy's upstream test directories while keeping its runtime helpers,
native libraries, and notices. The integrated dashboard replaces the bundled
standalone executable, and Setup excludes ONNX model-development modules.
Setup also omits Hugging Face download clients
because the application loads its tokenizers from local files. Both Horizon
models and their checksums are preserved. Generated files in `dist` stay local.

The build runs offline model inference with the bundled interpreter, checks
that the sanitizer returns the exact cleaned support-ticket text and preserves
the full clean remainder of a draft over 22,000 characters, and verifies
each embedded file against its SHA-256 using the built installer. Use the
[demo prompts](../../docs/PROMPT_SECURITY_DEMO.txt) for live acceptance. The
installer's `--verify-payload` mode runs that check without opening the wizard,
writing to the install location, or changing shortcuts.
