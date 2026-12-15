# Workspace cleanup — 14 December 2026

Removed **4,922,364,868 bytes** (4.92 GB / 4.58 GiB) of generated artifacts.
See [the deletion report](cleanup_report.json) for exact paths and failures.
No GitHub push, merge, Git history edit, mailbox deletion or application-data
reset was performed. Existing uncommitted feature work is retained.

## Removed

- Cargo debug/release build intermediates and caches under `rust-dashboard/target`.
- Superseded native launcher and Python-wheel staging directories.
- Rejected model candidate weights and generated historical candidate models.
- Obsolete package/gateway smoke-test installations and temporary test outputs.
- Python bytecode caches in source/test folders.
- The tracked root file `read`, which contained only stray greeting text.
- Eight unused imports in runtime/evaluation modules.

## Retained

- Current dashboard: `dist/dashboard/security-dashboard.exe`.
- Current native launcher: `dist/native-launcher/ProtectedSend.exe`.
  Both copies were hash-checked against their original build files before
  the corresponding build caches were deleted.
- The installed application, deployed Small/Base ensemble, baseline model
  artifacts, datasets, evaluation reports and score caches. Rejected updated
  Small scores now live in `data/processed/<revision>_regression_scores.json`;
  use `python -m scripts.benchmark_updated_horizon --download` to rehydrate
  that experimental model before rerunning inference.
- Live Gmail fixtures, hook logs and audit DBs; the actual test emails were
  not touched. The native-update backup remains until live desktop acceptance.
- The last packaged Windows ZIP/installer and offline installer inputs.
  That package predates the latest local native repairs; rebuild it before
  distributing those repairs. Cleanup did not create a new release package.
- Optional legacy integrations still imported by supported code and tests.
  Removing those features requires a separate behavior change.

`Start Security Dashboard.cmd` now checks the retained dashboard location
first, while retaining support for future Cargo build outputs.

## Windows-protected leftovers

Windows denied access to `.pytest_cache`, `dist/ensemble-runtime`,
`runtime_data/pr-series`, and three older `runtime_data/test-*` folders.
They were left intact. Cleanup did not reset ownership or weaken ACLs.
These failures are recorded rather than counted as reclaimed space.

## Repeat safely

The native Windows ZIP is around 874 MB because it includes the two offline
Horizon models and the bundled Python runtime. The uncompressed Small and Base
ONNX weights alone total about 910 MB. The cleanup preserves the current ZIP,
verified models, and offline rebuild inputs. It checks the ZIP before removing
an identical loose installer and checks the complete Base model before removing
obsolete download fragments. New cleanup reports stay under ignored
`runtime_data/cleanup-report.json`.

Run `scripts/cleanup_workspace.ps1` for a dry run, or add `-Apply` to perform
the listed generated-artifact cleanup. It checks resolved paths remain in
this repository, refuses reparse points and nested Git metadata, preserves
the current binaries/cache before deleting staging copies, and reports
blocked paths. It never removes the Python environment or audit data.

## Verification

After artifact cleanup, the full Python suite passed **242 tests**. After the
unused-import edits, the eight focused review tests passed and all runtime and
evaluation Python source parsed successfully. The retained dashboard read the
live-test audit DB in `--summary` mode, the retained native launcher self-test
exited zero, and whitespace checks passed.
