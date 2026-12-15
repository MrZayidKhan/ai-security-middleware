# Local live verification â€” 14 December 2026

**Latest Gmail acceptance:** [eight real email tests and three sent-reply readbacks](LIVE_GMAIL_TESTS.md). Sanitization followed by a real threaded reply is verified for the CLI Gmail route. One benign false positive remains; native composer delivery remains unverified.

**Latest repair checkpoint:** [CLI Gmail connection fixed and native composer repair installed](CLI_NATIVE_REPAIR.md). The authenticated self-only search now succeeds; earlier authentication failures below describe the preceding checkpoint. Native desktop delivery remains pending.

All changes in this checkpoint remain local. No GitHub push or merge was made.

## Real Antigravity host

The official CLI was updated from 1.5.14 to 1.5.30. Three real agent runs
verified the host hook contract using isolated command fixtures:

- Allow: the permitted command executed and its original output reached the agent.
- Replace: the command executed, the post-tool hook replaced its output, and the
  agent received the replacement without the original canary.
- Block: the pre-tool hook ran and the command did not execute.

See [machine-readable results](live_antigravity_hook_verification.json).
These are real host tests with synthetic command output, not live Gmail tests
or proof of desktop composer interception.

## Gmail acceptance

The user confirmed the agent-owned Gmail account. A unique-subject query was
restricted to messages from that account to itself, with at most one result.
The actual middleware pre/post hooks ran. The first attempt failed with
Windows `SEC_E_UNTRUSTED_ROOT` while downloading the official executable.
This is now repaired: a normal Windows process downloaded the official
executable with certificate validation enabled, checked its SHA256 against
the installed official `binaries.json`, and staged it before the restricted
agent process needed it. No trust store or permission policy was changed.

The desktop default cache and the CLI cache differ. A narrowly scoped agent
diagnostic identified the CLI data directory as
`%USERPROFILE%\.gemini\antigravity-cli`; staging only the desktop cache did
not fix the CLI. Both caches now have the verified executable.

The subsequent real query started the Gmail executable and reached its
authentication check. It returned `gmail/google needs authentication`.
The user reports the desktop Gmail plugin as connected, but the CLI session
still returns this error after retry. Do not treat the desktop connection
as proof of CLI authorization. No mailbox access or email send was verified.

The agent returning exit code zero means it reported the failure successfully;
it does not mean the Gmail command succeeded. See [probe status](live_gmail_probe.json).
The remaining gate is agent-owned Gmail sign-in in the tested session, then
the narrow query and subsequent self-only fixture tests. Reproduce tool
preparation with `scripts/prepare_gmail_tool.ps1`; use `-AppDataDirectory`
for the exact app/CLI data directory. It does not install middleware OAuth
or disable TLS checks.

The optional `test_scope` policy enforces an exact self-addressed query, a
unique subject prefix and explicit result limits. It rejects alternate
recipients, CC/BCC, file bodies, extra flags and unsupported actions. Permitted
test writes still require fresh host approval. This scope is a test constraint,
not a replacement for normal action authorization.

## Native composer

The launcher now accepts one optional terminal paragraph newline exposed by
an accessibility provider when comparing editor text with an approved draft.
Internal text, spaces, extra paragraphs and appended instructions must still
match exactly. The compiled launcher's self-test passed.

The actual native worker with the current neural ensemble also passed
allow, block and exact meeting-note sanitization checks. Only the clean
meeting note was returned for release; the BLUE override line was absent.
See [worker evidence](native_sanitizer_worker_check.json). This checks the
worker's release text, not delivery in a desktop chat.

Live desktop delivery remains unverified because native/browser automation
was unavailable in this session. No screen capture was started. A sanitized
inspection record alone does not establish that cleaned text was delivered.

## Neural experiment

A separate experiment fits confidence calibration on the frozen Small/Base
neural scores, with separate direct-user and retrieved-data channels. It uses
704 training and 224 validation cases, excludes normalized regression identities,
and separates indirect contexts and attack families across training/validation.
The established regression is diagnostic, not a blind benchmark. This is
neural-score calibration; the pretrained neural weights are unchanged.

The completed candidate scored 91.17% accuracy, 98.66% precision, 87.56%
recall and 92.78% F1 on the 1,811-case regression. The current classifier
scored 93.04%, 96.62%, 92.50% and 94.52% respectively on the same cases.
The candidate missed 146 attacks versus 88 for the current classifier;
it was rejected and no runtime model was changed. See the
[calibration report](neural_channel_calibration.json).

Direct validation scored 100% on only 128 examples; it does not establish
generalization. Indirect validation accuracy was 66.67% on 96 examples,
versus 76.04% on 384 training examples. The source/template gap remains
material. These results establish neither an absence of overfitting nor a
universal accuracy ceiling.

A subsequent three-seed neural fusion head (no lexical features) tested nine
regularization/width configurations on the same development partition.
Its regression accuracy was 91.61%, precision 96.29%, recall 90.55%, and
F1 93.33%; it was also rejected. See [fusion results](neural_fusion_experiment.json).

The newer official Small encoder revision `e06f9626dc214338093993e1ac7a6bc687b1a555` was evaluated at the predeclared 0.50 threshold. Rules + candidate scored 80.62% accuracy, 96.50% precision, 72.74% recall and 82.95% F1 on all 1,811 cases, with no unavailable-detector or size-limit holds. It was rejected. Downloaded model/tokenizer hashes were verified. See [updated encoder report](updated_horizon_candidate.json).

Pairing the updated encoder with Base at the existing fixed 20/80 weights and review threshold yielded 92.88% accuracy, 96.78% precision, 92.08% recall and 94.37% F1. This also missed more attacks (93 versus 88) than the installed ensemble, so it was not promoted. See [fixed ensemble results](updated_horizon_fixed_ensemble.json). The runtime pins and installed ensemble remain unchanged.

The 95% accuracy target remains unproven. Reproduce with
`python -m scripts.calibrate_neural_channels` after installing evaluation dependencies
and obtaining the pinned model artifacts and datasets.

## Local checks

The complete project suite passed 232 tests. An additional out-of-scope
post-result withholding test then passed in a 13-test focused scope run.
Test discovery now stays inside `tests`, avoiding ignored historical checkouts
under `runtime_data`. The compiled native launcher self-test exited zero.

The subsequent full Python run passed 234 tests. After adding a fixed,
OAuth-state-free notice for recognized Gmail sign-in failures, 25 focused
mail/probe checks passed. The real-model native worker allow/sanitize/block
check and rebuilt launcher self-test also passed. Native desktop delivery
still requires live UI access, which was unavailable; no capture was started.

Final verification after the sign-in notice change: the full project suite
passed **235 tests**. Whitespace checks and candidate-report completeness
checks passed. No changes were pushed, and no live email was read or sent.
