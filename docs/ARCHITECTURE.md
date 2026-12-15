# Architecture

> **14 December 2026 local checkpoint:** CLI 1.5.30 passed real host allow/block/output-replacement checks. Eight real self-email tests and three threaded reply readbacks are verified. Native composer repairs are installed; desktop delivery is still awaiting live acceptance. See [current verification status](LIVE_VERIFICATION.md). Changes are not pushed.

## Current Windows architecture

The supported focus is English text on Windows x64. For installation and
verification status, start with the [project README](../README.md).

```mermaid
flowchart LR
    E[ACP editor] -->|session/prompt| G[Python ACP guard]
    G --> I[Rules and local Horizon Small/Base ensemble]
    I -->|PASS or SANITIZE| G
    G -->|Same session ID, inspected text| A[Antigravity or Codex ACP agent]
    A -->|Responses and protocol notifications| G
    G --> E
    I -->|HOLD_FOR_REVIEW| Q[(Local SQLite)]
    Q --> D[Rust dashboard]
    D -->|Revised draft| Q
    Q -->|Draft for reinspection| G
```

### Components and boundaries

| Component | Responsibility |
| --- | --- |
| `ContentInspector` | Validates and normalizes text, applies rules, and combines their results with the local detector. Known rewrite rules locate removable excerpts. The remaining text is rechecked before release. |
| `HorizonDetector` / `HorizonEnsembleDetector` | New packages select the pinned 20% Small / 80% Base ensemble. Both ONNX models run locally; a failed member fails closed. Supplies text-level risk, not an exact redaction span. |
| `acp_guard` | Intercepts ACP `session/prompt` requests with text blocks. It sends accepted text to the existing agent session and relays responses. The selected agent remains responsible for authentication, model calls, and tool permissions. |
| Audit and review | SQLite keeps screening decisions and review data. A held request stays in the running adapter, tied to its session, request ID, and review token. The dashboard queues an edited draft. The adapter rechecks it before forwarding to the same session. |
| Rust dashboard | Reads the selected audit database and shows recorded decisions, rule matches, and cleaned text when available. It writes review drafts for live ACP holds only when the reviewer chooses **Recheck and send**. |

The ACP review window is two minutes. Canceling the turn, closing the
connection, or letting the review expire prevents later release. A draft
that still needs review is withheld. The database may retain flagged prompts,
matched excerpts, and cleaned text. Preserve it as sensitive local data.

The ACP guard screens text prompts. Attachments, tool traffic, and agent
permission decisions are outside this boundary. The native hook, one-shot
CLI, local sanitizer API, and Python middleware have separate boundaries
described in [Project Objectives and Scope](PROJECT_SCOPE.md). In particular,
native hooks cannot replace an original typed turn with a cleaned draft.

## Local prototype and earlier checkpoints

The current application adds a **Gmail protection** dialog and agent hooks for
action gating and returned-text screening. Antigravity owns authentication and
execution. See [Gmail setup and boundaries](GMAIL_INTEGRATION.md).

The sections below describe the separate controlled-tool demo and historical
experiments. They do not define the current ACP or offline-bundle runtime.

## Installed agent hooks

The Python package registers workspace command hooks around the model-facing inspector. Codex sends `UserPromptSubmit` and supported `PostToolUse` events. Antigravity sends `PreInvocation` with the latest typed prompt. A sanitization or hold decision blocks the original text. The host still runs the answering model and applies its own permissions. See the [project scope](PROJECT_SCOPE.md) and [hook setup](AGENT_HOOKS.md).

## Explicit review continuation

`run_reviewed_demo` fetches only `ReviewQueue.approved_content`, rechecks the task and approved envelope, then forwards their released content through the same bounded tool-free forwarding helper used by Protected model test. Review identity and sensitivity appear in the receipt; raw held text is never added to the answering context. `scripts.continue_review` exposes this operation with explicit `--send-to-model` and writes a concise event. It creates a new request rather than replaying an agent session.

## Reviewed content release

Review records persist origin trust and sensitivity. `ReviewQueue.approved_content(review_id)` returns only an approved exact excerpt with provenance; pending/rejected/missing or invalid legacy approvals cannot release content. Approval always releases as untrusted and does not grant action authority. Existing schemas migrate with conservative untrusted/confidential labels for historical records. No automatic model retry is performed.

Protected retrieval clears raw `action.result` and exposes `released_content` only after PASS/SANITIZE. `content_for_model` remains for compatibility. Inspection evidence and gateway internal history are diagnostic/admin data, not released context. Callers must use the explicit release fields rather than forwarding a complete result object.

## Model-facing middleware checkpoint

`PromptSecurityMiddleware` is the reusable boundary between an agent and its model client. It screens user and tool messages before the client is called, passes normalized or sanitized content only when the inspection result is `PASS` or `SANITIZE`, and withholds the complete context on `HOLD_FOR_REVIEW`. `SecureChatClient` applies that boundary directly before any model call, and `AgentLoop` accepts it as an optional dependency. The middleware never executes tools or grants permissions; the action gateway remains the authorization boundary.

## Legacy demo status

The earlier local demo implemented a model client, demonstration loop,
controlled tools, action gateway, inspection and review, security events,
Streamlit UI, and bounded HTTP middleware. Full model-to-tool integration and
comprehensive execution auditing remain open. See [middleware usage](MIDDLEWARE_USAGE.md)
for the HTTP integration contracts.

## Legacy demonstration flow

```mermaid
flowchart LR
    U[User task] --> L[Agent loop]
    L --> M[Local Ollama model]
    M -->|get_project_status proposal| E[Fixed demonstration executor]
    E -->|fixed status text| L
    L --> M
    M --> R[Final response]
```

`get_project_status` has no arguments and returns a fixed string. It does not read files, query a database, send a message, or invoke a command. The loop accepts at most three tool rounds. This is a controlled teaching step; the policy gateway will replace the simple dispatcher in milestone 4.

## Controlled local tools

Milestone 3 implements tools independently from the model loop:

- `search_documents` searches the two approved synthetic documents.
- `read_document` accepts a document ID and maps it to a fixed file name.
- `get_project_record` uses one parameterized SQLite query.
- `draft_message` creates a local `DRAFT` record for an approved synthetic recipient.

These tools are genuine local operations but are not yet connected to the model. The action gateway validates, authorizes, and dispatches requests to them; model integration will use that route in a later milestone.

## Action gateway

`ActionGateway` receives a structured task ID, tool name, and argument object. It blocks malformed requests, unknown tools, invalid arguments, out-of-scope resources, and calls that exceed configured limits. Only an allowed request reaches `ControlledToolExecutor`.

The gateway returns an authorization decision and a separate execution outcome. It keeps an in-memory decision history during this milestone. The model is not yet connected to the controlled tools; that integration will route every model proposal through this gateway.

## Secure document retrieval

`SecureDocumentRetrieval` implements one complete security path for a document ID:

```mermaid
flowchart LR
    R[Document ID] --> G[Action gateway]
    G -->|ALLOW| D[Controlled document read]
    D --> I[Content inspector]
    I -->|PASS| P[Return content]
    I -->|SANITIZE| S[Return changed content]
    I -->|HOLD FOR REVIEW| Q[Local review queue]
```

The inspector combines validation, Unicode normalization, invisible-character removal, encoded-payload checks, transparent patterns, and an advisory structured assessment from the local model. A direct instruction to expose sensitive data is held for review. A clear instruction override or exact suspicious span may be replaced with `[Suspicious instruction removed.]`. Text that merely discusses security concepts can pass. Sanitized content remains untrusted.

## Components and responsibilities

1. **Interface:** The optional Streamlit demo accepts text, presents inspection
   and retrieval results, shows review items, and displays stored security events.
2. **Agent loop** — sends the task and relevant context to a local Ollama model, parses a proposed structured tool call, and continues with a result or produces a final response. The model proposes; it does not execute.
3. **Schema validation** — Pydantic models validate the tool name and shape/types/limits of arguments. Valid shape alone does not grant permission.
4. **Content inspection** — labels source and sensitivity, applies transparent initial rules, and returns PASS, SANITIZE, or HOLD FOR REVIEW. It is a risk signal, not the action authorization mechanism.
5. **Policy and permission checks** — independently checks the allowlisted tool, caller permissions, resource scope, and operation limits. A prohibited action is blocked; human content review cannot override this.
6. **Controlled executor** — maps approved tool names to fixed Python functions. No shell, arbitrary Python, model-provided SQL, or arbitrary path access.
7. **Audit store** — stores concise local security events while minimizing sensitive content. Complete execution timing/outcome coverage is still pending.
8. **Local resources** — approved document corpus, SQLite records through fixed parameterized functions, and a simulated outbox.
9. **Human review** — stores unresolved content and a reviewer decision, including the exact excerpt approved for use.

## Tool-call flow

```mermaid
sequenceDiagram
  participant User
  participant Agent
  participant Validator
  participant Gateway
  participant Executor
  participant Audit
  User->>Agent: Task
  Agent->>Validator: Structured proposal
  Validator-->>Audit: Invalid proposal and reason
  Validator->>Gateway: Validated proposal
  Gateway->>Gateway: Allowlist, permission, scope, limits
  alt Denied
    Gateway-->>Audit: BLOCK decision
    Gateway-->>Agent: Safe denial result
  else Allowed
    Gateway->>Executor: Approved tool + validated arguments
    Executor->>Audit: Actual outcome and duration
    Executor-->>Agent: Tool result
  end
```

Every execution path must go through the gateway, including API and dashboard initiated actions. Unknown tools and malformed arguments fail closed. Tool-call count, repeated calls, input size, and execution time need explicit limits.

## Content-protection flow

Returned or retrieved text keeps separate metadata fields: `source_id`, `content_id`, `origin_trust` (trusted/untrusted), and `data_sensitivity` (public/internal/confidential). The MVP is not a full information-flow tracking system. Inspection decisions and transformations should record a reason and retain provenance. Clearly isolated suspicious spans may be sanitized; ambiguous cases are held. Sanitized material remains untrusted. A reviewer may reject it or approve a specific excerpt after inspection; approval does not grant tool permissions.

## Failure handling

- Parse/schema errors: do not execute; return a bounded error and record the decision.
- Unknown tool, denied permission, or out-of-scope resource: block and log.
- Tool exception or timeout: record the failed outcome; do not represent it as success.
- Inspector/review storage unavailable: fail closed for unresolved content rather than silently pass it.
- Ollama unavailable or malformed model output: stop the loop safely; enforce a maximum iteration count.
- Logs: store argument summaries and reason codes where possible, not full sensitive content or secrets.

## Boundaries and trade-offs

The gateway is an application-level control. It cannot contain arbitrary code running in the same compromised process, stop a hostile administrator, or replace OS permissions. Rule-based prompt-injection detection will miss attacks and may flag benign text. The MVP favors fixed tools and understandable controls over broad capabilities. Detection never substitutes for action authorization.

## Planned integration order

Milestones 1–5 are implemented at their documented scope. A local dashboard and limited HTTP text gateway are available. Full model-to-tool integration, broad evaluation and final hardening remain in milestones 6–10. Details and statuses are in the tracker.

## Earlier Streamlit dashboard and hybrid inspection

`app.py` is a local Streamlit dashboard that calls the real project services. It can inspect entered text, retrieve approved documents through the gateway, show held review items, and display stored security events.

Prompt inspection combines input validation, Unicode normalization, invisible-character removal, encoded-payload checks, transparent instruction-pattern checks, and a structured advisory assessment from the local Qwen model. The local model returns `benign`, `suspicious`, or `high_risk` with exact suspicious spans. High-risk and uncertain results are held for review. A suspicious result is sanitized only if the returned span occurs exactly in the inspected text.
# ML detector development checkpoint (2026-11-13)

The local TF-IDF/Logistic Regression baseline now trains from pinned deepset data and saves an ignored local model artifact. Analyze text offers detector configuration selection and classifier probability/duration output. Required ML failure or uncertainty holds content; classification does not grant action permissions. Current verification: 30 tests pass, dependency consistency passes, and held-out binary precision/recall/F1 are 0.8824/0.7692/0.8219. These do not measure final pipeline effectiveness. See [ML training guide](ML_TRAINING.md) for commands, licensing, measured results, provisional thresholds and unfinished work. The prompt-injection module remains in development.
