# Public wire and client contract

Starlings has one canonical remote ABI:
`kernel::syscall_server::Syscall` / `SyscallReply` as UTF-8,
newline-delimited JSON. The Rust SDK, CLI, TUI backend, and raw clients must use
that boundary. The desktop packages an ephemeral loopback server protected by a
random per-process secret and reaches its in-process kernel only through the
same typed client. MCP tool calls enter the same authorization, tool-registry,
syscall-gate, sandbox, accounting, and audit path.

The numbered in-process syscall prototype is not part of this contract.

## Canonical clients and parity

There is one canonical operator client: **`starlingsctl`**. It is the
non-interactive, scriptable reference for public administrative operations.
There is one canonical programmatic client: **`starlings_sdk::KernelClient`**. The
wire schema remains the ultimate compatibility authority; neither client may
invent a privileged operation outside it.

| Surface | Intended role | Feature-parity expectation |
|---|---|---|
| `starlingsctl` | Canonical headless operator client | New public administrative operations land here first or declare an explicit tracked exception. It must preserve typed errors, authorization, confirmations, and machine-readable output. |
| Rust SDK (`KernelClient`) | Canonical typed programmatic client | Covers the public wire contract and is the shared implementation boundary for first-party remote clients. |
| `starlings-tui` | Focused interactive operator view | May expose a deliberate subset, but shared operations must match `starlingsctl` authorization, target identity, state, errors, and metrics. Missing breadth is not called parity. |
| Tauri/Svelte desktop | Focused end-user/operator application | May expose a deliberate subset, but its backend must use `KernelClient`; shared operations follow the same security and state contract. |
| `starlings` | Embedded single-agent developer shell | Not an operator client and not a feature-parity target. That statement is about administrative operations, which belong in `starlingsctl`; its conversation features are tracked in [PARITY.md](PARITY.md). It hosts a kernel in-process and drives it through the same conversation hub the server installs (it builds no executor of its own). |
| `starlings acp` | Agent Client Protocol agent on stdio | Maps ACP sessions and prompts onto threads and turns; see [ACP.md](ACP.md). |
| Raw JSON / MCP | Interoperability surfaces | Must match protocol authorization and typed failure semantics; they do not define first-party UX breadth. |

“Parity” means behavioral parity for an operation a surface exposes, not an
identical menu on every surface. Shared conformance tests therefore require
the CLI, TUI state model, desktop backend, SDK, raw protocol, and MCP adapter to
agree on authentication, tenant visibility, allowed owner behavior, foreign
denial, failed re-authentication, and read-only mutation denial. Metrics
projections are separately checked against the same raw snapshot. Feature
breadth, accessibility, and signed desktop distribution remain release criteria
rather than implied parity.

`starlingsctl` exposes the public runtime path without bypasses: `create`, `clone`,
`message`, `stream`, `cancel`, `checkpoints`, `checkpoint-resume`,
`checkpoint-delete`, `capabilities`, `providers`, `metrics`, and `protocol`
map directly to `KernelClient`. A tenant API key therefore scopes creation,
listing, messages, checkpoints, and enforcement details to that tenant.
`stream` writes newline-delimited JSON event and completion records and flushes
each event so a second `starlingsctl cancel REQUEST_ID AGENT_ID` process can cancel
the exact active request. Global Prometheus metrics still require a trusted
system operator; a tenant credential cannot use the command to bypass that
wire authorization.

Policy authoring is available from the same canonical binary without a server:
`policy-validate POLICY_FILE` and `policy-explain POLICY_FILE --subject ...
--action ... --object ...` read a bounded UTF-8 TOML document, use the runtime
`PolicyDocument`/MAC evaluator, and emit JSON. Live `gate-stats`,
`node-control-audit [LIMIT]`, `cluster-membership-audit [LIMIT]`, and
`cluster-certificate-rollout-audit [LIMIT]` map directly to `KernelClient`.
Those audit reads remain trusted-system operations:
tenant credentials are denied even when their role is `Admin`, and denials
emit no audit payload.

The signed-package lifecycle is also available through the same canonical
client: `package-trust-key`, `package-revoke-key`, `package-publish`,
`package-yank`, `package-fetch`, `package-search`, `package-install`,
`package-rollback`, `package-remove`, `packages`, and `package-run`. Trust,
publication, installation, rollback, removal, and execution retain the wire
protocol's administrator authorization; search, fetch, and installed-package
listing retain their read-only authorization. Fetch creates a new output file
and refuses to overwrite an existing path. Revocation, yanking, rollback, and
removal require `--confirm` followed by the exact key, `name@version`, or
package name so scripts cannot accidentally confirm a different target.
The focused TUI additionally exposes install/upgrade, run, rollback, and remove
through `KernelClient`. Its rollback/removal confirmation freezes the displayed
name, version, and digest. The `rollback_package_exact` and
`remove_package_exact` operations compare that version and digest inside the
same immediate SQLite transaction as the mutation; a concurrent upgrade fails
as stale instead of retargeting the operator's approval.

The desktop Operations view uses the same package operations and never invokes
the registry in process. Installed package state is explicitly unavailable
rather than replaced with an empty list when its public read fails or a
reconnect occurs between the atomic operator snapshot and package read.
Rollback/removal freeze the displayed name, version, digest, and publisher,
require exact `version|name` confirmation, and send the frozen version and
digest to the transaction-bound mutation. A refreshed row therefore cannot
retarget an open confirmation, and a concurrent change fails stale.

The desktop service controls are another focused projection of the same
contract. Start, stop, restart, and bounded transition-history requests pass
through `KernelClient` on the authenticated public-wire connection. Stop and
restart freeze the displayed service name, owner, and state, describe the
dependency or in-flight-work impact, and require the exact service name before
the mutation is sent. A changed selection or refreshed snapshot cannot retarget
an open confirmation.

TUI and desktop tunable controls are focused projections of the system-only
operator-tunable wire operations. Both freeze the displayed name and expected
revision before mutation, submit updates only within the server-advertised
bounds, and use the server's compare-and-set revision check so stale screens
cannot overwrite a newer operator change. Audit history is bounded and
non-secret. Rollback identifies an older retained revision and requires the
exact frozen tunable name before submission; the server remains authoritative
for authorization, revision history, bounds, and atomic persistence.

### System audit views

The TUI and desktop can explicitly load node-control, cluster-membership, and
application-listener certificate-rollout history through `KernelClient`. Each
surface performs three bounded sequential public-API reads and updates each
ledger only after that ledger succeeds. This is not an atomic cross-ledger
snapshot: generations and timestamps remain the authority for ordering.
Failures retain the last successfully loaded projection for that ledger and are
rendered as unavailable instead of replacing history with empty arrays. This
matters for the supported single-node profile, where cluster-only certificate
history requires replicated cluster authority and is therefore explicitly
unavailable. A tenant credential, including a tenant `Admin`, receives the
server's typed authorization denial; the clients have no in-process fallback.

## Version and feature negotiation

Identity administration uses the `tenant_identity_administration` feature.
The System-only operations are `create_tenant`, `list_tenants`, `revoke_tenant`,
and the explicit-scope `*_for_tenant` bootstrap/inventory operations. Tenant
`Admin` credentials use `create_user`, `list_users`, `revoke_user`,
`issue_api_key`, `list_api_keys`, and `revoke_api_key`; their tenant is derived
from authentication. User and read-only roles cannot administer identities.
API-key inventory and revocation use the complete non-secret `key_id`, not a
bearer secret or an ambiguous key name. The issuance reply returns the secret
once; debug and audit output redact it. Revocations require `confirm: true`.
The canonical CLI and typed SDK expose all operations, including explicit
trusted-system bootstrap. See [First operator bootstrap](SERVER_QUICKSTART.md#first-operator-bootstrap).

These are additive operations, so the v1/v2 compatibility window remains
unchanged. Clients check the advertised feature or protocol description before
depending on the new commands; existing request/reply shapes are preserved.

The wire protocol is versioned independently from the crate. Protocol v2 serves
the compatibility window v1 through v2:

```json
{"op":"hello","protocol_version":2}
```

The `hello` reply reports:

- `protocol_version`: newest supported version;
- `min_protocol_version`: oldest supported version;
- `server_version`: informational crate version;
- `features`: stable fine-grained feature identifiers.

The Rust SDK performs this handshake during `KernelClient::connect`. A client
whose version is outside the server window fails before presenting credentials.
A legacy client that omits `hello` receives the v1 prose error shape. A v2
client receives `typed_error`.

`describe_protocol` is safe before authentication and returns the current
machine-readable JSON Schemas, MCP method schema, advertised features,
compatibility behavior, and transport limits:

```json
{"op":"describe_protocol"}
```

The schemas use JSON Schema draft 2020-12 and cover every top-level request,
reply, and stream-event tag. The authorization/schema regression constructs
all 129 current syscalls and rejects either a missing schema operation or an
undocumented extra. Deterministic golden request arrays cover all 97 v1
operations and all 129 v2 operations. Domain payload examples and
previous-version shapes are retained under `protocol/`.

## Compatibility policy

- Unknown fields on a known operation are ignored. This is the additive
  extension mechanism.
- An unknown `op`, a missing required field, or a wrong primitive type returns
  `invalid_request`; it does not panic and the connection remains usable.
- New optional operations, reply fields, error detail, and feature identifiers
  may be added within a protocol version.
- Removing or renaming an operation/field, changing a required field, or
  changing serialized meaning requires a protocol-version bump.
- A breaking version must retain the immediately previous released window and
  its golden fixtures unless release notes explicitly announce retirement.
- Deprecation is documented for at least one minor release before removal.
- Credentials and payload-bearing fields are redacted from Rust `Debug`
  renderings. Typed public errors contain only bounded, redacted diagnostics.

## Transport and backpressure

Both syscall and MCP servers share one bounded framing implementation:

| Control | Contract |
|---|---|
| Framing | One UTF-8 JSON value followed by `\n`; CRLF accepted |
| Maximum frame | 34,603,008 bytes (16 MiB package archive after hex encoding plus envelope allowance) |
| Default admitted connections | 256 per bound server |
| First-frame / TLS handshake deadline | 15 seconds |
| Established connection idle deadline | 300 seconds |
| Recommended keepalive interval | At most 150 seconds between complete frames |
| Graceful-close deadline | 5 seconds from client half-close to peer EOF |
| Per-request dispatch deadline | 130 seconds |
| Stream event buffers | 64 events at each provider/executor and executor/socket boundary |
| Ordering | One ordinary request/reply or one ordered stream at a time per connection |

Oversized or invalid UTF-8 input is rejected before an unbounded allocation.
An oversized response is replaced with a bounded typed/internal error.
Connection admission is semaphore-bounded; excess sockets are closed rather
than spawning unbounded tasks. A client-side ordinary-request timeout closes
the connection so a late reply cannot be mistaken for the next request. A
stream uses the same timeout between frames and can therefore outlast one
ordinary request without accepting a silent peer indefinitely.

### Connection liveness and graceful close

Protocol v2 provides an application-level liveness probe:

```json
{"op":"ping"}
{"status":"pong"}
```

`ping` is safe before authentication, performs no kernel work, and is rejected
on a negotiated v1 connection with `incompatible_version`. Every complete
frame starts a fresh established-idle window, so a quiet client should send a
ping no less often than the published 150-second recommendation. The Rust SDK
exposes this as `KernelClient::ping`.

MCP uses its standard parameterless JSON-RPC `ping` method and returns an empty
result. It is accepted before `initialize`, as required by the negotiated
2024-11-05 lifecycle. There is no private MCP shutdown method.

Graceful shutdown uses the transport for both protocols. After consuming every
ordinary reply or terminal stream frame, the client half-closes its write side
and waits up to five seconds for server EOF. The server stops admitting frames,
shuts down its write side, and releases the connection permit. An unread frame
during that handshake is a client protocol-state error. The Rust
`SyscallClient`, `KernelClient`, and in-tree `McpClient` expose consuming
`close` methods that enforce this sequence. If the 300-second idle deadline
expires instead, the server closes the write side without an application error;
the next client operation must reconnect. Closing a transport during an
in-flight request is not a cancellation signal—stream cancellation remains the
explicit request-id operation described below.

### Reconnect and replay safety

A `ConnectionProfile` session used by the SDK, `starlingsctl`, TUI, and desktop
renegotiates the protocol and restores its latest successfully authenticated
credential after a broken transport. An explicitly enumerated read-only
operation may then be replayed once. A second transport failure is returned to
the caller; reconnect never loops without a bound. New protocol operations are
non-replayable by default until they are deliberately classified as read-only.

Side-effecting requests are never replayed automatically. If a connection
breaks after a package mutation, lifecycle transition, tool call, agent turn,
or any other mutable request may have reached the server, the SDK returns
`SdkError::IndeterminateMutation`, marks the connection for recovery, and
requires the caller to inspect authoritative state before deciding what to do.
Streaming turns follow the same rule and never restart after a lost frame.
The next operation reconnects, but it does not resubmit the earlier mutation.
Direct `KernelClient::connect` sessions have no stored profile and continue to
return the underlying transport error without automatic reconnect.

### Operator UI state

The TUI and desktop never silently replace a failed refresh with empty or zero
data. They retain the last successful public operator view and label it
**stale** with the transport error until a refresh succeeds. A successful
tenant-scoped snapshot that intentionally omits global metrics, services, or
operator tunables is **partial**, not stale, and the omitted sections render as
unavailable rather than as invented zeroes.

Profile-backed refreshes expose the SDK reconnect generation. When a read-only
operator snapshot recovers against a replacement server, both clients render a
reconnected state and apply the replacement server's new snapshot. The desktop
polls while configured and also offers an explicit retry from stale or partial
states. Its `get_operator_view` command projects agent
enforcement/context/cgroup details, provider health, loaded packages, optional
services and tunables, scoped gate counters, optional metrics, scope/version
metadata, capture time, and reconnect generation from one atomic public
snapshot. The TUI projects the same fields into its focused terminal view.

Before an exposed agent turn, lifecycle transition, service action, creation,
or refresh blocks on I/O, the client renders the exact operation as in
progress and disables duplicate submission where applicable. Completion or
failure clears that operation without clearing the last-known-good view.
Reducer tests cover fresh, partial, stale, reconnected, and working states;
loopback regressions cover response loss and a stable endpoint switching to a
replacement server.

The desktop and TUI use separate authenticated public-wire connections for
ordinary operator calls, one active ordered message stream, and exact-request
cancellation. A live stream therefore cannot hold the operator snapshot path or
the connection needed to cancel itself. Both freeze the request and agent
identifiers and never retry a lost mutation. More specifically, the desktop UI
freezes the request and agent identifiers for cancellation, and the TUI retains
the same pair in its render-free state model.

The desktop forwards bounded public stream events through a Tauri channel. The
TUI generates an opaque request id, admits only one active turn, and forwards
events through a 256-entry UI queue. If that projection queue fills, it counts
omitted live events instead of growing without bound; the terminal result still
waits for queue capacity and supplies the authoritative final response. The TUI
retains at most 64 KiB of UTF-8 turn text for rendering. Pressing `C` before the
server's `started` event queues cancellation until registration is acknowledged,
closing the cancel-before-register race; later cancellation always uses the
frozen request/agent pair on the third connection. Ordinary refresh and
lifecycle actions remain usable while the stream connection is occupied.

Desktop and TUI checkpoint list, explicit resume, and explicit delete also use
`KernelClient`; permanent deletion freezes the selected agent/checkpoint pair
and requires the full checkpoint identifier. The TUI loads checkpoints only
for its selected agent, rejects any cross-agent entry before rendering it,
clears the projection when agent selection changes, and never retargets an open
delete confirmation. Press `g` to load, `(`/`)` to select, `e` to resume, and
`K` to begin exact-ID deletion.

### Message streaming and request cancellation

Protocol v2 advertises `token_streaming` and `request_id_cancellation`. Start a
stream with an application-generated id:

```json
{"op":"send_message_stream","request_id":"turn-42","agent_id":"…","message":"hello"}
```

The server sends monotonically sequenced `stream_event` replies followed by
exactly one `stream_completed` or `stream_failed` terminal reply. Event kinds
are `started`, `token`, `tool_call_started`, `tool_call_completed`, and
`context_pressure`. The SDK rejects a skipped, duplicated, out-of-order, or
cross-request sequence.

The per-connection event channel is bounded to 64 entries. A slow reader
therefore backpressures the executor/provider rather than creating an unbounded
queue. Azure OpenAI SSE deltas are forwarded incrementally. A backend without
native deltas emits its completed response as one token event, which is honest
fallback behavior rather than a claim of provider token granularity.

Because one connection belongs to its stream until the terminal frame,
cancellation uses a second authenticated connection:

```json
{"op":"cancel_request","request_id":"turn-42","agent_id":"…"}
```

The agent id passes through the normal tenant-ownership authorization check; a
request id by itself is not a cancellation capability. The exact active
request token is signalled cooperatively. The original stream ends with
`stream_failed` and code `cancelled`, while the agent remains runnable. Once
any provider delta is visible, retry and failover are suppressed to prevent
duplicated output. A socket write failure drops the stream immediately; a
silent disconnected peer is bounded by the per-frame inactivity timeout.

## Conversation layer

Protocol 2 adds a conversation layer on top of the message operations:
threads, turns, typed items and server-initiated requests. The wire types are
defined in `crates/kernel/src/conversation.rs`; the kernel authorizes every
operation and routes it to a registered `ConversationHost`. The host is
user space (`crates/harness-server`, `ConversationHub`), because an
orchestrated turn runs `harness::Orchestrator` and the kernel crate must not
depend on the harness. `starlings-server` installs the hub; a server without
one answers every conversation operation with a typed error.

The tests use a scripted in-process model
(`crates/harness-server/tests/wire.rs`). One live-model pass (a direct turn
with a tool approval, a reconnect and a denial through the SDK) is recorded
in [LIVE_ACCEPTANCE.md](LIVE_ACCEPTANCE.md); orchestrated turns over the wire
have not been run against a live model.

### Threads

A thread is a conversation with one agent, and `thread_id` is the agent's id.

| Operation | Reply | Notes |
|---|---|---|
| `thread_start {agent_id?, title?, provider?, profile?}` | `thread` | Without `agent_id` a new agent is created in the caller's tenant. |
| `thread_resume {thread_id}` | `thread` | The thread, its current turn and its pending server requests. |
| `thread_fork {thread_id, title?}` | `thread` | A new agent that starts with a copy of the conversation. |
| `thread_compact {thread_id, focus?}` | `thread_compacted {report}` | Compacts the conversation between turns: messages before the newest exchange are spilled losslessly and summarised by the agent's model (`focus` steers the summary, at most 256 bytes). Changes the thread, so only its owner or a tenant administrator may (see [Authorization](#authorization)); a read-only credential is refused; refused with `conflict` while a turn is in progress. The summary call is charged to the agent. See [CONTEXT_PRESSURE.md](CONTEXT_PRESSURE.md). |
| `thread_list` | `threads` | Threads the caller may read (see [Authorization](#authorization)). |
| `thread_files_list {thread_id}` / `thread_files_read {thread_id, name}` | `thread_files` / `thread_file` | The orchestrator's session documents (`brief.md`, `plan.md`, ...). |
| `approval_rules_list {thread_id}` | `approval_rules {rules}` | The thread's live session approval rules (see [Session approval rules](#session-approval-rules)). Only the thread's owner, a tenant administrator or the system operator (see [Authorization](#authorization)). |
| `approval_rule_revoke {thread_id, rule_id}` | `approval_rule_revoked {revoked}` | Revoke one rule, effective for every call not yet admitted. Only the thread's owner, a tenant administrator or the system operator. There is no operation that creates a rule. |

### Operator operations on a thread

These reach kernel features that are operator actions, not tools: no model
can call them. Like every operation on an existing thread they are authorized
by the wire's role and tenant fence and then by the thread-ownership fence
(see [Authorization](#authorization)); enabling a shared skill additionally
needs a tenant administrator, which the host checks once it knows the
skill's scope.

| Operation | Reply | Notes |
|---|---|---|
| `thread_checkpoints_list {thread_id}` | `thread_checkpoints {checkpoints}` | File checkpoints of the thread's current conversation, oldest first (see [CHECKPOINTS.md](CHECKPOINTS.md)). |
| `thread_rewind {thread_id, to?, scope?, force?, preview?}` | `thread_rewound {report}` | Restore files (`files_only`), fork the conversation (`conversation_only`) or both (default) to just before checkpoint `to`; without `to`, the start of the latest turn. Refused (`conflict`) while a turn runs. |
| `thread_undo {thread_id, force?, preview?}` | `thread_rewound {report}` | Undo the latest checkpointed step (files). Undoing a rewind redoes it. |
| `thread_dry_run_tool {thread_id, tool, arguments?}` | `tool_dry_run {verdict}` | What the syscall gate would do with this call for the thread's agent: `{would: {verdict: allow\|deny\|needs_approval, ...}, read_only, resource, capabilities_required}`. Nothing executes, no approval is consumed, nothing is counted or audited. |
| `thread_skills_list {thread_id}` | `thread_skills {skills}` | Skills whose scope covers the thread's agent (the tenant's global skills, its project's and its own), enabled or not, with `visible`. |
| `thread_skill_set {thread_id, name, scope?, enabled}` | `thread_skill {skill}` | Enable or disable one of those. `scope` is needed only when the name exists in several scopes. |

`turn_start` also takes `dry_run` (default `false`): a direct turn in which
read-only tools execute and every other call is judged by the gate and
answered with a synthetic `{"dry_run": true, ...}` result, as `starlings
--dry-run` does. It applies to that turn only and is refused for orchestrated
turns, which already wait for plan approval before changing anything.

Who may (`authorize_thread_access`):

- the trusted system caller (the open loopback server, the shared-secret
  operator, and every in-process surface: the CLI, `starlings acp`) may do all
  of them;
- a tenant principal must hold at least the `user` role and must be the user
  who started (or forked) the thread, unless it is an administrator of the
  thread's tenant; a read-only credential is refused;
- a thread the system operator started is reached by the system operator
  only; a thread started before owners were recorded, by its tenant's
  administrators;
- enabling or disabling a global or project skill changes every agent of the
  tenant and needs a tenant administrator; a skill scoped to the thread's own
  agent (for example one it proposed) is switched by the thread's owner.

Refusals are `authorization_denied`; another tenant's thread is not
addressable at all. The tests:
`only_the_thread_owner_or_a_tenant_admin_may_list_or_rewind_checkpoints`,
`skills_are_listed_and_switched_by_who_may_switch_them` and
`checkpoints_are_listed_rewound_and_redone_over_the_wire` in
`crates/harness-server/tests/wire.rs`.

The same rule now covers every thread and turn operation; see
[Authorization](#authorization).

### Turns

| Operation | Reply | Notes |
|---|---|---|
| `turn_start {thread_id, turn_id, input, mode?, client?}` | stream of `turn_item` | Streams on this connection until `turn_completed`. A thread runs one turn at a time; a second `turn_start` is refused. |
| `turn_attach {thread_id, turn_id, after_sequence?}` | stream of `turn_item` | Re-attach after a lost connection; items after `after_sequence` are sent again from the turn's bounded log. |
| `turn_steer {thread_id, turn_id, text}` | `turn_control {accepted}` | Queues a user message for a running direct turn. An orchestrated turn takes feedback at its plan approval instead. |
| `turn_interrupt {thread_id, turn_id}` | `turn_control {accepted}` | Stops a running or waiting turn. Pending requests are cancelled; a pending tool call does not run. |
| `turn_status {thread_id}` | `turn_status` | State (`running`, `waiting_for_client`, `completed`), last sequence and stop reason. |

A turn runs detached from the connection that started it. Steering,
interrupts and answers are sent from a second authenticated connection,
because the first is occupied by the stream. A silent stream carries
`turn_keepalive` frames (no sequence number) every 20 seconds.

`mode` is `direct` (default: the kernel's ordinary `send_message` path, so
budgets, receipts, memory, the syscall gate and telemetry apply unchanged),
`orchestrate` (the orchestrator plans) or `auto` (the orchestrator's triage
decides). An orchestrated turn with empty input resumes the thread's run.

`client` declares what the client can answer: `{user_questions,
tool_approvals, plan_approvals}`, all `false` by default. The default is the
headless behaviour that existed before this layer: questions go unanswered,
a call that needs approval is refused, and a plan ends the turn at the report
with stop reason `awaiting_approval` and nothing changed. The server pauses
and asks only for the kinds the client declared.

### Items

Each `turn_item` carries `thread_id`, `turn_id`, a `sequence` starting at 0
and one item, tagged by `type`:

- every turn: `turn_started`, `agent_message_delta`, `agent_message`,
  `tool_call_started`, `tool_call_completed` (with argument and result
  digests, the gate decision and, when the gate allowed the call but the
  tool, sandbox or resource policy refused or failed it, an `error`),
  `context_pressure`, `context_compacted` (outcome `summarized` or
  `fallback`, spill key, message count, `untrusted`, fallback reason),
  `steering_applied`, `server_request`, `server_request_resolved`, `error`, `turn_completed`
  (always last: stop reason, content, usage, receipt id);
- orchestrated turns also: `mode_chosen`, `phase_changed`, `brief_updated`,
  `plan_updated`, `file_updated`, `subagent_started`, `subagent_finished`,
  `tool_denied`, `report`, `plan_approved`, `waiting` (a rate limit is being
  waited out), `verifier_started`, `verified` (one verification: verdict and
  checks), `repair_started`, `verification` (the final report's checks:
  result, `verified`, `failed`, `not_verified`, `manual_checks` and the
  verification summary; the result may be `failed`, in which case the stop
  reason is still `completed` and the CLI exits with status 1).

`reasoning` is defined but never emitted: the kernel stream does not carry
provider reasoning today. An orchestrated turn spans several kernel turns, so
its `turn_completed` has no single `receipt_id`; list the agent's receipts
instead.

Stop reasons: `completed`, `interrupted`, `failed`, `awaiting_approval`,
`rejected`.

### Server requests

A `server_request` item asks the client for something and the turn waits in
state `waiting_for_client`. It carries `request_id`, `created_at`,
`timeout_ms`, `on_timeout` and a body tagged by `kind`:

| Kind | Asked when | Valid answers | Default timeout | On timeout |
|---|---|---|---|---|
| `user_question` | the agent calls `ask_user`, or the orchestrator has questions | `answer {text}` | 30 minutes | `proceed_unanswered`: the agent is told nobody answered |
| `tool_approval` | the gate needs an exact approval for one call | `approve`, `deny {reason?}`, `approve_session {rule}` (only when the body has `session_rule`) | 10 minutes | `deny` |
| `plan_approval` | the orchestrator's plan needs a decision | `approve`, `request_changes {feedback}`, `reject` | 60 minutes | `leave_pending`: the turn ends `awaiting_approval`, nothing changed |

Answer with `server_request_answer {thread_id, request_id, answer}`; the reply
is `server_request_answered {request_id, resolution}` and the stream carries
`server_request_resolved`. A request is resolved at most once: a second
answer, or an answer after the timeout, is refused. An answer of the wrong
shape for the request kind is refused.

A tool approval grants the gate's exact, single-use approval for that call
(agent, tool, argument digest) and the call then goes through
`ToolRegistry::authorize_and_acquire_call` like any other. An identical call
later in the turn asks again.

The `tool_approval` body carries `call_id`, `tool`, `arguments_summary` (the
arguments with the values the kernel masks replaced by digests),
`arguments_digest`, `action` (the gate's action class) and `policy`. In an
orchestrated turn the calls of the run's sub-agents (workers, step
verifiers) that need approval are raised as the same `tool_approval`
request, with one more field, `origin {agent_id, step_id, role}`, naming the
sub-agent and the plan step that ask (role `orchestrator` when the run's main
agent asks while working a step). The answer is authorized by the rule
below and becomes the exact, single-use grant for that sub-agent's call
only: it cannot be used by the thread's own agent, a sibling sub-agent or a
later identical call. Sub-agents that run side by side ask one at a time. A
client that did not declare `tool_approvals` is never asked; the kernel
refuses those calls and the run's report lists them. Approving the plan
grants no tool approvals.

### Session approval rules

A `tool_approval` request for the thread's own call (no `origin`) may carry
`session_rule {kind, suggested}`: the call can be approved for the rest of the
session. `kind` is `command_prefix` (command tools such as `run_command`),
`path_prefix` (file tools) or `exact_arguments` (everything else that
qualifies); `suggested` is a prefix the client may offer as the default
(argv tokens as observers see them, stopping before any token that looks
secret, or the path). The field is absent for tools that always need a
person: an `administrator` approval policy, deletions, credential access,
package installation, browser and desktop actions, peripherals,
`memory_confirm`, and a `run_command` call that asks for a sandbox
escalation. An old client ignores the field and answers as before.

The answer is

```json
{"decision": "approve_session",
 "rule": {"command_prefix": ["git", "status"], "path_prefix": null, "ttl_seconds": 3600}}
```

with at most one of `command_prefix` and `path_prefix`; with neither the rule
covers exactly the paused call's arguments. It is authorized exactly like
`approve`, then checked before it is accepted: a command prefix must be a
prefix of the paused call's argv (`command` followed by `args`, compared as
whole tokens, never as a string or pattern), a path prefix must be
workspace-relative and contain the paused call's path (compared by whole
components), and `ttl_seconds` is at most seven days. A command interpreter or
wrapper (`sh`, `bash`, `python`, `env`, `sudo`, ...) gets only an exact rule. A
rejected rule is refused with `invalid_argument` and the request stays
answerable. The resolution is `approved_for_session`.

The kernel then holds the rule, bound to that thread's agent (and its current
registration, so it never reaches another thread, tenant or a restarted
agent), and resumes the turn. The paused call and every later call of the same
tool on the thread that the rule covers pass the gate's approval stage without
asking; every other stage (declaration, namespace, run mode, skill scope,
capability, MAC, cgroup admission) still applies, so a rule never lifts
research-mode lockdown or a MAC deny. Exact single-use grants are consulted
first. Receipts record the call's `approval_source` as
`session_rule:<rule id>`. A rule ends when it is revoked, when its time-to-live
passes, when the thread's agent stops, and when the server restarts (rules are
recorded in the database for audit but never restored). `rule` is the only
field read from the client: who approved is taken from the connection.

`ApprovalRule` (in `approval_rules`): `id`, `thread_id`, `tenant_id`, `tool`,
`matcher` (`{"kind": "command_prefix", "argv": [...]}`,
`{"kind": "path_prefix", "path": "..."}` or
`{"kind": "exact_arguments", "digest": "sha256:..."}`), `level`, `created_by`,
`created_at`, `expires_at?`, `uses`.

A pending request survives a lost connection: `thread_resume` lists it, and
`turn_attach` delivers the `server_request` item again.

### After a server restart

A turn's id, mode, owner, declared client capabilities and the request it
waits on are kept in the thread agent's data (`session:conversation-turn`,
which agent tools cannot write), and a paused agent's question or approval is
kept by the kernel beside its durable checkpoint. `starlings-server` calls
`ConversationHub::recover` at start-up, before it accepts clients, so a client
that reconnects with `thread_resume` and `turn_attach` finds the turn:

- A direct turn that waited for a `user_question` or `tool_approval` raises
  the same request again, under the same `request_id`, and continues when it
  is answered. Only the wait survives: a tool approval is granted when the
  answer arrives, so one given before the restart that had not yet taken
  effect must be given again. Who may answer is unchanged, because the owner
  is kept with the turn.
- An orchestrated turn resumes its saved run (as `turn_start` with empty input
  does). A plan that waited for approval is asked for again; it keeps its
  `request_id` when the plan version and digest are unchanged. A run that was
  already executing asks for plan approval again under a new request id,
  because a plan approval never survives a restart
  ([HARNESS.md](HARNESS.md)); a sub-agent's tool approval that was pending is
  replaced by that plan approval.
- A direct turn that was running with nothing to wait on cannot be continued.
  It ends with `turn_completed {stop_reason: interrupted}` after an `error`
  item with code `unavailable` and `retryable: true`; what it did before the
  restart is in the conversation.

The timeout of a request raised again starts afresh, and its `created_at` is
the time it was raised again. Items produced before the restart are not
replayed; sequence numbers continue from the recorded position. A side effect
that completed just before a crash may run again when its call is re-made
(at-least-once, see [CHECKPOINTS.md](CHECKPOINTS.md)). Turns hosted in
process by the `starlings` CLI are not recovered; their paused agent keeps its
checkpoint for 24 hours.

### Who may answer

`conversation::authorize_answer` is the single rule:

- the trusted system caller (an open loopback server or the shared-secret
  operator) may answer anything;
- a tenant principal must hold at least the `user` role, be in the turn's
  tenant, and be the user who started the turn unless it is a tenant
  administrator;
- a turn the system operator started is answered only by the system operator;
- a tool whose declaration requires `administrator` approval is approved only
  by an administrator or the system caller.

Refusals are `authorization_denied`. An agent cannot approve its own call:
agents hold no wire credential, `server_request_answer` is not a tool, and
`approve_tool_call` remains absent from the wire and from MCP. The wire has
three roles (`admin`, `user`, `read_only`) and **no agent- or service-scoped
credential type**, so "a token scoped as an agent without operator rights" is
covered by the roles that exist: the tests refuse a read-only credential,
another user of the same tenant, a credential of another tenant, a tenant
credential on an operator's turn, and an agent that tries to reach the
approval through its tools
(`only_the_turn_owner_or_a_tenant_admin_may_approve_a_tool_call`,
`a_tenant_credential_cannot_answer_a_turn_the_operator_started`,
`an_agent_cannot_approve_its_own_call`).

### Authorization

Inside a tenant, a thread belongs to the user who started (or forked) it.
The kernel's wire enforces this in one place, `authorize` in
`crates/kernel/src/syscall_server.rs`, before any operation is routed to the
conversation host, so the SDK, `starlings-tui`, the desktop app and raw JSON
clients all get the same answer. It asks the host who owns the thread
(`ConversationHost::thread_owner`, which reads the record the hub writes at
`thread_start` / `thread_fork`) and applies
`conversation::authorize_thread_access`:

- the tenant fence always applies first: another tenant's thread is not
  addressable (`authorization_denied`, identical to an absent id);
- the trusted system caller (open loopback server, shared-secret operator,
  and every in-process surface: the CLI, `starlings acp`) may do anything;
- a tenant principal needs at least the `user` role and must be the thread's
  owner or an administrator of its tenant. A read-only credential is refused
  every thread operation: it cannot start a thread, so it owns none;
- a thread the system operator started is reached by the system operator
  only;
- a thread with no recorded owner (one started before owners were recorded,
  that is by any server before this change, or whose record cannot be read)
  is reached by its tenant's administrators and the system operator only.
  Owners were not recorded before, so an existing database does hold such
  threads; there is no operation to assign an owner to one.

The same fence applies to every agent operation (`send_message`,
`list_receipts`, workspace and memory operations, ...) whose agent is a
thread, with read access for read-only operations and change access for the
rest, so the older agent operations are not a way around it. An agent with
no thread keeps the tenant fence alone.

| Operation | Before this change | Now | Access |
|---|---|---|---|
| `thread_start` without `agent_id` | tenant `user` | unchanged: creates an agent; the caller becomes the owner | creation |
| `thread_start` with `agent_id` of an agent with no thread | tenant `user` | unchanged: the caller becomes the owner | creation |
| `thread_start` with `agent_id` of an existing thread (idempotent attach, returns the thread) | tenant `user` | owner, tenant admin, system | read |
| `thread_resume` | tenant, any role | owner, tenant admin, system | read |
| `thread_fork` | tenant `user` | owner, tenant admin, system; the fork belongs to whoever forked | read |
| `thread_compact` | tenant `user` | owner, tenant admin, system | change |
| `thread_list` | every thread of the tenant | only the threads the caller may read | read (filter) |
| `turn_start` | tenant `user` | owner, tenant admin, system | change |
| `turn_attach` | tenant, any role | owner, tenant admin, system | read |
| `turn_steer` | tenant `user` | owner, tenant admin, system | change |
| `turn_interrupt` | tenant `user` | owner, tenant admin, system | change |
| `turn_status` | tenant, any role | owner, tenant admin, system | read |
| `thread_files_list` / `thread_files_read` | tenant, any role | owner, tenant admin, system | read |
| `thread_checkpoints_list`, `thread_dry_run_tool`, `thread_skills_list` | owner, tenant admin, system (in the host) | same, enforced by the wire | read |
| `thread_rewind` / `thread_undo` | owner, tenant admin, system (in the host) | same, enforced by the wire | read with `preview`, otherwise change |
| `thread_skill_set` | owner (agent-scoped skill) or tenant admin (shared skill), system | same; the shared-skill check stays in the host | change, plus tenant admin for a shared skill |
| `approval_rules_list` / `approval_rule_revoke` | tenant `user` | owner, tenant admin, system (served by the kernel, not the host) | change |
| `server_request_answer` | `authorize_answer` (turn owner, tenant admin, system) | unchanged: `authorize_answer` stays the only decider | — |
| agent operations on a thread's agent | tenant fence (role per operation) | owner, tenant admin, system | read for read-only operations, otherwise change |

`approve_tool_call` stays off the wire and off MCP. The MCP server exposes
tools only and no conversation operation. The tests are
`every_thread_and_turn_operation_belongs_to_the_thread_owner` and
`a_thread_with_no_recorded_owner_is_for_administrators_only` in
`crates/harness-server/tests/wire.rs`, and `tests/src/thread_authz.rs`, which
drives the wire with a stub host and proves each refusal happens before the
host is reached.

### SDK

`starlings_sdk::ThreadClient` wraps two connections (stream and control):
`start` / `resume` / `fork`, `start_turn(input, options) -> TurnStream`,
`attach_turn`, `steer`, `interrupt`, `status`, `answer_question`, `approve`,
`approve_for_session`, `deny`, `request_changes`, `reject`, `files`,
`read_file`, `approval_rules`, `revoke_approval_rule`, `checkpoints`,
`rewind(RewindRequest)`, `undo`, `dry_run_tool`, `skills`,
`set_skill_enabled`; `TurnOptions::with_dry_run` sets `dry_run`. `TurnStream::next`
yields `TurnEvent::Item` and `TurnEvent::Request`. `KernelClient` keeps every
existing method and gains the same operations one call at a time.

The orchestrator is hosted server-side only. A `WireKernel` that would let a
remote client run the orchestrator against the wire was not built: it would
need plan approval, run mode and supervised spawning exposed as wire
operations, which widens what a wire credential can do.

## Errors

Protocol v2 errors have:

```json
{
  "status": "typed_error",
  "code": "authorization_denied",
  "message": "resource not found or access denied",
  "retryable": false
}
```

Stable codes cover authentication, authorization, invalid requests/arguments,
not found, permission, quota, sandbox, conflict, unavailable, timeout,
cancelled, incompatible version, provider, lifecycle, and internal failures.
`starlings_sdk::SdkError::Wire` preserves the code and retry hint. The legacy
`SdkError::Kernel` form remains for v1 replies and local SDK validation.

## Authentication and transport variants

- Loopback TCP can be open for local trusted-system operation or protected by a
  shared token.
- AuthSystem API keys/session tokens bind a connection to a tenant and are
  revalidated for every request.
- TLS verifies the server certificate; shared/tenant authentication occurs
  inside the encrypted stream.
- Setting `STARLINGS_SERVER_TLS_CLIENT_CA` makes the TLS handshake mutually
  authenticated. `ClusterClient::connect_tls` accepts a rustls client config
  carrying the client certificate and cluster trust roots.
- `STARLINGS_SERVER_TLS_CLIENT_CRL` adds fail-closed individual client-certificate
  revocation. The CRL must cover the presented chain and must not be expired.
- A TLS listener can reload its certificate, key, optional client CA, and
  optional CRL as one monotonic trust generation. New handshakes use the
  replacement immediately; old-generation sessions finish the request already
  admitted and close before another frame is read. Invalid candidates never
  replace the active config.
- Unix sockets rely on filesystem permissions and may additionally require a
  token.
- Plaintext MCP binds only to loopback. Remote MCP is not advertised until it
  has a TLS transport.
- `ClusterClient::connect_authenticated` and its TLS variants connect every node
  all-or-nothing. They perform no hidden retry of side-effecting calls.

## Storage data inventory

Protocol v2 advertises `data_inventory`. A trusted system operator can read the
versioned policy classification for every supported SQLite, file, ephemeral,
and external data boundary:

```json
{"op":"storage_data_inventory"}
```

The `storage_data_inventory` reply carries an `inventory` object with the
inventory schema version, database schema version, and entries classified by
owner, tenant key, sensitivity, retention, encryption, backup, and deletion
policy. It is static policy metadata: it does not inspect or return live
content, credentials, tenant identifiers, configured paths, or secret material.
Tenant credentials are denied. The SQLite subset is checked against the live
logical schema, so adding a table or view without a complete classification
fails regression tests.

## Destructive data erasure

Protocol v2 advertises `data_erasure`. Only a trusted system principal can erase
data; tenant users and tenant administrators are denied. The request must carry
an explicit `confirm: true` and exactly one tagged agent, user, or tenant target:

```json
{
  "op": "erase_data",
  "target": {
    "kind": "agent",
    "agent_id": "00000000-0000-0000-0000-000000000001"
  },
  "confirm": true
}
```

The kernel closes affected credential admission and waits for already-admitted
requests to finish before taking a global erasure barrier. Agent and tenant
erasure also disables supervised owners, quiesces turns and external tool
calls, removes live scheduler, executor, sandbox, namespace, cgroup, gate, and
observability state, and only then commits the classified SQLite transaction.
When `backup.root` is configured, every subject scope also exclusively locks
that managed root, verifies and removes every current-installation backup, and
keeps publication fenced through the SQLite commit. Any unknown, corrupt,
foreign, unsafe, or unavailable-key entry fails the request before durable
erasure.

## Backup retention

Protocol v2 advertises `backup_retention`. A trusted system operator can preview
or enforce retention over verified backups owned by the running installation.
Tenant credentials are denied, and deletion requires `confirm: true`;
`dry_run: true` never deletes:

```json
{
  "op": "enforce_storage_backup_retention",
  "backup_root": "/var/lib/starlings/backups",
  "keep_latest": 7,
  "max_age_seconds": 2592000,
  "dry_run": true,
  "confirm": false
}
```

The server serializes retention with backup publication and returns an
auditable report of eligible, deleted, retained, and skipped entries.

Protocol v2 also advertises `scheduled_backups`. A trusted system operator can
read the configured policy and bounded process-local maintenance health:

```json
{"op":"storage_backup_status"}
```

The `storage_backup_status` reply carries a `maintenance` object with bounded
attempt/success/failure counters, consecutive failures, timestamps, the last
published name, configured signing key ID (never private key material), and a
bounded diagnostic. It also reports managed-erasure purge attempts, successes,
failures, and deleted-copy counts. When a signing identity is configured, both
scheduled backups and the system-only `create_storage_backup` operation return
manifests with Ed25519 authenticity metadata. That operation accepts only the
exact configured `backup.root`, preventing untracked server-side snapshots.
Verification still requires a separately retained public trust file; the
server never returns it as trusted material. Tenant credentials are denied. The
same bounded health values are available without filesystem-path labels in
Prometheus.
An agent-only erasure reopens the unaffected tenant credentials after the
operation. Successful user and tenant erasure leaves their credentials revoked.
Failure before the durable commit reopens still-valid credentials so the
operator can inspect and retry safely.

The reply is `data_erased` with a nullable `receipt`. `null` means no classified
data existed. A receipt is durable and contains no subject identifier, tenant,
actor, reason, prompt, path, or deleted value. The typed SDK requires the
explicit `CONFIRM_DATA_ERASURE` proof value. For both data erasure and forced
agent termination, `starlingsctl` requires `--confirm` followed by the exact target
identifier. A different identifier fails before any wire request. The TUI
binds an uppercase-`X` confirmation mode to the displayed agent name and full
identifier, states that the action force-stops the agent, and requires a second
uppercase `X`; changing selection while the prompt is open cannot retarget it.

## Distributed node contract

Protocol-v2 nodes publish a durable Ed25519 identity and local control state in
the optional `control` field of `node_info`. `prove_node_identity` signs a fresh
client challenge. Cluster construction verifies that proof, treats dial
addresses as transport locations rather than identities, and rejects duplicate
node identities. The private key and node-control revision are persisted in the
kernel SQLite database; filesystem permissions protect that database.

Node state is generation-fenced:

- `active` accepts placement and normal work;
- `draining` rejects new agents, resumed work, turns, tool calls, and installed
  package starts while allowing observation and cleanup;
- `quarantined` permits only diagnostics, control recovery, and cleanup.

Placement can require exact region, data-residency, model, sandbox-profile, and
label matches. A missing match is a retryable `unavailable` error. On
construction or explicit `rebuild_owners`, the cluster lists durable node state
and reconstructs agent routing. Duplicate agent ownership is a non-routable
`conflict`; the client never guesses an owner.

### Authorized membership and discovery

A designated protocol-v2 kernel can act as the durable membership authority.
Membership operations are system-scoped; production callers should use both a
system authentication token and mutual TLS.

1. The authority issues a random 32-byte challenge valid for 5–300 seconds.
2. The joining node signs a domain-separated payload covering the authority
   cluster ID, challenge, durable identity, endpoint, software version,
   protocol support window, and—when TLS is used—the SHA-256 fingerprint of the
   server leaf certificate actually verified on the joining connection.
3. The authority verifies and consumes the challenge exactly once, rejects
   incompatible versions and duplicate identities/endpoints, and commits the
   active member plus audit evidence in one SQLite transaction.
4. Clean leave and terminal identity revocation use per-member generation
   compare-and-set fences. A left node needs a fresh challenged join; a revoked
   identity cannot rejoin.

`get_cluster_membership` returns one atomic cluster ID/generation/member
snapshot, including replicated authority time and any bounded certificate
rollout. `ClusterClient::connect_discovered_authenticated` and its TLS variant
dial only active endpoints, prove every identity, require exact endpoint and
application-identity fingerprint matches, and require the observed TLS leaf to
match the current record or its unexpired replicated rollout, then re-read the
authority. If membership or TLS trust generation changed while connections
were assembled, construction fails with a retryable `conflict`. Membership
audit records the previous and current TLS leaf fingerprints for every join,
rollout transition, leave, or revocation.
The authority identity, membership, generations, and audit survive authority
restart.

When `[cluster_raft]` is enabled, an active TLS-bound member cannot replace its
leaf through a direct re-registration. The staged workflow is:

1. While connected through the current leaf, request a fresh join challenge
   and have the durable node identity sign a registration containing the
   candidate fingerprint. `ClusterClient::prepare_node_certificate_rollout`
   performs this proof flow.
2. Commit `prepare_cluster_member_certificate_rollout` with exact member
   generation, a 5–3600 second candidate lifetime, and a 5–3600 second minimum
   overlap. The current leaf remains valid. The candidate is valid only before
   the replicated `prepare_expires_at`; expiry narrows trust without another
   write.
3. Deploy/reload the candidate listener, connect through it, obtain another
   fresh challenge, and call the normal challenged registration with the
   generation returned by prepare. This atomically makes the candidate current
   and sets `retire_previous_after`.
4. During the overlap, new startup/discovery validation accepts either current
   or previous leaf. At the retirement instant it rejects the previous leaf.
   Existing transport sessions must still be drained by the listener reload
   mechanism. Finalization removes the completed rollout and is rejected before
   that instant. Abort is available only while prepared.

Every transition advances membership and TLS trust generations and appends
durable audit evidence. Candidate fingerprints must be new, distinct,
lowercase SHA-256 values and cannot be reused after abort, activation,
retirement, or revocation. A rollout requires an existing TLS binding; it
cannot silently upgrade a plaintext member. Startup and SDK discovery evaluate
overlap using quorum-replicated time, never a workload node's local clock.
`list_cluster_certificate_rollout_audit` exposes bounded recent evidence.

With `[cluster_raft]` disabled, the compatibility authority retains its older
single-node direct re-admission behavior and rejects the new rollout controls.
This protocol coordinates application-listener leaves only. The OpenRaft voter
subset changes by an exact durable generation inside the current
generation-fenced peer catalog, with learner catch-up and joint consensus.
Separate transport-trust generations can add or remove non-voters and rotate
Raft peer leaves/CA roots through a bounded continuity-preserving overlap.
Immutable application genesis, complete challenged application membership, and
the current transport subset remain exact separate startup inputs.

### Authority ownership lease registry

Protocol-v2 trusted-system callers can claim, renew, release, inspect, page, and
audit agent ownership records on the designated authority. Directory pages are
stable by agent id and include active, expired, and released records so clients
do not infer ownership from absence. A claim names an active member and a
5–300 second TTL. The first claim receives fencing token 1.
Renewal requires the exact active owner/token pair and keeps the token stable.
Release retains a tombstone. A later claim requires that exact old token, is
allowed only after release or expiry, and allocates a strictly greater token.
Claims for unknown, left, or revoked members fail closed. The record and its
audit entry commit in one immediate SQLite transaction and survive authority
restart. Clean leave is rejected while the node has an unexpired active lease;
terminal identity revocation releases all of that member's records atomically.

Every membership and ownership mutation accepts an optional canonical
`operation_id` UUID. In quorum mode the state machine returns the original
successful result for an exact retained retry and rejects reuse of that
retained UUID for different command semantics. Rejected outcomes are not
retained and are never evidence of success. The SDK's `*_with_operation_id`
methods let callers persist that UUID before sending; convenience methods
generate a fresh UUID for one attempt. Callers must reuse an ID only for the
exact same logical operation. The durable receipt map is bounded and fails
closed at capacity; receipt compaction and its long-term retry window remain
part of #122.

Destination nodes persist the highest accepted ownership term/token and require
an exact cluster/owner/term/generation/token/expiry envelope for every mutable
agent-targeted operation. A proof must be unexpired, cannot extend beyond the
five-minute authority lease plus 30 seconds of destination clock skew, and
stops admitting new work at its exact expiry. A clock rollback behind fence
installation fails closed. The fenced envelope also supports ordered streams
and exact cancellation; the destination holds one per-agent admission guard
through the complete operation. Work admitted before expiry may finish under
that guard; expiry is not a side-effect rollback mechanism. An authenticated
authority-discovered `ClusterClient`
retains its authority connection, reserves an agent UUID, preinstalls its exact
fence, creates that UUID only while the proof remains active, and then
publishes the route. It revalidates authority state before every mutation,
propagates same-owner renewal generations, and rebuilds only from exact
authority/fence agreement. Explicit-address clients remain unmanaged for
compatibility and cannot operate an agent after a fence is installed.
Discovery and `reconcile_routes` compare the complete authority directory with
every local listing. They recover an expired exact-owner lease, repair its
fence, leave live incomplete reservations pending, and safely advance, recheck,
retire, and release expired reservations with no local agent. Ambiguous or
duplicate evidence fails closed.
The initial managed lease is 30 seconds. Long-lived control loops must call
`ClusterClient::renew_agent_ownership` or
`ClusterClient::renew_all_agent_ownerships` before expiry. Applications that
need idle routes to remain live can explicitly use the
`connect_discovered_*_with_maintenance` constructors; those retain the
authenticated connector in memory, renew leases, republish exact destination
fences, and expose bounded health through `maintenance_status`.

This is not yet a partition-tolerant production membership and mutation-fencing
protocol. When strict `[cluster_raft]` configuration is enabled,
`starlings-server` routes public membership and ownership mutations through a
durable OpenRaft majority and serves their reads after a linearizability
barrier. Followers forward those authority requests to the current leader over
the exact identity-pinned mTLS peer transport. The replicated state machine
owns immutable genesis, challenged membership, generation/audit, ownership
leases/tombstones/audit, a monotonic authority clock, and exact caller-stable
operation receipts. A three-node regression covers state replication, follower
read/write forwarding, majority failover, restart recovery, and no-quorum
rejection. With `[cluster_raft]` disabled, the designated single-node
authority remains available for compatibility.

The OpenRaft voter subset and transport trust use separate generation fences.
The complete peer map, exact server/client leaf sets, accepted CA
fingerprints, overlap expiration, and target digest are persisted with every
node record. A trust generation can add learners or remove only non-voters;
retained peers must preserve identity plus server/client leaf continuity and,
after legacy generation zero, at least one CA root. Leaf/CA overlap expires on
every fresh RPC and a later generation removes the retired credentials.
Immutable genesis, complete current challenged application membership, and the
transport subset are configured and checked separately. Removing only a voter
retains it as a log-replicating
learner and does not revoke that peer's mTLS/control trust. Every external
forwarded authority write carries a short-lived application-node Ed25519
delegation; the leader binds it to the authenticated Raft source, active
replicated membership, stable operation UUID, semantic command digest, and
canonical system-node actor. A quorum-enabled destination independently
performs a linearizable ownership read before installing or retiring a fence.
That online verification is not an offline quorum certificate, and
creation/claim/fence publication is not one atomic cross-database transaction.
There is no automatic migration, cluster-wide quota transaction,
policy/package convergence, rolling-upgrade coordinator, or
disaster-recovery controller.
Live TLS material can now rotate without restarting listeners, old trust
generations are drained, and discovery rejects superseded node server leaves.
Coordinating trust overlap, member re-admission, and rollout order across a
partitioned cluster is still an operator responsibility. Those remaining
requirements are tracked by #122.
The normative object-by-object consistency and failure rules are published in
[the distributed control-plane contract](DISTRIBUTED_CONTROL_PLANE.md).

## Internal Raft peer protocol

The Raft transport is an internal kernel protocol, not part of the public
SDK compatibility contract. Each connection carries one length-prefixed JSON
request and one response over mutual TLS. Version 2 supports OpenRaft
AppendEntries, Vote, and InstallSnapshot messages plus delegated authority
write forwarding and linearizable authority reads. It is intentionally
incompatible with the earlier unsigned authority-write envelope; mixed
internal protocol versions fail closed during a rolling deployment.

The request envelope binds the wire version, bounded cluster name, source node
ID, target node ID, and RPC body. The response reverses the authenticated
source and target. The listener rejects an unknown version, cluster or target;
an unknown member; a client leaf fingerprint that does not exactly match that
member; or, for a Raft vote-bearing message, a source ID that differs from the
vote identity embedded in the RPC.
The caller validates the server name and CA chain and then independently
requires the exact server leaf fingerprint recorded for the target member.

The default frame ceiling is 8 MiB and configurable only from 64 KiB through
64 MiB. Handshake, inbound request, OpenRaft RPC, and response operations are
timed. The listener bounds concurrent connections (128 by default, hard maximum
16,384) and drops excess connections without dispatch. Runtime configuration
also rejects empty or duplicate endpoints, server/client fingerprints, and
identity keys. External authority writes additionally carry a 30-second
Ed25519 proof made by the source node's durable application identity. The
leader verifies the signer against both the Raft transport catalog and active
replicated application membership, then binds the proof to the operation UUID,
semantic command digest, and canonical system-node actor before replacing only
the proposed clock value. Captured proofs can replay only the same idempotent
operation during their validity window. The current trusted member map cannot change merely by
restarting the runtime: startup verifies its durable catalog digest and exact
transport identities. Quorum-versioned voter changes are supported within that
catalog. Separate quorum-versioned transport-trust changes replace the complete
catalog, preserve every voter, add/remove learners, and rotate exact leaves/CA
roots through an expiring overlap with retained-peer continuity. Startup also
requires an exact immutable application seed and complete durable application
catalog before accepting a different transport subset. End-user credential
delegation beyond the current system-node principal, live administration,
migration, global policy/quota convergence, rolling compatibility, and external
chaos/recovery qualification are still required before this mode is a complete
distributed kernel.

## Conformance evidence

Versioned fixtures:

- `protocol/v1/error.json`
- `protocol/v1/requests.json` (all 100 v1 operations)
- `protocol/v2/hello.json`
- `protocol/v2/typed-error.json`
- `protocol/v2/describe-protocol-request.json`
- `protocol/v2/requests.json` (all 153 v2 operations)
- `protocol/v2/send-message-stream.json`
- `protocol/v2/stream-event.json`
- `protocol/v2/stream-completed.json`
- `protocol/v2/stream-failed.json`
- `protocol/v2/cancel-request.json`
- `protocol/v2/request-cancellation.json`
- `protocol/v2/ping.json`
- `protocol/v2/pong.json`
- `protocol/mcp/initialize.json`
- `protocol/mcp/ping.json`
- `protocol/mcp/ping-response.json`

Regenerate a version after an intentional schema change:

```bash
cargo run -p starlings-kernel --example export-wire-fixtures --locked -- 1 > protocol/v1/requests.json
cargo run -p starlings-kernel --example export-wire-fixtures --locked -- 2 > protocol/v2/requests.json
python3 scripts/verify_wire_fixtures.py
```

Prospective non-Rust clients can check both version handshakes and validate
every fixture against a live server's `DescribeProtocol` schema without any
third-party Python dependency:

```bash
python3 scripts/verify_wire_fixtures.py --address tcp://127.0.0.1:7777
# Authenticated server:
STARLINGS_TOKEN=… python3 scripts/verify_wire_fixtures.py \
  --address tcp://127.0.0.1:7777 --token-env STARLINGS_TOKEN
```

The runner performs only `Hello`, optional `Authenticate`, and
`DescribeProtocol`; it never executes the mutating golden requests. Kernel
tests verify fixture parsing, complete per-version operation/schema parity,
typed error classification, authorization, bounds, redaction, TCP/Unix/TLS
behavior, ping idle-reset semantics, bounded half-close/EOF shutdown, stream
ordering/backpressure, and MCP parity. The production incremental frame decoder
also runs through 512-case ordered-fragment equivalence and shuffled-fragment
properties with explicit retained/allocation bounds; the protected
extended-security workflow fuzzes whole envelopes and fragmented/reordered
transport input independently. SDK tests exercise the same real server
boundary, preserve typed errors and enforcement introspection, and prove
second-connection request cancellation plus typed liveness and close APIs.
One shared scenario runner also drives the SDK, `starlingsctl`, TUI refresh,
desktop backend, raw protocol, and MCP client. Every surface must prove
pre-auth liveness, typed missing/invalid authentication, tenant-scoped
visibility, allowed owner behavior, identical foreign/absent denial,
failed-reauthentication reset, and read-only mutation denial.
Adapter tests prove incremental Azure SSE deltas and bounded output.
