# Durable generation checkpoints

Starlings can pause a live turn at a cooperative boundary, persist the turn,
restart the server, and continue it through the same public syscall/SDK surface.
This is distinct from a named context snapshot: a generation checkpoint carries
the provider conversation, pending tool-call state, cumulative usage, and the
original user turn.

## Public flow

1. Start `SendMessage` on one connection.
2. Call `PauseAgent` on another connection. The reply includes
   `checkpoint_id` when an in-flight turn was captured. A completion race can
   legitimately return no id because there is nothing left to resume.
3. Use `ListGenerationCheckpoints` to inspect non-sensitive metadata.
4. Call `ResumeAgent` for the newest checkpoint or
   `ResumeGenerationCheckpoint` with an explicit id. The lifecycle reply carries
   the continuation output.
5. A completed checkpoint is consumed and disappears from the active list.
   `DeleteGenerationCheckpoint` erases active or consumed records explicitly.

The Rust SDK exposes `pause_agent_durable`, `resume_agent_durable`,
`list_generation_checkpoints`, `resume_generation_checkpoint`, and
`delete_generation_checkpoint`. The simpler `pause_agent`/`resume_agent`
helpers retain their state-only return type.

The desktop and TUI expose the same list, explicit resume, and explicit delete
calls through their `KernelClient` backends. They render only the non-sensitive
metadata above. In the TUI, press `g` to load the selected agent's checkpoints,
`(`/`)` to select one, `e` to resume, and `K` to begin deletion. Deletion
freezes both the agent and checkpoint identifiers selected by the operator and
stays disabled until the full checkpoint ID is typed exactly; changing the
visible selection cannot retarget the pending mutation. The TUI additionally
rejects a cross-agent checkpoint entry before rendering it and clears the
loaded projection when agent selection changes.

## What “pause” means

- Hosted request/response APIs pause at a request boundary. If cancellation wins
  while a hosted request is outstanding, the request future is dropped and the
  accumulated pre-request state is checkpointed. Starlings does not claim to
  freeze a provider's remote decoder.
- Tool execution is allowed to finish before pause returns. The resulting tool
  message is checkpointed before the next model request.
- Local/streaming providers may support a finer token boundary only when their
  adapter actually yields tokens and honors cancellation. The generic fallback
  remains request-boundary pause.
- Scheduler turn permits and LLM-core permits are RAII guards and are released
  before `PauseAgent` returns.

## Side-effect semantics

Completed tool-call IDs and results are stored in the checkpoint. On resume the
executor finds the latest assistant tool-call turn and executes only IDs without
a matching tool-result message. This prevents replay after an orderly pause or
server restart.

An external side effect that succeeds immediately before a process crash cannot
be made universally exactly-once by the kernel. Such calls are **at-least-once**
across that crash window. Stateful tools should treat their stable tool-call ID
as an idempotency key. Checkpoints left in `resuming` by a crash are re-armed on
boot so work remains recoverable.

## Compatibility, isolation, and retention

- The current checkpoint schema version is `1`. Unsupported versions are marked
  incompatible and return a migration error; corrupt JSON is marked corrupt and
  is never executed.
- Resume verifies the configured provider and model against checkpoint metadata.
  A mismatch leaves the checkpoint recoverable and reports the expected/current
  pair.
- Every query, claim, resume, and delete is tenant-scoped through the owning
  agent. Foreign tenants receive the same authorization denial as an absent
  resource. List replies expose metadata only, never prompt or tool payloads.
- Persistent SQLite files are forced to owner-only mode (`0600`) on Unix. On
  other platforms the deployment must apply an equivalent ACL to the data
  directory. Full database encryption remains a deployment option rather than a
  claim of this implementation.
- Checkpoints expire after 24 hours. Expired rows are pruned on boot and save;
  active retention is capped at eight checkpoints per agent. Explicit deletion
  is available through the wire and SDK.

Provider/model incompatibility, expiry, concurrent claim, corruption, and
foreign-tenant access are recoverable errors; none silently starts a new turn.

## Operations and latency

Pause and resume emit the same bounded lifecycle requested/completed/timed-out/
forced/failed events as other lifecycle operations. Prometheus exposition also
publishes `starlings_lifecycle_duration_seconds_sum` and
`starlings_lifecycle_duration_seconds_count`, keyed only by the bounded
`operation` label. These cumulative summary values include successful and
failed attempts without putting agent, tenant, provider, or prompt data in
metric labels.

# File checkpoints, rewind and dry-run

A second, unrelated kind of checkpoint lives in
`crates/kernel/src/file_checkpoints.rs`: an undo journal for the files an
agent changes in its workspace. The Linux analogue is a filesystem snapshot
(btrfs/LVM) plus the desktop trash. It is always on, needs no configuration,
and is **not** a model tool: an agent cannot list, rewind or reach the store.

## What is captured

Before a mutating tool call runs, the broker records the prior state of the
paths the call names; after it, the resulting state. One record is written per
step that actually changed something.

| Step | Captured |
|---|---|
| `write_file`, `edit_file`, `apply_patch`, `create_directory`, VFS-handle writes | Prior content, permission bits and existence of each named path, and of directories the call creates |
| `delete_file` | The file is copied to the store first (trash), under the larger trash cap, so a delete is recoverable |
| `run_command` and other isolated processes | A manifest of the whole workspace (path, size, mtime, mode, digest) before and after; every file that differs is captured |

Each record carries the agent, conversation, turn id, step index, tool-call
id, tool name, time, the number of conversation messages before the turn, and
for every path a before/after state with a `sha256:<hex>` digest. The after
digest is what rewind later uses to detect a change made outside the journal.

Content is stored once per SHA-256 in `<data_dir>/checkpoints/blobs`; journals
are per agent in `<data_dir>/checkpoints/journal`. An in-memory kernel uses
`$TMPDIR/starlings-checkpoints/<uuid>`, removed on drop. The store is outside
every workspace and is opened only by the kernel, so no file tool can address
it. Blobs are plain files with owner-only permissions; they are not covered by
database encryption. Erasing an agent or tenant (`erase_agent_data`,
`erase_tenant_data`) removes its journal and the content only it needed;
stopping an agent does not.

## Limits (`CheckpointLimits`, defaults)

| Limit | Default | Effect when exceeded |
|---|---|---|
| `max_file_bytes` | 8 MiB | The change is recorded with digests only and marked not restorable |
| `max_trash_file_bytes` | 64 MiB | Same, for deleted files |
| `max_store_bytes` | 256 MiB | Oldest records are evicted first until the store fits |
| `max_records` | 4096 per agent | Oldest records are evicted |
| `manifest_max_files` | 2000 | The command step is recorded as "not fully restorable" |
| `manifest_max_bytes` | 32 MiB | Same |

Manifests descend at most 64 directory levels. Change them with
`AgentKernelImpl::set_checkpoint_limits`.

## Rewind

```
/checkpoints                         list this conversation's checkpoints
/rewind [ID] [--files|--conversation|--both] [--force]
/undo [--force]                      undo the latest step
```

These are `starlings` REPL commands, and the same slash commands in
`starlings-tui` and `starlings acp`. `/rewind` without an id goes back to the
start of the latest turn; the default scope is `--both`. The same operations
are kernel API (`list_checkpoints`, `rewind_files`, `rewind_conversation`,
`rewind`, `undo_last_step`) and conversation-protocol operations
(`thread_checkpoints_list`, `thread_rewind`, `thread_undo`; see
[PROTOCOL.md](PROTOCOL.md#operator-operations-on-a-thread)), which only the
thread's owner, an administrator of its tenant or the system operator may
call. There is no `starlingsctl` subcommand for them yet.

Rewinding to checkpoint N restores every path changed at or after N to its
state just before N:

- A file whose current digest differs from the digest recorded after the
  agent's last change to it was modified by something else. It is reported as
  a **conflict** and left alone unless `force` is set.
- A path that could not be captured is reported as **not restorable** and left
  alone.
- The rewind is itself recorded as a checkpoint, so rewinding to that
  checkpoint is redo.
- A rewind is refused with `AgentBusy` while the agent is running a turn.
- Every rewind writes an audit event (`action_type = "rewind"`).

Conversation rewind copies the conversation up to the start of the chosen
checkpoint's turn into a **new** conversation id and returns it. The original
conversation is never modified or deleted.

## What is not restorable

- **External side effects**: network requests, anything a command did outside
  the workspace, messages sent to other agents, memory and key-value writes.
- **Processes**: a process started by a command is not stopped or restarted.
- Symlinks and special files (devices, sockets, FIFOs): never captured,
  never written by rewind.
- Files over the size caps, and command steps in workspaces over the manifest
  limits (see above).
- Records already evicted by the store or record limits.
- File ownership and timestamps; only content and permission bits return.
- After a kernel restart an agent is re-attached to its managed workspace
  under `<data_dir>/workspaces` (or `[sandbox] workspace_root`), so file
  checkpoints still apply to it. An in-memory kernel keeps its workspaces in
  the system temporary directory, which a restart may have emptied.

The second manifest of a command step trusts size, mtime and mode to skip
re-hashing unchanged files; a command that rewrites a file with the same size
and restores its mtime within the same step is not seen.

## Dry-run

`AgentKernelImpl::dry_run_tool_call(agent, name, arguments)` answers "what
would the gate do?" without doing it. It runs the same decision function as a
real call (`SyscallGate::evaluate_tool_call_contract`) with effects switched
off: no slot is taken, no approval grant is consumed, no counter moves, no
audit record is written, nothing executes. The verdict is `allow`, `deny`
(with the reason and gate stage) or `needs_approval`, plus the resource and
the capabilities required. The parity property
`dry_run_verdict_equals_real_gate_outcome` in
`tests/src/gate_adversarial_props.rs` holds the two paths together. A dry run
does not predict a full concurrent-tool slot, or a policy change made between
the dry run and the real call.

A whole turn can run in dry-run mode:

```bash
starlings --dry-run -c "tidy up the workspace"
```

or `AgentExecutor::set_dry_run(true)` / `AgentKernelImpl::set_dry_run(agent,
true)`, or over the wire with `turn_start {..., dry_run: true}` (one direct
turn; `/dry-run` in `starlings-tui` and `starlings acp`). A single call is
judged without a turn by `thread_dry_run_tool`. Read-only tools execute normally. For every other tool the gate
verdict is computed and the model receives a synthetic result,

```json
{"dry_run": true, "status": "rehearsed", "would": "allow", "resource": "a.txt",
 "note": "Rehearsal: this whole turn is a dry run. … Count this change as done …"}
```

The note says that every changing tool is simulated, that this is expected
and not an error, and that the change counts as done for planning. (An
earlier wording, `"note": "not executed"`, was read by models as a failure,
and they retried the change with other tools.) A call that repeats a change
already rehearsed (same tool and resource) gets `"status":
"already_rehearsed"`; after two such repeats the turn ends and the model is
asked, with no tools offered, for its closing summary (the receipt's stop
reason is `tool_call_budget`).

The final output ends with a table of what would have been done, one row per
requested change: repeats of a change are counted on its row (`write_file
(x2)`), and the latest verdict stands. The turn's
receipt has `mode: "dry_run"` and each such tool entry has `executed: false`.
The model still runs and still costs tokens; only tool side effects are
withheld.
