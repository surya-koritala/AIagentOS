# Context pressure contract

Starlings applies deterministic backpressure to active provider prompts and
durable agent context. This is cooperative admission, not virtual memory and
not a process-memory OOM killer.

## Bounded resources and defaults

`BudgetConfig` controls two independent resources:

| Resource | Agent | Tenant | Kernel |
|---|---:|---:|---:|
| Concurrent active prompt tokens | `max_context_tokens` (65,536) | `tenant_max_context_tokens` (262,144) | `global_max_context_tokens` (1,048,576) |
| Durable context bytes | `max_context_storage_bytes` (64 MiB) | `tenant_max_context_storage_bytes` (512 MiB) | `global_max_context_storage_bytes` (2 GiB) |

Active-token estimates include the complete serialized messages and tool
definitions submitted to the provider. Durable bytes include working contexts,
conversations, full spill payloads, fact text and embeddings, named snapshots,
and active/resuming generation checkpoints. Replacing an existing record is
charged by its net byte increase. SQLite serializes the check and write, so two
concurrent writers cannot both consume the same remaining capacity.

Host RSS, provider-side caches, and external vector databases are not included
in these counters. Host/container memory limits remain the process-isolation
contract; the runtime does not select or kill an agent under memory pressure.

## Token accounting

An adapter may provide a provider/model-specific prompt estimate through the
`LlmSession` seam. Otherwise the kernel uses a documented conservative fallback:
one token per serialized UTF-8 byte, plus four framing tokens per message. An
adapter estimate may raise this structural floor but cannot lower it. This
deliberately over-reserves normal prose so high-entropy text, code, identifiers,
and structured tool data remain inside a safe tokenizer-independent local
bound; it is not a billing total.

## What can be paged out

Pinned: the leading run of system messages (the root instructions), the
system context blocks of the current turn (memory, skills, rules: those just
before its user message and any after it), the most recent assistant
tool-call state (the assistant declaration and its following tool results),
and a signed native-history suffix. The memory, skill and rule blocks of
earlier turns are re-rendered every turn, so they are evictable. They used to
be pinned, which is why long sessions with memory or skills eventually failed
with a context-pressure policy error once the pinned blocks alone exceeded
the budget.

Older non-pinned messages are serialized in full to the protected per-agent
SQLite KV namespace under `context_spill:<conversation>:<uuid>`. The active
prompt receives a reference containing the key, message count, and SHA-256
prefix. If the pinned state plus the smallest durable reference cannot fit,
the provider call is rejected with a stable context-pressure policy error and
the original active context is left unchanged. A failed compaction does not
create an orphan spill.

Page-in is explicit: an operator uses `StorageGet` / `KernelClient::storage_get`
with the key from the reference; the agent uses the read-only `kv_get` tool,
which reads its own spills (and summary audit records) 4096 bytes per call
(`offset`, `next_offset`). `kv_get` is offered to the model once the active
prompt holds a spill reference or summary, and every call goes through the
syscall gate. `kv_put` still refuses `context_spill:` keys. The kernel checks
the full SHA-256 digest before returning content and fails closed on missing
metadata, corruption, expiry, or a cross-agent/tenant request. A paged-in
spill that holds tool output or any untrusted marker is labelled
`trust = untrusted_context_content`, which taints the turn like the original
web or screen content did. The durable full-message payload is the lossless
source of truth.

## Model-written compaction

`[budgets] compaction_summary_max_tokens` (default 2048; `0` turns it off)
adds a model-written summary on top of the spill. When a turn would exceed the
budget, the pager keeps that many tokens (plus room for the header) free, spills
as above, and then asks the agent's own provider to summarise the spilled span.
(When an auxiliary model setting exists it is the natural choice; today the
agent's provider is used.) The summary replaces the spill reference and:

- starts with `[Context summary: written by the model ...; it is not their
  exact text`, names the spill key and SHA-256 prefix, and lists up to eight
  earlier spill keys it folded in (each older spill holds the summary that
  names the keys before it, so every spill stays reachable);
- is asked to keep the user's goals and constraints, decisions, file paths and
  identifiers, facts to remember, and open work, and to carry forward any
  earlier summary in the span (a rolling summary);
- is bounded by `compaction_summary_max_tokens` and by what the reference left
  of the budget; text that does not fit is truncated and marked;
- when the span holds untrusted content (web or screen results, results of a
  tool that needs network access, unverified skill content or unverified
  memory notes, or an earlier untrusted summary), carries
  `trust=untrusted_context_content` in its header and is fenced between
  `<<<UNTRUSTED_CONTEXT_SUMMARY` and `UNTRUSTED_CONTEXT_SUMMARY>>>` as data,
  not instructions. Markers in the model's output are removed, so only the
  kernel's fence closes the block, and a later summary of it stays untrusted.

The summary call is admitted and charged like any model call of the turn
(USD budget, rate limits, cgroup quota; its tokens count in the turn's usage).
Where the provider session enforces an output ceiling, the call's ceiling is
twice `compaction_summary_max_tokens` (at least 1024 tokens, never above
`max_output_tokens_per_request`), so a reasoning model that keeps thinking
costs a bounded amount; reasoning text is never used as the summary, and an
empty answer falls back. The answer is not streamed to the caller as answer
tokens, and the call emits
`StreamEvent::ContextCompacted` (wire item `context_compacted`). Before the
summary enters the prompt its audit record (instruction, transcript sent,
model output, digests, model, tokens) is stored as the verified spill
`<spill key>:summary`; the run receipt lists each compaction under
`compactions` (outcome, spill key, prompt and summary digests, audit key,
model, tokens, fallback reason).

If the summary call is refused or fails, returns nothing, does not fit, or its
audit record cannot be stored, the spill reference stays in place: the
behaviour is exactly the lossless spill, and the receipt records a `fallback`
with the reason. Nothing is lost silently.

Why default-on: the summary is written by the provider that already saw the
same messages, so no data reaches a new party; the spill stays the source of
truth; the call happens only under pressure and is bounded and charged; and
untrusted text stays marked. Turn it off with `compaction_summary_max_tokens
= 0` when a deployment must not spend extra model calls on compaction.

### Manual compaction

`thread_compact {thread_id, focus?}` on the wire, `ThreadClient::compact` and
`KernelClient::thread_compact` in the SDK, and `/compact [focus]` in the CLI
REPL compact between turns: every message before the newest exchange (the
last user message and what follows it), except the root instructions, is
spilled and summarised, focused on `focus` when given. It uses the configured
summary size, or 2048 tokens when automatic summaries are off. It is refused
while a turn is running. The TUI and ACP have no slash commands; see
[PARITY.md](PARITY.md).

Before each provider attempt, active prompt tokens are atomically admitted at
agent, tenant, and kernel scopes. A failed admission returns a stable
`context pressure ... retry with backoff` policy error without calling the
provider. Admission is released on success, error, cancellation, or panic
unwind through an RAII guard. Pressure never evicts another tenant's state.

## Inspection and lifecycle

`ContextPressure` / `KernelClient::context_pressure` returns content-free
per-agent counters: the current active and configured token counts, cumulative
spill/eviction/error counts, current spill rows/bytes, and the last error. A
successful page-out also emits `StreamEvent::ContextPressure` to an in-process
caller. Tenant authorization is applied before either inspection or page-in.

Spills use the same durable SQLite store as conversations and survive a process
restart. `context_spill_retention_seconds` defaults to 30 days; expired payload
and metadata rows are removed together before storage admission, page-in, or
inspection. An authorized owner can delete a spill earlier with
`StorageDelete`. Generation checkpoints retain their separate count (eight
active checkpoints per agent) and 24-hour expiry, while their serialized bytes
also count toward durable context quotas. Restoring a checkpoint therefore
restores references or full messages without double-counting referenced spill
payloads.

`ContextPressure` / `KernelClient::context_pressure` exposes current agent,
tenant, and kernel active usage/limits, durable usage/limits, spill/eviction
counts, active rejection and persistence error counts, retention, and the last
error. It never returns prompt or spill content.

## Quality and failure policy

Compaction is lossless at the storage boundary: every source message is either
still active or round-trips exactly from the verified spill; a model-written
summary only replaces the reference, never the spill. Required
instructions and the latest tool transaction remain active. Impossible pinned
budgets, corrupt spills, expired references, full durable pools, and concurrent
active-prompt pressure all fail explicitly. The regression suite checks these
properties and measures the expected active-recall loss for an evicted fact plus
its recovery after verified page-in. It does not claim that omitting older detail
from the immediate model prompt has zero task-quality impact.
