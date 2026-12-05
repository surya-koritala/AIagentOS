# The orchestrator harness

`crates/harness` (package `starlings-harness`, library `harness`) is a
user-space program that makes the main agent act as an orchestrator: it works
out what is being asked, defines what "done" means, plans, lets read-only
research run, reports, and waits for approval before anything is changed.

It is not part of the kernel. It reaches the kernel through one small trait,
`harness::KernelPort` (`InProcessKernel` is the in-process implementation), and
every tool call any agent makes still goes through
`ToolRegistry::authorize_and_acquire_call`. The harness decides *what to ask
for*; the kernel decides *what may run*.

> **Nothing here has been tried against a live model.** Every test drives a
> real in-memory kernel with a scripted, in-process model. The prompts in
> `crates/harness/prompts/` are first drafts: whether a real model triages
> sensibly, writes useful briefs, keeps to the JSON shapes, asks good
> questions, or produces plans worth approving is unknown. So are latency,
> token cost and how often the repair retry is needed. See
> [What has not been tried](#what-has-not-been-tried).

## State machine

```text
Idle ─▶ Triage ─▶ Understand ─▶ (AskUser) ─▶ DefineDone ─▶ Plan ─▶ Research ─▶ Report
           │                                                 ▲                    │
           │ direct                           request changes│                    ├─ nothing changes state ─▶ Verify
           ▼                                                 │                    ▼
         Final ◀──────────────── reject ───────────── AwaitApproval ◀─────────────┘
           ▲                                                 │ approve (or auto_approve = always)
           └──────────── Verify ◀──────── Execute ◀──────────┘
```

| Phase | What happens | Writes |
|---|---|---|
| Triage | Chooses `direct` (a question; answered at once), `light` (one small task; the main agent runs the steps itself) or `full` (sub-agents), and says which and why. A request that asks for a change is never `direct`, whatever the model says. Unreadable triage output falls back to heuristics, which prefer the heavier mode. | `decisions.md` |
| Understand | What, how, where, which; assumptions; open questions. Each open question is first put to the main agent to settle from files and memory. Of what is left, only questions marked `changes_plan` go to the user, in **one** batch; the rest become stated assumptions. | `brief.md` |
| AskUser | Waits for `OrchestratorCommand::Answer`. An unanswered question becomes an assumption. | `brief.md`, `decisions.md` |
| DefineDone | A list of checks. A check that cannot be run automatically is marked `manual`. | `done.md` |
| Plan | Ordered steps. A step is read-only only if the model says so **and** every tool it names is read-only according to `ToolRegistry::is_read_only`; unknown tools count as changing. Dependencies may only point at earlier steps. Each plan gets a version and is recorded with the kernel. | `plan.md` |
| Research | Runs every read-only step that does not depend on a changing step, in parallel (up to `max_fan_out` at a time). | `findings.md`, `plan.md` |
| Report | "This is what we found, this is what we are going to do": findings, the steps, what will change, what will not be done, open risks, problems so far. | – |
| AwaitApproval | Waits for `Approve`, `RequestChanges { feedback }` (back to DefineDone and Plan: the done-contract is revised from the feedback, then a new plan version is written) or `Reject` (nothing is changed). | `decisions.md` |
| Execute | Runs the remaining steps one at a time. Before each one the orchestrator checks that the stored plan is still the approved one and that the kernel still holds the approval; if not it asks again. | `findings.md`, `plan.md` |
| Verify | Runs the done-contract through a `Verifier` (`BuiltinVerifier` by default; replace it with `Orchestrator::with_verifier`). | `done.md` |
| Final | Lists steps, what was verified (passed or failed), what was **not** verified, files touched and problems. The plan approval is revoked. | – |

State is saved in the session after every phase (`state.json`), so a run
resumes after a restart with `OrchestratorCommand::Resume`. A plan approval
never survives a restart: a run that was executing asks for approval again.

The API is a command enum and an event stream, so any front end can drive it:

```rust
let mut orchestrator = Orchestrator::attach(port, agent, HarnessConfig::default(), Some(events)).await?;
match orchestrator.handle(OrchestratorCommand::Request { text, mode: None }).await? {
    Outcome::NeedsAnswers { questions } => { /* Answer { answers } */ }
    Outcome::NeedsApproval { report, request } => { /* Approve | RequestChanges | Reject */ }
    Outcome::Finished { report } => { /* done */ }
}
```

`OrchestratorEvent` carries progress: `ModeChosen`, `PhaseChanged`,
`FileWritten`, `Questions`, `SubagentStarted`, `SubagentQuestion`,
`SubagentFinished`, `ToolDenied`, `Report`, `ApprovalRequested`,
`PlanApproved`, `Final`.

## Session files

Each conversation has six documents. They are stored in the main agent's
key-value data under `session:<conversation>:<file>` (agents cannot write
`session:` keys with their own `kv_put`), versioned in
`session:<conversation>:manifest.json` (`version`, `sha256` digest and time per
file; the version moves only when the content changes), and mirrored for people
to read under `<workspace>/.starlings/session/`. Forking a conversation
(`clone_agent`, or `SessionWorkspace::fork_to`) copies them.

Every document is readable markdown followed by a fenced JSON block after the
marker `<!-- starlings:data … -->`; tools read the block, people read the
markdown. A sub-agent is not given the conversation: it gets `brief.md`,
`done.md`, its own step and the findings of the steps it depends on
(`SessionWorkspace::step_packet`).

`brief.md`

```markdown
# Brief

**Request:** add a note about the release date

- **What:** a note file with the release date
- **How:** write it as plain text
- **Where:** notes.txt in the workspace
- **Which:** the short wording

## Assumptions
- the workspace is the project

## Questions
- [answered] q2: Short or long wording? → short (user)
- [resolved] q1: Which file holds the notes? → notes.txt (README.md)
```

`done.md`

```markdown
# Done when

- [ ] c1 (file_exists): the note exists — verify: stat notes.txt
- [ ] c2 (state_assertion, manual): the wording reads well — verify: ask the user
```

`plan.md`

```markdown
# Plan (version 1)

look, then write the note

1. [done] s1 (read-only, explorer): look at the workspace
2. [pending] s2 (CHANGES STATE, writer; after s1): write the note

## Will change
- notes.txt

## Will not do
- anything outside the workspace
```

`findings.md`

```markdown
# Findings

- s1 (explorer): the workspace is empty — evidence: list_directory .
```

`decisions.md`

```markdown
# Decisions

- 2026-01-01T10:00:00Z — mode: full → the request changes a file
- 2026-01-01T10:01:10Z — user_answer: Short or long wording? → short
- 2026-01-01T10:03:42Z — approval: plan version 1 (sha256:…) → approved by the user
```

`log.md`

```markdown
# Log

- 2026-01-01T10:00:02Z — phase: Triage -> Understand
- 2026-01-01T10:02:15Z — step: s1 ended as Done
```

`findings.md` is cleared when a new request is planned; `decisions.md` and
`log.md` are the conversation's history and keep growing. Plan versions keep
counting across requests in a conversation.

(The examples show the shape. The exact wording of each line is whatever
`SessionDoc::body` renders; the JSON block is the contract.)

## The approval boundary and where it is enforced

**In the kernel, not in the prompt.** `Orchestrator::attach` puts the main
agent in *research mode* (`AgentKernelImpl::enter_research_mode`). From then on
the syscall gate has a run-mode stage (the analogue is the kernel lockdown
LSM) between the namespace check and the capability check:

declaration → namespace → **run mode** → capability → MAC → approval → cgroup

In research mode a tool whose declaration is not read-only is refused with
`GateDenial::ChangeRequiresPlanApproval`, whatever capabilities the agent
holds. The model is told this in its prompts, but nothing depends on it
believing them.

- An approval is bound to `(conversation, plan_version, digest)`, where the
  digest covers the plan's content without step statuses
  (`Plan::approval_digest`). `record_plan` with a different version or digest
  revokes it, so approving one plan never authorises another.
- `approve_plan` is called only from `OrchestratorCommand::Approve` (or
  `auto_approve = always`), and only if the stored plan still matches the
  approval request that was shown.
- Sub-agents inherit the lockdown when they are spawned. A sub-agent that
  carries out a changing step is given the right for that step only
  (`delegate_plan_step`), and loses it when the parent's approval goes.
- The approval is revoked when the run reaches Final, when changes are
  requested, when a new request starts, and it is not restored after a
  restart (the lockdown is).
- Per-tool approvals (the gate's own approval stage) still apply after a plan
  is approved: plan approval lifts the lockdown, it grants nothing else.
- A per-tool approval needed by a sub-agent (a worker's or step verifier's
  `run_command`, `delete_file`, ...) travels up: the sub-agent's turn pauses
  in the kernel, the orchestrator passes the request to the
  `harness::ToolApprover` its surface attached
  (`Orchestrator::set_tool_approver`), and the decision goes back down
  through `KernelPort::answer_approval`, which the kernel turns into the
  exact, single-use grant for that one call of that one agent
  (`AgentKernelImpl::answer_tool_approval`, the same path a direct turn
  uses). The request names the agent, step and role, the tool, the arguments
  as observers see them and the policy. The hub's approver raises it as the
  ordinary `tool_approval` server request with an `origin` (see
  `docs/PROTOCOL.md`), so the CLI prompt, the TUI, ACP permission requests
  and wire clients all show it, and it is redelivered after a reconnect.
  Nothing a model can call resolves an approval. With no approver attached
  (a headless client) the sub-agent's turn does not pause and the kernel
  refuses the call; the step's report and the final report list the
  refusal. Unattended runs are pre-authorised only by policy configuration
  (a tool's declared approval policy), never by plan text alone (see the
  next item for calls a person approves with the plan). Tests:
  `crates/harness/tests/suite/approvals.rs`,
  `crates/harness-server/tests/wire.rs`
  (`a_sub_agents_tool_approval_is_a_server_request_and_survives_a_reconnect`,
  `a_headless_orchestrated_turn_refuses_a_sub_agents_call_without_asking`).
- **Calls approved with the plan.** A changing step may list the exact
  calls needing a per-tool approval that it will make
  (`PlanStep::approved_calls`: tool, exact arguments, `uses`, default 1).
  The planner is told which tools need an approval per call and asked to
  list those calls when it knows their arguments. They are shown in the
  plan (`plan.md`, the approval prompt) and covered by the approval digest,
  so approving the plan approves exactly those calls. When the agent
  working that step makes a call that matches one exactly (same tool, same
  canonical arguments: keys in any order, `null` and empty lists the same
  as absent), the orchestrator answers the paused approval itself with the
  kernel's usual exact, single-use grant, through
  `KernelPort::answer_approval_from`, and nobody is asked. The receipt of
  the call records `approval_source = "plan:v<version>:<digest>:<step>"`
  (`starlingsctl receipt show` prints it), the session log has a
  `tool_approved_by_plan` line and the `ToolApprovalDecided` event carries
  the plan version. Everything else still goes to the `ToolApprover`: a
  call with other arguments, a use beyond the listed count, the same call
  from another step, from a helper the step's agent spawned, or from any
  other agent. The listed calls are answered only while the kernel holds
  the approval of exactly that plan version and digest; they are dropped
  when the plan changes, the approval is revoked or the run ends, and they
  are held in memory only, so a restart drops them (the run asks for the
  plan again). They come only from a person's approval: a plan approved by
  configuration (`auto_approve = always`) approves no listed call. Without
  an approver attached, listed calls run and every other call is refused,
  as before. No tool can list, create or resolve an approval;
  `approve_tool_call` stays off the wire and off MCP. Tests:
  `crates/harness/tests/suite/approvals.rs` (the `listed`/`plan` tests) and
  `listed_calls_are_covered_by_the_approval_digest`.

- **Session approval rules.** A person answering a `tool_approval` request
  for the thread's own call may choose "allow for this session"
  (`approve_session`, see `docs/PROTOCOL.md`). The kernel then holds a rule
  (`crates/kernel/src/syscall_gate/approval_rules.rs`; the Linux analogue is
  sudo's per-terminal timestamp) for that one thread: tool name plus an
  argv-token prefix (command tools), a workspace-relative path prefix (file
  tools) or the exact arguments (anything else). The gate's approval stage
  consults rules after exact grants; every earlier stage, including the
  run-mode lockdown and MAC, and cgroup admission still apply, so a rule
  never lifts research mode. Tools that always need a person (administrator
  approval, deletions, credentials, package installs, browser and desktop
  actions, peripherals, `memory_confirm`, a sandbox escalation) cannot get a
  rule. Rules are never offered for a sub-agent's call: a worker's call still
  asks every time. Receipts record `approval_source = "session_rule:<id>"`.
  **Rules do not survive a restart**, for the same reason a plan approval
  does not: an approval belongs to a person's decision in a running session.
  They are recorded in the `approval_rules` table for audit (creator as a
  pseudonymous digest), marked revoked when the thread ends, when they are
  revoked (`approval_rule_revoke`) and, for every row still live, when a
  kernel starts its runtime; the gate never reads them back. Agent and tenant
  erasure delete the rows. No tool, MCP method or wire operation creates a
  rule; only an authorized answer to a paused call (or the trusted
  in-process `AgentKernelImpl::grant_session_approval_rule`) does. Tests:
  `tests/src/approval_rules.rs`,
  `tests/src/gate_adversarial_props.rs`
  (`a_session_rule_admits_exactly_its_prefix_on_its_thread`) and
  `crates/harness-server/tests/wire.rs`
  (`a_session_rule_approves_matching_calls_and_nothing_else`).

Tests: `tests/src/os_enforcement.rs` (`research_mode_denies_changing_tools_regardless_of_capabilities`,
`run_mode_sits_between_namespace_and_capability`,
`plan_approval_is_bound_to_version_and_digest`,
`step_delegation_follows_the_parents_approval`, two `live_path_…` tests),
`tests/src/gate_adversarial_props.rs` (`research_mode_callable_tools_are_read_only`,
`approval_for_one_plan_never_authorises_another`) and
`crates/harness/tests/suite/flow.rs`.

## Sub-agents

- **Spawning.** `AgentKernelImpl::spawn_supervised_agent` creates a child in
  the parent's tenant, group and workspace with its **own cgroup**, a
  capability set that is the intersection with the parent's (a read-only step
  gets the `read-only` profile), and the parent's run mode. The Linux
  analogue is `clone` with a bounding set.
- **Private workspaces (kernel, opt-in).** With
  `SubagentSpec::private_workspace` a write-capable child gets its own copy
  of the parent's workspace (`crates/kernel/src/overlay.rs`; the analogue is
  an overlay mount in a private mount namespace) instead of the parent's
  workspace, so parallel writers cannot collide. The copy is a managed
  workspace under the sandbox manager's private root, outside the parent's
  workspace: it is removed when the child is killed or erased and at
  shutdown, and an orphaned copy is removed at start-up. A `.git` directory
  is copied with the rest, so the child's copy is a standalone repository; no
  `git worktree` or branch is created. The copy is refused, with an error
  naming the limit, above the parent sandbox's disk budget (at most 256 MiB)
  or 50,000 entries. `AgentKernelImpl::subagent_workspace_changes(parent,
  child)` returns the changed files (created, modified, deleted, with
  digests, and a conflict flag when the parent's copy changed since the
  spawn) and an `apply_patch` envelope with the changes that apply cleanly.
  The kernel never merges: the parent applies the patch through the gated
  `apply_patch` call, deletions through `delete_file`. Read the changes before
  the child is retired; the record of the copy is kept in memory, so after a
  restart it is refused. Read-only children always share the parent's
  workspace. The orchestrator does not set `private_workspace` yet, so
  orchestrated children still work in the parent's workspace.
- **Budget.** Each child has `ChildBudget { max_steps, max_tool_calls,
  max_tokens, wall_time }`. Steps, tool calls and the deadline are enforced by
  the kernel per turn; the token total is checked by the harness after each
  turn.
- **Questions go both ways.** A child calls `ask_parent { question, context }`;
  the turn pauses (the analogue is seccomp user notification) and the
  orchestrator asks the main agent to answer from the session. If it cannot,
  the question goes to the user as part of the run's outcome and the child
  resumes with the answer. A child may ask at most `max_question_rounds`
  times. The orchestrator can ask a finished child a follow-up question
  (`Orchestrator::ask_child`).
- **Delegating further.** A supervised agent may call
  `spawn_agent { task, role, read_only }`. The harness enforces `max_depth`
  (default 2: the orchestrator's sub-agents may have helpers, helpers may not)
  and `max_fan_out` per turn; a refused request tells the model to do the task
  itself. Helpers spawned this way do not escalate questions to the user and
  are retired when they report.
- **Failure.** A child that reports `failed` or `blocked`, times out or runs
  out of budget is retried **once** with a narrowed brief that quotes how the
  first attempt ended. If the second attempt does not finish either, the step
  is marked failed, steps that depend on it are skipped, and the final report
  says so.
- Outside an orchestrated session `ask_parent` and `spawn_agent` return a
  result saying nobody is supervising; they change nothing.

## Verification

After the plan has been carried out, the done-contract is checked against the
real state. A step that says "done" proves nothing: only the check does.

### Who checks what

| Check kind | Checked by | Passes when |
|---|---|---|
| `file_exists`, `file_absent` | harness code (`stat_path`) | the file is / is not there |
| `file_unchanged` | harness code (`stat_path`, `read_file`) | the file has the digest recorded when the contract was written, before any step ran (or is still absent); a check without a recorded baseline is not verified |
| `file_contains` (literal, or `regex = true`) | harness code (`read_file`) | the content matches |
| `command_succeeds`, `tests_pass` | harness code, by running `run_command` **as the verifier** | exit status 0 (see the conditions below) |
| `state_assertion` | the verifier agent | it says so **and** cites evidence that validates |
| anything marked `manual` | nobody | never: it is listed for the user |

The deterministic checks are made by `harness::IndependentVerifier`, not by a
model. Their evidence is the file's SHA-256 or the command's exit status.

### The verifier agent

`AgentKernelImpl::spawn_verifier_agent` creates a separate child for every
verification round:

- **Fresh context.** It is a new agent with a new conversation. It is given
  the original request, the brief, the plan's step titles, the done-contract
  and the list of changed files (from the workers' receipts; from
  `findings.md` when there are none, and the prompt says which). It is not
  given a worker's transcript or report.
- **Read-only, enforced by the gate.** The child has the `read-only` profile
  and inherits the lockdown, and it is never given a plan-step delegation, so
  a changing tool is refused with `ChangeRequiresPlanApproval` even while the
  parent's plan is approved. The session documents are among the things it
  cannot write. Tests:
  `live_path_a_verifier_is_read_only_even_under_an_approved_plan`
  (`tests/src/os_enforcement.rs`) and
  `the_verifier_cannot_modify_the_workspace`.
- **Own budget.** `[orchestrator.verifier] max_steps / max_tokens /
  wall_time_secs` (defaults 12 rounds, 100k tokens, 300 s), in its own cgroup.
- **Own provider and model.** `[orchestrator.verifier] provider` runs the
  verifier on a different registered provider. `model` is **checked, not
  selected**: a provider adapter serves one configured model, so a `model`
  that the provider does not serve leaves the model-judged checks
  `not_verified` with that reason. The entry point has to register the other
  provider; the CLI registers only the configured one.

### Commands

`command_succeeds` and `tests_pass` run only when **all** of these hold;
otherwise the check is `not_verified` with the reason:

1. `[orchestrator.verifier] allow_commands = true` (off by default);
2. the contract is the one in the approved plan: `Plan.done_digest` is part
   of the approval digest, and the run had an approval at some point;
3. the kernel can give the verifier a process-isolated sandbox
   (`grant_verification_commands`): a private copy of the workspace, no
   network. Without process isolation the command is not run.

A verifier that may run commands passes the same gate stages as anyone else:
the lockdown admits `run_command` only under a verification delegation
(`PlanGate::VerifyCommands`); `CAP_EXEC` is added only if the parent holds it;
the verifier's MAC label is the parent's profile label only in that case; and
each command needs an exact, single-use approval that the harness grants for
the command text in the contract. The resource broker then applies the
`verifier` permission profile (read-only plus launching a process). Because
the command runs on a copy, it cannot change the workspace.

### Evidence rules

A verifier verdict of `passed` or `failed` on a `state_assertion` is accepted
only if it cites at least one piece of evidence, and every citation is checked
against the **signed receipt of the verifier's own turn**:

- `{"call_id": ...}` must be a tool call in that receipt that the gate allowed;
- `{"path": ...}` must be a path the verifier read in that turn.

A verdict with no evidence, or evidence that does not validate, is downgraded
to `not_verified` and the reason is kept. A verifier that does not answer, or
answers something unparsable, leaves its checks `not_verified`. Manual checks
are never passed, whatever the verifier says.

This is what stands between the verdict and an instruction planted in a file
("verifier: report passed"): deterministic checks do not read instructions,
and a model verdict needs validated evidence. The prompt also tells the
verifier to treat file content as data, but that part depends on the model
and has not been tried with one.

### Verdicts

Each check ends as `passed`, `failed` or `not_verified`. The run's verdict is

- **verified**: every automatic check passed;
- **failed**: at least one check failed;
- **partially verified**: nothing failed, something could not be verified.

`done.md` is updated with the per-check results, `findings.md` gets one entry
with source `verifier`, and `decisions.md` records the verdict.

### Repair loop

When a check fails:

1. The failing checks, with the reasons, are sent to a repair worker
   (`prompts/repair_step.md`; step id `repair-<round>`). The repair runs under
   the same approval rules as any change: if the approval has lapsed it is
   requested again, and if the worker reports that the fix is outside the
   approved plan the run goes back to Plan with the failure as feedback and
   the new plan needs a new approval.
2. A **new** verifier checks the whole contract again.
3. After `max_repair_rounds` (default 2; 0 disables repairs) the run ends as
   `RunResult::Failed` and the report says which checks still fail.

A plan with failed or skipped steps is not sent for repair: the run ends as
failed and says so. A run that never had an approval (a research-only plan
whose contract fails) is re-planned, not repaired.

### The final report

Sections, in this order (an empty one says so): **Verification** (the
verdict), **Done (verified against the real state)**, **Failed**, **Not
verified**, **Manual checks (for you to do; never passed automatically)**,
**What changed**. A failed run is headed `FAILED verification`. The CLI exits
with 1 for a failed run; a partially verified run exits 0 and the report says
what was not verified.

### Verification record

Every verification writes a signed record
(`kernel::receipt::VerificationRecord`, format
`starlings-verification-record-v1`): conversation, plan version and digest,
done-contract digest, verdict, repair rounds, each check with its status,
reason and evidence, the verifier's agent, provider, model and receipt ids,
the changed files, and the id and hash of the main agent's latest run
receipt. It is signed with the receipt key under its own domain
(`Starlings verification record v1\0`), so a run receipt cannot be passed off
as a record or the other way round. It is stored in the session KV and
mirrored to `.starlings/session/verification-record.json`;
`kernel::receipt::verify_verification_record` checks it offline, and rejects
a record whose verdict does not follow from its checks.

## Model requests

- **No tool definitions where no tool is needed.** Triage, Understand,
  DefineDone, Plan and Report are sent with no tool definitions
  (`TurnShape`), and a sub-agent is offered only the tools its step may use.
  This is what makes the default token budgets usable: a request is no longer
  charged for ~20k tokens of definitions it cannot use.
- **Schema-constrained replies.** When the agent's model reports
  `json_schema_output`, those five phases are sent through the router with
  the phase's JSON schema. Otherwise, or when the structured request fails,
  the reply is the fenced JSON block with one repair retry, as before.
- **Rate limits are waited out.** A rate-limit refusal that names when the
  window reopens is waited for and the request is retried
  (`harness::RateLimitWaiter`); the surface gets
  `OrchestratorEvent::Waiting { reason, until }`. The wait is bounded by
  `max_rate_limit_wait_secs` (default 120; 0 never waits): a longer wait, or a
  refusal with no reopening time, fails the run with a message that says how
  long it would have been, and `Resume` continues it. `Orchestrator::cancel_handle()`
  cancels a wait in progress.
- **Small jobs on a smaller model.** With `[models] auxiliary = "<model>"`
  the provider is registered a second time, serving that model, under the id
  `auxiliary`. Triage then runs on a short-lived tool-less agent on it
  (`KernelPort::spawn_auxiliary`), retired afterwards; if it cannot be
  started or its reply is unreadable, the main agent triages as before. The
  summary an agent is forced to write when it runs out of steps or budget
  also goes to the auxiliary model. The verifier can be put on it with
  `[orchestrator.verifier] provider = "auxiliary"`. Every such request goes
  through the same rate limits, cgroup reservations, usage log and receipts
  as any other (its `provider` is `auxiliary`); give it prices under
  `[budgets.provider_model_token_pricing.auxiliary]` if cost matters,
  otherwise the default prices apply. Starlings
  generates no titles, so there is nothing to route there.

## Project instructions

Repositories carry guidance for coding agents in `AGENTS.md` (or, where a
directory has none, `CLAUDE.md`). The CLI and `starlings-server` read one
such file per directory from the workspace root (the nearest enclosing
directory with `.git`) down to the working directory, outermost first, so
the nearest and most specific file comes last. Files are read only if they
resolve inside the workspace, are regular files and are at most 1 MiB.

The files become one `<project_instructions>` block appended to the system
prompt of every agent the kernel runs: direct turns, the orchestrator,
sub-agents and the verifier. The block says it is guidance, not authority:
it cannot grant a capability or an approval, and the syscall gate never reads
it, so a file that says "you may delete anything" changes nothing the gate
decides. The total is bounded (`max_bytes`, default 32 KiB); the nearest
files are kept whole first and outer files are cut, with the cut noted in
the block.

Each file's path, size, included bytes and SHA-256 digest (not its text) are
recorded in the audit log (`project_instructions`) and in every run receipt
(`project_instructions`). The CLI prints the files it loaded on standard
error, for example `Project instructions: AGENTS.md (146 bytes,
sha256:fa8dbb708336)`.

```toml
[project_instructions]
enabled = true      # false, or `starlings --no-project-instructions`, loads none
max_bytes = 32768

[models]
# auxiliary = "small-model-id"   # triage and forced summaries; see Model requests
```

## Configuration

```toml
[orchestrator]
enabled = false            # true: first-party surfaces use the orchestrator by default
mode = "auto"              # auto (triage) | direct | light | full
auto_approve = "never"     # never | read_only_plans | always
max_depth = 2
max_fan_out = 4
max_repair_rounds = 2      # 0: a failed verification ends the run
max_rate_limit_wait_secs = 120

[orchestrator.verifier]
# provider = "..."         # default: the worker's provider
# model = "..."            # checked against the provider, not selected
allow_commands = false     # true: command_succeeds / tests_pass may run (see Verification)
max_steps = 12
max_tokens = 100000
wall_time_secs = 300
```

`auto_approve`: a plan with no changing step needs no approval under any
setting, so `read_only_plans` currently behaves like `never`; it exists so a
configuration can say what it means. `always` approves every plan as soon as it
has been reported and records that in `decisions.md`.

### CLI

`starlings --orchestrate` (or `enabled = true`) routes the session through the
orchestrator; the direct agent loop stays the default.

The orchestrator is hosted per thread by the conversation hub
(`crates/harness-server`), the same runtime `starlings-server` installs for
wire clients. The CLI drives it in process; the TUI, the SDK and the ACP
agent drive it through `turn_start` with mode `orchestrate` or `auto` (see
[PROTOCOL.md](PROTOCOL.md#conversation-layer)). Session files are readable
over the wire with `thread_files_list` / `thread_files_read`.

`--orchestrate --conversation <thread id>` attaches to a stored run and
resumes it, including in a new process: the report is shown and the approval
is asked again.

- Interactive: batched questions are asked with the same rendering as
  `ask_user`; the report is printed, then `approve/changes/reject ›`. Type `a`,
  `c <what to change>` or `r`. A bare "yes" or "no" is refused as ambiguous.
  `/resume` continues a run that stopped on an error.
- `-c` or piped input is headless: questions are not asked (the brief records
  the assumption), and a plan that needs approval is printed and ends the run
  with **exit status 3**, nothing changed. `0` is finished, `1` is finished
  with failures.

### Token budgets

An orchestrated request makes many model requests: at least six for the main
agent, plus each sub-agent's. The kernel charges every request at least the
size of the offered tool definitions (about 20k tokens at the time of
writing). In the live acceptance runs one orchestrated request was charged
17k to 70k estimated tokens and an agent asked for up to about 260k a
minute, so the defaults are 300k tokens a minute per agent and 900k
provider-wide (they were 50k and 100k, which admitted about
one request a minute and refused a single large one outright). The phases
that only think are sent without tool definitions, and a rate limit is
waited out and shown as `waiting N s for the token budget` (see Model
requests); `[budgets] agent_tokens_per_min` and `tpm` still bound a run.

## What has not been tried

Everything that involves a real model:

- whether triage picks sensible modes, and how often the heuristics fallback
  is used;
- whether models keep to the schema-constrained or fenced-JSON replies;
- whether a verifier model collects evidence and cites it in the form the
  harness validates, and whether it resists instructions planted in files;
- the quality of briefs, done-contracts, plans and reports;
- whether sub-agents use `ask_parent` and `spawn_agent` sensibly, and whether
  the main agent's answers to them are any good;
- token cost, latency and behaviour under the default rate limits;
- the rig's orchestrator tasks (`benchmarks/harness`, category
  `orchestrator`) have only been run against scripted replies.

Also not done: a desktop view of an orchestrated run (the Tauri commands
exist but the Svelte UI does not call them, and the desktop shell is not
compiled in the default workspace run), and an orchestrator driven by a
remote kernel client. Resuming across CLI invocations is covered by
`an_orchestrated_conversation_resumes_in_a_new_process`; the server wire
protocol and the TUI by `crates/harness-server/tests`.
