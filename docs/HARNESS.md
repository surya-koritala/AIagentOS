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
| AwaitApproval | Waits for `Approve`, `RequestChanges { feedback }` (back to Plan, new plan version) or `Reject` (nothing is changed). | `decisions.md` |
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

## Configuration

```toml
[orchestrator]
enabled = false            # true: first-party surfaces use the orchestrator by default
mode = "auto"              # auto (triage) | direct | light | full
auto_approve = "never"     # never | read_only_plans | always
max_depth = 2
max_fan_out = 4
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
writing), and the defaults are 50k tokens a minute per agent and 100k
provider-wide. With those defaults a run stops with a rate-limit error after a
few requests. The run is saved and `Resume` continues it, but for practical
use raise `[budgets] agent_tokens_per_min` and `tpm`. The harness does not yet
wait and retry on its own.

## What has not been tried

Everything that involves a real model:

- whether triage picks sensible modes, and how often the heuristics fallback
  is used;
- whether models keep to the fenced-JSON replies (one repair retry is all
  there is; the router's JSON-schema output is **not** used yet);
- the quality of briefs, done-contracts, plans and reports;
- whether sub-agents use `ask_parent` and `spawn_agent` sensibly, and whether
  the main agent's answers to them are any good;
- token cost, latency and behaviour under the default rate limits;
- the live-model rig (`benchmarks/harness`) has no orchestrator tasks.

Also not done: a desktop view of an orchestrated run (the Tauri commands
exist but the Svelte UI does not call them, and the desktop shell is not
compiled in the default workspace run), and an orchestrator driven by a
remote kernel client. Resuming across CLI invocations is covered by
`an_orchestrated_conversation_resumes_in_a_new_process`; the server wire
protocol and the TUI by `crates/harness-server/tests`.
