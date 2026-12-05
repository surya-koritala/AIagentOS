# ACP agent

`starlings acp` runs Starlings as an agent of the Agent Client Protocol:
JSON-RPC 2.0, one message per line, on stdin and stdout. It targets **ACP
protocol version 1**. The schema types are isolated in
`crates/cli/src/acp/schema.rs`, which names that version; nothing else in the
workspace depends on the ACP shapes.

**Not validated against a real ACP client.** The agent is tested in process
(`crates/cli/tests/acp.rs`) against the types in this repository, with a
scripted model. No editor has been connected to it. One live-model run over
stdio with a scripted JSON-RPC client is recorded in
[LIVE_ACCEPTANCE.md](LIVE_ACCEPTANCE.md). Field names follow the published version 1 schema as understood when it
was written; expect to adjust them on first contact with a real client.

```bash
starlings acp                # direct turns
starlings acp --orchestrate  # prompts go through the orchestrator
```

Logs go to stderr; stdout carries only protocol messages.

## Mapping

| ACP | Starlings |
|---|---|
| `initialize` | Required first. Answers protocol version 1 and `loadSession: true`. |
| `session/new` | `thread_start`: a session is a thread, and the session id is the thread id. |
| `session/load` | Attaches to a stored thread and replays its conversation as `session/update` notifications. |
| `session/prompt` | One turn. Text and resource-link blocks become the turn input. Ends with a stop reason. |
| `session/cancel` | `turn_interrupt`; the prompt ends with stop reason `cancelled`. |
| `session/update` | Agent message chunks, tool calls and tool call updates, and the orchestrator's plan. |
| `session/request_permission` | A `tool_approval` or `plan_approval` server request. |

The agent runs on the same conversation hub as the CLI and the server, so
every tool call goes through the syscall gate, and a turn writes the same
receipts.

## Slash commands

After `session/new` and `session/load` the agent sends an
`available_commands_update` with these commands. A prompt that is one of them
is served by the conversation hub as the operator and answered with an agent
message; it never reaches the model.

| Command | Does |
|---|---|
| `/checkpoints` | Lists the session's file checkpoints. |
| `/rewind [ID] [--files\|--conversation\|--both] [--force]` | Restores files and/or forks the conversation to before checkpoint `ID` (default: the start of the latest turn). |
| `/undo [--force]` | Undoes the last changing step. |
| `/dry-run [on\|off]` | Following prompts run in dry-run mode: changing tool calls are judged, not executed. |
| `/skills` | Lists the skills that apply to the session. |
| `/skill enable\|disable NAME [SCOPE]` | Switches one of them. |

Any other prompt that starts with `/` goes to the agent unchanged.

## Permissions

A call that needs approval is sent as `session/request_permission` with two
options, allow once and reject once. Only an explicit allow approves the
call; a rejection, a cancelled outcome, an unknown option or an error denies
it. "Always allow" is not offered, because the gate's approvals are exact and
single use.

An orchestrator plan is sent the same way, with tool call id `plan-v<N>`.
Allow approves the plan and reject rejects it. ACP has no way to ask for
changes to a plan; reject and prompt again.

## Limits

- No user questions: ACP version 1 has no free-text question to the user, so
  the agent declares it cannot ask and `ask_user` proceeds unanswered.
- No steering while a prompt runs.
- Sub-agent activity is not mapped to session updates.
- No authentication methods, no file-system or terminal client capabilities
  are used: tools run in the Starlings sandbox, not through the client.
- Image and audio content blocks are dropped; the prompt records that one was
  attached and omitted.
- See [PARITY.md](PARITY.md) for the full comparison with other surfaces.
