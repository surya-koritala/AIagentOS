# Hooks

A hook is an operator-configured program that the kernel runs at a fixed
point of an agent's turn. Hooks are the kernel's analogue of Linux Security
Module hooks and audit hooks in the syscall path, with the decision made by a
user-space program the way a `seccomp` user-notification supervisor makes it.
The code is `crates/kernel/src/hooks.rs`.

A hook can only take away. It can deny a tool call; it can never approve one,
skip a gate stage, or widen a capability, a MAC rule, a namespace or a
sandbox.

## Events

| Event | When it runs | What the reply can do |
|---|---|---|
| `pre_tool_use` | Before an admitted tool call is executed, and before approval is asked for. | Deny the call with a reason, or raise no objection. |
| `post_tool_use` | After an admitted tool call ran (not for denied calls or dry-run rehearsals). | Add a bounded note to the result, marked as hook output. |
| `turn_end` | When a turn finishes, normally or with an error. Not when it pauses. | Nothing. Observe only. |
| `session_start` | Before the first turn of a conversation. | Nothing. Observe only. |

## Where `pre_tool_use` sits in the gate

Every executable call goes through `ToolRegistry::authorize_and_acquire_call`.
With hooks installed it does this:

1. Prepare the call: declaration lookup, namespace visibility, resource
   extraction.
2. Evaluate the gate's decision function **without side effects** (the same
   function dry runs use): namespace, run mode, skill scope, capability, MAC,
   approval, cgroup membership.
3. Only if that verdict is "allow" or "needs approval" (so every stage before
   approval admits the call) run the matching `pre_tool_use` hooks. A denial
   ends the call here with `GateDenial::HookDenied` ("tool 'x' denied by hook
   'h': reason (EPERM)"). The user is never asked to approve a call a hook
   denied, and a call an earlier stage refuses never reaches a hook.
4. Run the full gate, every stage including approval and slot admission,
   exactly as without hooks.

Because step 4 always runs, a hook's "allow" changes nothing: an approval is
still required and still single-use, and a state change between steps 2 and 4
is still caught by the gate. When a call needs approval and the user approves
it, the call is made again and the hooks run again; no hook verdict is
cached. Dry-run turns and `dry_run_call` do not run hooks.

Hook denials are counted with the MAC denials in the gate statistics
(`denied_mac`).

## Configuration

```toml
# Operator hooks, in the configuration file. Run in order; the first
# pre_tool_use denial wins.
[[hooks]]
name = "no-force-push"              # optional; default "operator-<index>"
event = "pre_tool_use"
tool = "run_command"                # optional: exact name, or "*" wildcards,
                                    # e.g. "mcp__github__*"; matches the name only
command = ["/usr/local/libexec/starlings-policy", "--strict"]
timeout_ms = 5000                   # default 5000, at most 30000
read_only_paths = ["/etc/starlings/policy"]   # optional extra read-only binds

[[hooks]]
event = "turn_end"
command = ["logger-hook"]           # a bare name is looked up on the sandbox PATH

# Also honour hooks declared by the agent's workspace. Off by default.
allow_workspace_hooks = false
```

An operator hook's program is an absolute path (bound read-only into the
sandbox) or a bare name found on the sandbox `PATH` (`/usr/bin`, `/bin`, …).
The configuration is validated when the kernel starts; an invalid hook stops
start-up. In-process callers use `AgentKernelImpl::configure_hooks(&specs,
allow_workspace_hooks)`.

### Workspace hooks

A workspace may declare hooks in `.starlings/hooks.toml` with the same
`[[hooks]]` tables. A repository is untrusted content, so these are read only
when the operator sets `allow_workspace_hooks = true`; with the default they
are never read. Workspace hooks run after the operator's, may name a program
by a path relative to the workspace, and cannot ask for `read_only_paths`.
The file is refused if `.starlings` or the file is a symbolic link or the
file is larger than 64 KiB. If the file is invalid, `pre_tool_use` fails
closed (every call is denied with the reason) and the other events record an
error.

## The protocol

The event is one JSON object on standard input:

```json
{
  "event": "pre_tool_use",
  "hook": "no-force-push",
  "tool": "run_command",
  "arguments": {"command": "git", "args": ["push", "--force"]},
  "agent_id": "0f8c…",
  "thread_id": "conversation id",
  "call_id": "call_1"
}
```

`arguments` are shown with secret values replaced by digests, exactly as
observers see them. `post_tool_use` adds `result` (at most 16 KiB) and
`failure`; `turn_end` adds `outcome` (`completed` or `error`) and
`tool_calls`. Nothing else, and no environment, is passed.

The reply is one JSON object on standard output:

| Event | Reply |
|---|---|
| `pre_tool_use` | `{"decision":"allow"}` or `{"decision":"deny","reason":"..."}` (reason at most 512 bytes) |
| `post_tool_use` | `{}` or `{"note":"..."}` (note at most 1 KiB) |
| `turn_end`, `session_start` | any JSON object |

A note is appended to the tool result as
`[hook note from '<name>'; added by an operator hook, not part of the tool output]`
followed by the note.

### Failures

| Failure | `pre_tool_use` | Other events |
|---|---|---|
| Timeout | Call denied | Recorded, ignored |
| Non-zero exit or killed | Call denied | Recorded, ignored |
| Output not one JSON object | Call denied | Recorded, ignored |
| `decision` missing or not `allow`/`deny` (for example `approve`) | Call denied | n/a |
| Sandbox unavailable (no bubblewrap, macOS, Windows) | Call denied | Recorded, ignored |

## Confinement

Hooks run in the Linux process sandbox described in [SANDBOX.md](SANDBOX.md):
bubblewrap namespaces, the seccomp filter, no capabilities, a cleared
environment, a private `/tmp`, output capped at 64 KiB per stream, files at
16 MiB. They differ from `run_command` in three ways:

- the agent's workspace is mounted **read-only** at `/workspace`;
- there is **no network**; per-hook network access is not implemented;
- the timeout is the hook's own `timeout_ms`.

This backend is used whatever isolation level the agent itself has. On a host
without it (macOS, Windows, Linux without usable bubblewrap) no hook can run,
so every call a `pre_tool_use` hook matches is denied. Configure hooks only
where the process sandbox works.

## Records

Every run is written to the agent's activity log (`hook_run`, or `hook_deny`
when a `pre_tool_use` hook denied or failed) with the hook name, and listed in
the signed run receipt: tool-level runs under the call's `hooks`, turn-level
runs (`session_start`, `turn_end`) in the receipt's `hooks`. Each entry has
`hook`, `event`, `source` (`operator` or `workspace`), `outcome` (`allow`,
`deny`, `ok`, `note`, `error`), `detail` and `duration_ms`. The tool-call
stream event's receipt (`ToolCallReceipt::hooks`) carries the same runs.

## Tests

- `crates/kernel/src/hooks.rs` unit tests: matcher, deny, fail-closed on
  malformed, failed, timed-out and widening replies, bounded notes, workspace
  hooks off by default.
- `tests/src/hooks.rs`: through the live executor and gate: a denied call is
  never executed and never prompts; allow does not skip approval; earlier
  stages run first; receipts and the audit log list hook runs; real hook
  programs in bubblewrap (skipped where it cannot run).
