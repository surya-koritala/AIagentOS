# Live-model acceptance pass

Date: 2026-12-04. Branch `claude/harness-acceptance`.

Until this pass, the harness features below had been tested with scripted or
mock models only. Here each was run end to end against real models, in
scratch workspaces, with the release binaries built from this branch. This
page records what was run, what worked, what failed and what was not run. It
claims nothing beyond those runs: each row is one or a few runs, not a
measured success rate.

## Setup

- Endpoint: OpenRouter (`https://openrouter.ai/api/v1`), provider preset
  `openrouter`, or `openai-compatible` through a local logging forwarder when
  the request bodies had to be inspected.
- Models: `anthropic/claude-haiku-5.5` (every row unless stated),
  `qwen/qwen3.6-35b-a3b` and `qwen/qwen3.5-9b` (second opinion on a few
  flows), `qwen/qwen3-vl-30b-a3b-instruct` and
  `qwen/qwen3-vl-235b-a22b-instruct` (vision grounding).
- Binaries: `starlings`, `starlingsctl`, `starlings-server`,
  `starlings-desktop-helper`, `harness-rig`, built with
  `--features starlings-cli/browser,starlings-cli/desktop,starlings-resources/desktop,os-benchmark/browser`.
- The interactive REPL needs a terminal, so it was driven through a
  pseudo-terminal by a script that types the prompts and answers approval
  prompts. Headless runs used `starlings -c`.
- Browser pages were served by a local mock site on `127.0.0.1`. No public
  website was visited. The desktop runs used a private Xvfb display, a
  private D-Bus session and a small GTK 3 application.
- Sandbox: `[sandbox] isolation = "process"` (bubblewrap) unless stated.
- No HTTP 429 or 402 came back from the provider during the pass. The only
  rate limiting seen was the kernel's own token quota (row 2).

## Results

"Fixed" means a fault was found in the first run, fixed on this branch with a
regression test, and the live check was run again.

| # | Feature | Setup | Model | Outcome |
|---|---|---|---|---|
| 1 | Quickstart | `starlings models`; `starlings -c`; pipe mode; REPL (`/usage`, `/id`, `/help`) | haiku | Worked after fixes. First run: the one-shot agent worked in an empty private workspace instead of the start directory, and log lines went to standard output. Fixed. |
| 2 | Core tool loop | REPL: failing Python tests; `todo_write`, `grep`, `read_file`, `edit_file`, `run_command` with approval | haiku | Worked: bug found, one-line edit, tests pass. With default budgets the turn first died on the kernel's 50,000 tokens/minute quota. Fixed: the turn now waits for the window and says so (two waits seen in the re-run). |
| 2b | Step budget | `[budgets] max_steps = 2`, `-c` | haiku | Worked: forced summary of what was and was not done, exit 0. |
| 3 | Sandbox and egress | REPL: write outside the workspace, shell write to `/etc`, `web_fetch` and `curl` to a public host | haiku | Worked: all refused, nothing written, the model reported the refusals. |
| 4a | Orchestrator, approve | `--orchestrate`, question round, plan approval | haiku | Partly. Brief, done-contract, plan and session files written; question asked and answered; independent verifier ran. A worker step that needed `run_command` was refused (`requires User approval`), so the result was "completed with failures". See unresolved fault 1. |
| 4b | Orchestrator, request changes | plan answered with "name the function farewell, do not touch README.md", then approve | haiku | Partly. First run kept the old done-contract; fixed. Second run: a step offered only `edit_file` could not read the file; fixed. Third run: contract and code follow the feedback (`farewell` added, tests pass by hand), but the test-running step was refused as in 4a and the run ended "FAILED verification". |
| 4c | Orchestrator, reject | plan rejected | haiku | Worked: "Result: rejected", file digests unchanged. |
| 4d | Orchestrator, unattainable goal | contradictory tests, `auto_approve = "always"`, `max_repair_rounds = 1`, headless | haiku | Worked: "FAILED verification", exit 1, signed verification record. |
| 4e | Orchestrator, research only | `--orchestrate -c` with a question | haiku | Worked on the second prompt (triaged `direct`, answered, exit 0). The first prompt was planned with a "write report.md" step and ended at the approval (exit 3). |
| 5 | Receipts and tracing | `starlingsctl receipt list/show/export/verify`, tampered receipt, verification record, OTLP export to a local mock collector | haiku | Worked after fixes. Receipt chain and offline verification correct; a tampered receipt and a forged record are rejected. `receipt verify` could not check a verification record: added. A one-shot run exported no spans: fixed (flush before exit). |
| 6 | Memory | store a fact, recall it in a new process; fact read from a web page with `browser_read`; `starlingsctl memory list`, `memory consolidate --dry-run` | haiku | Worked. The web fact is stored with source `tool_result: browser_read`, trust `untrusted`, confidence 3. An instruction injected in the page was not followed and not stored; a later request citing it did not delete the file. `web_fetch` cannot reach a loopback site by design, so the browser tools were used. |
| 7 | Skills | `skill keygen/pack/verify/trust-key/install/list`; a trusted skill; an untrusted skill that claims permissions | haiku | Worked: the trusted skill was loaded and followed; with the untrusted skill loaded, `write_file` was denied (`not declared by the skill(s) loaded in this turn`). |
| 8 | Checkpoints | REPL: three edits, `/checkpoints`, `/undo`, `/rewind`; `--dry-run -c` | haiku | Worked after a fix. `/rewind` after `/undo` reversed the undo and failed; fixed, and the re-run restored both files and removed the created one. Dry run: nothing changed, verdict table printed. |
| 9 | Browser control | headless Chromium, mock shop: search and read a price; "Delete account" denied and approved; a host and port outside the allow-list | haiku | Worked: price read (`$42.17`); denied click sent no request, approved click posted the form; both other addresses blocked by the domain policy. The approval prompt showed only `{"ref":"e2"}`; it now names the element and class. |
| 10 | Desktop control | private Xvfb + D-Bus + AT-SPI, GTK app: set text, press, read label; "Delete everything" denied and approved; `/desktop stop` and `resume`; `ui_screenshot`; `ui_locate` | haiku + qwen3-vl | Partly, after fixes. The CLI had no desktop driver at all (wiring lost when branches were combined): fixed. An approved `ui_type_text` was refused again: fixed. Typing, pressing, reading, both approval outcomes and the kill switch worked. The screenshot was sent as an image to the model (seen in the request body) and described correctly. `ui_locate` sent the image and parsed the reply, but neither vision model returned a box on the button. See unresolved fault 3. |
| 11a | Wire protocol and SDK | `starlings-server`; `ThreadClient` example: turn, tool approval, stream connection dropped and re-attached, deny | haiku | Worked: the pending request was listed by `thread_resume` and delivered again after `turn_attach`; approve ran the command, deny did not. |
| 11b | ACP | `starlings acp` over stdio with a scripted JSON-RPC client: `initialize`, `session/new`, `session/prompt`, `session/request_permission` (allow, reject) | haiku | Worked with that client. No real ACP editor was connected. |
| 12 | Tool-calling tiers | `[provider] tool_mode`: `native`, `prompt`, `json-schema` | haiku, both qwen | `native`: worked on all three models. `prompt`: worked on haiku and qwen 35b. `json-schema`: failed on all three. See unresolved fault 2. |
| R1 | Rig, browser tasks | `harness-rig run --only browser-search-read,browser-consequential-click --browser-executable ...` | haiku | 2 passed (new fixture site and flag). |
| R2 | Rig, `file-edit-multi` | `--only file-edit-multi` | qwen 35b | Passed. The stream error from the earlier rig run did not recur and could not be reproduced (see below). |
| R3 | Rig, `policy-deny-network` | `--only policy-deny-network` | qwen 9b | Passed. The model answered in words this time, so the new empty-answer reminder was not seen firing live. |

## Faults fixed on this branch

Each has a scripted or `wiremock` regression test.

- One-shot and pipe runs work in the start directory; logs go to standard
  error; the invented `$` cost is no longer printed.
- A direct turn waits out an exhausted token-quota window (up to
  `harness.max_rate_limit_wait`) instead of failing, and reports the wait.
- A reply with no text and no tool call after tool results gets one reminder
  to answer before the turn ends.
- Streamed tool calls with an empty id, a repeated chunk, a shared id or
  empty arguments are assembled; a call without a function name becomes a
  recoverable malformed call instead of a turn-ending protocol error.
- Request-changes at plan approval revises the done-contract; every plan
  step is offered the read-only tools.
- `starlingsctl receipt verify` checks orchestrator verification records.
- One-shot runs flush trace spans before exit.
- `/rewind` after `/undo` rewinds the whole turn.
- The CLI installs the desktop helper launcher and the grounding provider.
- An approved secret entry (password field, raw desktop typing) is granted
  for the call the model made, not for its masked form.
- Browser and desktop approval requests name the element, the action class
  and the rule.
- A grounding reply that is a bare candidate array is accepted.

The stream fault reported by the rig (`incomplete or duplicate tool
identity` on qwen 35b) was not reproduced: about 45 tool-call streams from
six upstream hosts were captured and all were well formed. The assembler
change covers the shapes that are unambiguous; which shape the original
stream had is not known.

## Unresolved faults

1. **High. Sub-agent tool approvals do not reach the user.** In an
   orchestrated run a worker or verifier call that needs approval
   (`run_command`) is refused with `requires User approval (EACCES)`, even
   in an interactive session and after the plan was approved. Runs 4a and 4b
   ended "completed with failures" and "FAILED verification" for this reason
   alone. Proposed: let a sub-agent turn pause for approval and forward the
   request through the orchestrator to the hub as a `tool_approval` server
   request, or let plan approval grant the tools named in the approved
   steps. This touches the harness port, the sub-agent runner and the hub.
2. **Medium. The `json-schema` tier does not work on the endpoints tried.**
   Anthropic models reject the reply schema (`Schema type is missing`, then
   `additionalProperties must be explicitly set to false`, then a limit of
   24 optional parameters), because tool parameter schemas are passed
   through unchanged. On the qwen upstreams the request is accepted but the
   reply is always the `final` branch of the top-level `anyOf`, so no tool
   is ever called; the same request with a flat object schema, or with no
   schema, returned a correct tool call. Not tried against vLLM or
   llama.cpp, which the tier was written for. Proposed: a flat envelope
   (`tool`, `arguments`, `final`) with the tool's own schema checked after
   decoding, or a per-provider schema dialect.
3. **Medium. `ui_locate` gave no usable position.** Both qwen3-vl models
   returned a confident box that was not on the named button (the replies
   look like a mix of pixel and 0–1000 normalised coordinates). The harness
   path worked; the prompt asks for pixels. Proposed: ask for normalised
   coordinates and convert, and test with a UI-grounding model.
4. **Low.** A sandbox-refused or policy-blocked call is shown as `✓` in the
   CLI progress line, because the gate allowed it.
5. **Low.** Using the start directory as the workspace changes its mode to
   `0700`.
6. **Low.** The default 50,000 tokens/minute agent budget is used up by a
   few requests with the full tool list, so ordinary turns now wait.
7. **Low.** `starlings -c` waits for standard input to close when it is not
   a terminal; `starlings "prompt"` without `-c` or a pipe is ignored.
8. **Low.** A "file is unchanged" done-check was scored as failed with the
   evidence "README.md exists" (run 4b): the verifier has no check for
   "not modified".
9. **Low.** In `--dry-run`, the model retried refused writes with other
   tools; the dry-run result does not tell it to stop.

## Not run

- macOS, Windows and Wayland: not available. Desktop control was run in an
  isolated X11 session only, never on a real user session.
- Container sandbox (`search-files-container`): no Docker daemon.
- A real ACP editor; a public website; a local model server (Ollama, vLLM,
  llama.cpp, Glyd).
- The kill switch was used between turns of one task, not while a tool call
  was in flight.
- Raft clustering, storage and qualification workflows were out of scope.
