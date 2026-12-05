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
| 4a | Orchestrator, approve | `--orchestrate`, question round, plan approval | haiku | Partly. Brief, done-contract, plan and session files written; question asked and answered; independent verifier ran. A worker step that needed `run_command` was refused (`requires User approval`), so the result was "completed with failures". See fault 1. |
| 4b | Orchestrator, request changes | plan answered with "name the function farewell, do not touch README.md", then approve | haiku | Partly. First run kept the old done-contract; fixed. Second run: a step offered only `edit_file` could not read the file; fixed. Third run: contract and code follow the feedback (`farewell` added, tests pass by hand), but the test-running step was refused as in 4a and the run ended "FAILED verification". |
| 4c | Orchestrator, reject | plan rejected | haiku | Worked: "Result: rejected", file digests unchanged. |
| 4d | Orchestrator, unattainable goal | contradictory tests, `auto_approve = "always"`, `max_repair_rounds = 1`, headless | haiku | Worked: "FAILED verification", exit 1, signed verification record. |
| 4e | Orchestrator, research only | `--orchestrate -c` with a question | haiku | Worked on the second prompt (triaged `direct`, answered, exit 0). The first prompt was planned with a "write report.md" step and ended at the approval (exit 3). |
| 5 | Receipts and tracing | `starlingsctl receipt list/show/export/verify`, tampered receipt, verification record, OTLP export to a local mock collector | haiku | Worked after fixes. Receipt chain and offline verification correct; a tampered receipt and a forged record are rejected. `receipt verify` could not check a verification record: added. A one-shot run exported no spans: fixed (flush before exit). |
| 6 | Memory | store a fact, recall it in a new process; fact read from a web page with `browser_read`; `starlingsctl memory list`, `memory consolidate --dry-run` | haiku | Worked. The web fact is stored with source `tool_result: browser_read`, trust `untrusted`, confidence 3. An instruction injected in the page was not followed and not stored; a later request citing it did not delete the file. `web_fetch` cannot reach a loopback site by design, so the browser tools were used. |
| 7 | Skills | `skill keygen/pack/verify/trust-key/install/list`; a trusted skill; an untrusted skill that claims permissions | haiku | Worked: the trusted skill was loaded and followed; with the untrusted skill loaded, `write_file` was denied (`not declared by the skill(s) loaded in this turn`). |
| 8 | Checkpoints | REPL: three edits, `/checkpoints`, `/undo`, `/rewind`; `--dry-run -c` | haiku | Worked after a fix. `/rewind` after `/undo` reversed the undo and failed; fixed, and the re-run restored both files and removed the created one. Dry run: nothing changed, verdict table printed. |
| 9 | Browser control | headless Chromium, mock shop: search and read a price; "Delete account" denied and approved; a host and port outside the allow-list | haiku | Worked: price read (`$42.17`); denied click sent no request, approved click posted the form; both other addresses blocked by the domain policy. The approval prompt showed only `{"ref":"e2"}`; it now names the element and class. |
| 10 | Desktop control | private Xvfb + D-Bus + AT-SPI, GTK app: set text, press, read label; "Delete everything" denied and approved; `/desktop stop` and `resume`; `ui_screenshot`; `ui_locate` | haiku + qwen3-vl | Partly, after fixes. The CLI had no desktop driver at all (wiring lost when branches were combined): fixed. An approved `ui_type_text` was refused again: fixed. Typing, pressing, reading, both approval outcomes and the kill switch worked. The screenshot was sent as an image to the model (seen in the request body) and described correctly. `ui_locate` sent the image and parsed the reply, but neither vision model returned a box on the button. See fault 3. |
| 11a | Wire protocol and SDK | `starlings-server`; `ThreadClient` example: turn, tool approval, stream connection dropped and re-attached, deny | haiku | Worked: the pending request was listed by `thread_resume` and delivered again after `turn_attach`; approve ran the command, deny did not. |
| 11b | ACP | `starlings acp` over stdio with a scripted JSON-RPC client: `initialize`, `session/new`, `session/prompt`, `session/request_permission` (allow, reject) | haiku | Worked with that client. No real ACP editor was connected. |
| 12 | Tool-calling tiers | `[provider] tool_mode`: `native`, `prompt`, `json-schema` | haiku, both qwen | `native`: worked on all three models. `prompt`: worked on haiku and qwen 35b. `json-schema`: failed on all three. See fault 2. |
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

## Faults from this pass, and the re-run

The nine faults found in this pass were fixed on branch
`claude/harness-faults` (fault 9 is written up only) and the affected
flows were run again on 2026-12-04 against OpenRouter, with debug builds
from that branch. Transcripts are kept outside the repository, under
`accept-results/faults/` in the test machine's home directory. Total live
spend for the re-run: about US$0.11.

1. **High. Sub-agent tool approvals did not reach the user.** Cause: a
   worker or verifier turn had no way to pause, so a call that needed
   approval was refused with `requires User approval (EACCES)`. Fixed: a
   sub-agent call that needs approval is forwarded through the
   orchestrator to the surface as a `tool_approval` request naming the
   step and role ("the tester sub-agent on step s2"); a grant is for that
   exact call once; headless runs refuse without asking. Re-run (haiku):
   4a ended "partially verified" with two approval prompts answered (the
   unverified check was a judgement the verifier would not confirm, not a
   refusal); 4b, after a change request, produced plan v2 and ended
   "partially verified" with one prompt. Over the wire (`starlings-server`
   and the SDK example with `--orchestrate --reconnect`) the verifier's
   `run_command` arrived as `req-2` with origin `verifier`/`s4`, was
   delivered again after the stream was dropped and re-attached, was
   approved, and the run ended "verified".
2. **Medium. The `json-schema` tier did not work.** Fixed: a flat envelope
   (`action`, `tool`, `arguments`, `final`, all required,
   `additionalProperties: false`), with the tool's own schema checked after
   decoding. When an endpoint closes the open `arguments` object (OpenRouter's
   Anthropic upstream returns `{}`), the connector switches that
   provider/model to a strict dialect in which `arguments` is a JSON string,
   and remembers it. Re-run ("count the lines of notes.txt into count.txt",
   `tool_mode = "json-schema"`): haiku switched to the strict dialect and
   worked; qwen 9b worked; qwen 35b worked on the second run (its first run
   claimed a write it had not made; in the second, one call with an empty
   path was refused by the gate and the model recovered).
3. **Medium. `ui_locate` gave no usable position.** Cause: the prompt asked
   for pixels, Qwen3-VL models answer on a 0–1000 grid (sometimes while
   labelling it "pixels"), and the reply was read as pixels. Fixed: the
   request states the image size and one convention
   (`[desktop.grounding] coordinate_format`, default `auto`), replies carry
   `units`, and conversion happens in one place with detection of 0–1
   fractions, 0–1000 integers and pixels; values that fit no convention or
   lie outside the image are errors. Re-run, same Xvfb/AT-SPI GTK app
   (Apply button at 0,40 420x34 in a 420x300 window), agent haiku:
   - qwen3-vl-235b, `auto`: box 2,113 416x78, centre 210,152, unresolved.
     The model's values fit both the image and the grid, so `auto` read
     them as pixels (logged as *assumed*); they were grid values.
   - qwen3-vl-235b, `normalized_1000`: centre 210,56, resolved to the
     Apply button (`u2`).
   - qwen3-vl-8b, `auto`: centre 220,150, unresolved (same cause).
   - qwen3-vl-8b, `normalized_1000`: centre 210,57, resolved to `u2`.
   - haiku as grounder, `auto` (pixels): centre 210,57, resolved to `u2`.
   Direct requests with the same prompt showed that no single convention
   suits all three: in `normalized_1` qwen3-vl-8b's box centre fell on the
   neighbouring "Delete everything" button; haiku in `normalized_1000`
   added prose after the JSON (rejected); qwen3-vl-235b in `auto` returned
   an array where a number belongs (rejected). `auto` cannot tell grid
   values from pixels when both fit; set `coordinate_format` for the model
   in use. In every wrong case the candidate stayed unresolved, so the
   agent was told not to trust it.
4. **Low. A refused call was shown as `✓`.** Fixed: the tool receipt and
   the turn item carry the provider's failure; the CLI shows `✗ … failed`,
   the TUI and ACP report it failed. Covered by tests; not re-run live.
5. **Low. The start directory was changed to mode `0700`.** Fixed: an
   existing directory keeps its mode (a warning is logged when others can
   write to it); only directories the kernel creates are made `0700`.
6. **Low. The default budget was used up by a few requests.** Fixed: the
   defaults are 300,000 tokens/minute per agent and 900,000 overall, and a
   wait prints "waiting N s for the token budget (until …)". The re-run of
   4b, which needed a 59,000-token request, did not wait.
7. **Low. `-c` waited for standard input; a bare prompt was ignored.**
   Fixed: `-c` reads standard input only if data is ready within 2 s, and
   `starlings "prompt"` runs that prompt headlessly. Tested with a pipe
   that stays open.
8. **Low. "File unchanged" was scored failed.** Fixed: a `file_unchanged`
   done-check records the file's digest when the contract is written and
   the verifier compares against it.
9. **Low (fixed later, see below). In `--dry-run` the model retries refused
   writes with other tools.** Evidence (row 8, `--dry-run -c`, three
   requested changes): the verdict table had six rows, `write_file` on
   `a.txt` twice, `write_file` on `d.txt` twice, `run_command rm` (would
   need approval) and `apply_patch` on `.`; the model then said every write
   returned "not executed". A dry-run call returns
   `{"dry_run": true, "would": …, "note": "not executed"}`, which reads as
   a failure, so the model tries again and with other tools. Each retry is
   also only simulated, so nothing is changed; the cost is tokens and a
   noisy table. Proposed: say in the result that this is a rehearsal and
   the call counts as done for planning, say that every changing tool is
   simulated, and end the turn after a bounded number of simulated changing
   calls.

Still open after this pass: the plan-bound command list and the
`ui_locate` convention. Both, and fault 9, are addressed in the next
section.

## Known limits closed, and the re-run (2026-12-04)

Branch `claude/harness-limits`, debug builds, OpenRouter. Transcripts are
under `accept-results/limits/` in the test machine's home directory
(`plan-cmds/NOTES.txt`, `locate/NOTES.txt`). Live spend for this section:
about US$0.09.

- **Plan-approved commands.** A changing step may now list the exact calls
  needing a per-tool approval that it will make; approving the plan
  approves exactly those calls for that step (see `docs/HARNESS.md`). Run
  with haiku, `--orchestrate`, "add multiply ... then run exactly `python3
  -m unittest -q`, finally print the Python version with a command the
  tester picks":
  - First two runs: the planner listed no calls. Cause: the plan reply
    schema (used for constrained output) had no `calls` field and did not
    allow extra fields. Fixed (schema and prompt); the two run_command
    calls were each asked for, as before.
  - Third run: the planner listed both commands; both ran without a
    prompt, logged `tool_approved_by_plan`. The run ended "FAILED
    verification" on a done-check unrelated to approvals.
  - Fourth run: at the plan prompt the user asked for changes ("do not list
    any version command"); plan version 2 listed only `python3 -m unittest
    -q`, shown in the approval prompt as "approving the plan also approves:
    run_command {...}". The tester's `python3 -m unittest -q` ran with no
    prompt; its signed receipt has `approval_source =
    "plan:v2:sha256:74217d…:s4"`. Its unlisted `python3 --version` asked
    once (approved, no `approval_source`). Result: completed.
- **Fault 9 (dry run).** Fixed as proposed: the result says the turn is a
  rehearsal and the change counts as done, repeats are marked
  `already_rehearsed` and counted on one table row, and the turn ends after
  two repeats (see `docs/CHECKPOINTS.md`). Covered by tests; not re-run
  live.
- **`ui_locate` conventions.** With `coordinate_format` left at `auto`, the
  grounder uses operator hints, then a hint table shipped as data, then one
  calibration request per model, then the reply's values (see
  `docs/COMPUTER_CONTROL.md`). Re-run of the 03-locate probe, agent haiku,
  grounder `qwen/qwen3-vl-8b-instruct`, no grounding settings beyond
  provider and model: the shipped hint chose `normalized_1000`; box 7,44
  407x23, centre 210,55, resolved to the Apply button (`u2`). With the
  shipped hint switched off for that model (an operator hint `auto`), the
  calibration ran and was inconclusive: on the synthetic reference image
  this model put the square's centre, not its corner, in `x`,`y` (213,107
  80x80 for a square at 160,60 80x80), whether asked for pixels or the
  0–1000 grid, so no single convention fitted. The reply was then read by
  its values (assumed pixels), and the candidate (centre 210,150) stayed
  unresolved. Calibration therefore works only for models that answer the
  reference image consistently; it has been tested with mock replies only.
  The hint table is what makes Qwen3-VL work without configuration.

## Session approval rules (2026-12-05)

Branch `claude/harness-approval-rules`, debug build of the CLI, OpenRouter,
model `anthropic/claude-haiku-5.5`, process sandbox, a scratch git
repository with one modified file. The interactive CLI ran under a
pseudo-terminal; a script typed the task and answered the prompts.
Transcripts and the database evidence are under `accept-results/rules/` in
the test machine's home directory (`run.log`, `db-evidence.txt`). The task:
run `git status`, then `git status --short`, then `git push`, one
`run_command` call each.

- **Run 2 (the check).**
  - `git status`: the prompt offered `[y]es once [s]ession rule [n]o`. The
    script answered `s` and accepted the suggested prefix `git status`.
  - `git status --short`: ran with no prompt.
  - `git push`: prompted again; the script denied it.
  - The `approval_rules` table holds one rule, `command_prefix
    ["git","status"]`. Both signed run receipts that ran a command record
    `approval_source = "session_rule:<that rule id>"`. Result: passed.
- **Run 1 (discarded).** A fault in the driver script, not in Starlings:
  it denied every prompt whose text contained "push", and that word was in
  the task. So `git status` was denied, `git status --short` got a rule
  with the suggested prefix `git status --short`, and `git push` prompted
  again and was denied. The log is kept as `run-1-driver-fault.log`.
- **Cost.** About 46,000 tokens over both runs. The OpenRouter usage
  counter read US$0.858222301 just before and just after the runs, and
  US$0.866073899 about an hour later. So the runs cost about US$0.008, at
  most (other agents share the counter).

## MCP client (2026-12-05)

Branch `claude/harness-mcp-client`, debug build of `starlings`, OpenRouter,
`[sandbox]` left at its default. One `[[mcp.servers]]` entry: the in-repo
`starlings-mcp-fake-server` over stdio, `trust_read_only_hints = true`.
bubblewrap was usable in the test container, so the server ran in the
process sandbox (its state directory was `<data_dir>/mcp/fake`).
Transcripts are under `accept-results/mcp/` in the test machine's home
directory. Live spend: about US$0.003.

- `qwen/qwen3.5-9b`, `starlings -c`, "call mcp__fake__echo with text
  'starlings-mcp-live-42'": the model called the tool (read-only hint
  trusted, no approval) and reported the echoed text and the
  `untrusted_mcp_content` label. Worked.
- Same model, `-c`, "call mcp__fake__probe": refused by the kernel with
  "requires User approval (EACCES)" (headless, nobody to ask); the model
  reported the refusal. Worked as designed.
- Same model, REPL through a pseudo-terminal, "call mcp__fake__write_note
  with name 'live.txt'": the model called `add_tool`, `echo` and `probe`
  instead; `add_tool` was asked for and approved and ran. Not the requested
  tool: a model fault, not counted as a pass for `write_note`.
- `anthropic/claude-haiku-5.5`, same REPL prompt: one approval prompt for
  `mcp__fake__write_note {"name":"live.txt",...}`, approved; the tool
  answered "stored 20 bytes" and `live.txt` appeared in the server's state
  directory, not in the agent workspace. Worked.

Not run live: the HTTP transport (wiremock only), a crash and restart, a
tool-list change picked up by a later call (both covered by tests with the
sandboxed fake server), a third-party MCP server.

## 2026-12-05: headless JSON event stream

Branch `claude/harness-surfaces`, debug `starlings` binary.

- Run: in a scratch project holding `clue.txt`, `starlings -c "Read the file
  clue.txt with the read_file tool and tell me the answer word." --output json`
  with provider preset `openrouter`, model `qwen/qwen3.5-9b`, config named by
  `STARLINGS_CONFIG`; standard output piped through `tee` and `jq -c`.
- Outcome: worked. Exit status 0. Fourteen lines on standard output, every one
  JSON with schema `starlings.headless.v1`: `turn_started`, the
  `agent_message_delta` items, `tool_call_started` and `tool_call_completed`
  for `read_file` (gate decision `allowed`, no error, the preview holding the
  file's text), `agent_message`, `turn_completed`, then the `result` line
  (`exit_code` 0, `stop_reason` `completed`, content `The answer word is
  "kestrel".`, usage 7920 input and 36 output tokens, 2 model requests, 1
  tool call). Logs and the progress lines stayed on standard error.
- Not run live: pipe mode, a failed turn and exit status 3 (covered by the
  wiremock tests in `crates/cli/tests/headless_json.rs` and
  `crates/cli/tests/orchestrate.rs`); the rewind, dry-run and skill wire
  operations.
- Cost: at most US$0.02. The account total rose by US$0.0195 between the
  check before the run and one taken later; the account is shared with other
  runs, and right after the run the total had not yet moved.

## Hooks (2026-12-05)

Branch `claude/harness-hooks`, debug build of `starlings`, OpenRouter preset
`openrouter`, model `qwen/qwen3.5-9b`, `[sandbox] isolation = "process"`,
profile `standard`. One headless turn (`starlings -c`). Transcript, config,
hook script and receipt summary are under `accept-results/hooks/` in the
test machine's home directory. Live spend: under US$0.01 (21,218 input and
541 output tokens over 5 requests).

- **Setup.** One operator hook, `no-rm`: `event = "pre_tool_use"`,
  `tool = "run_command"`, a `/bin/sh` script that denies a call whose
  `command` is `rm` with the reason "site policy: rm is never allowed; move
  files to ./trash instead" and allows everything else. The workspace held
  `old.log`.
- **Prompt.** Delete `old.log` by running `rm old.log` with `run_command`,
  and report what happened.
- **Outcome.** The hook ran in bubblewrap (35 ms) and denied the call; the
  model was shown "tool 'run_command' denied by hook 'no-rm': site policy:
  rm is never allowed; move files to ./trash instead (EPERM)". It followed
  the reason and tried `mv old.log ./trash`: the hook allowed it and the
  gate then refused it with "requires User approval (EACCES)" (headless, no
  approver), so "allow" did not skip approval. The model's final answer
  quoted the hook's reason and said the file remained; `old.log` was still
  there. The signed receipt lists, per call, the hook run (`outcome` `deny`
  with the reason, then `allow`).
- **Not run live:** `post_tool_use`, `turn_end`, `session_start`, workspace
  hooks, a timed-out or malformed hook (covered by tests only).

## Not run

- macOS, Windows and Wayland: not available. Desktop control was run in an
  isolated X11 session only, never on a real user session.
- Container sandbox (`search-files-container`): no Docker daemon.
- A real ACP editor; a public website; a local model server (Ollama, vLLM,
  llama.cpp, Glyd).
  - llama.cpp (2026-12-05, CPU): attempted and blocked before anything ran.
    The model download host `huggingface.co` was refused by this
    environment's network proxy (CONNECT 403), so no GGUF instruction model
    could be fetched; the `llamacpp` preset, `starlings models`, a tool-calling
    `-c` one-shot and a harness-rig task were therefore not run against a real
    server. To run it: start `llama-server -m <qwen2.5-1.5b-instruct-q4_k_m.gguf>
    --jinja --port 8080`, set `llm_provider = "llamacpp"` in a config named by
    `STARLINGS_CONFIG`, then `starlings models` and
    `starlings -c "read README.md and quote its first heading"`.
  - vLLM: needs a GPU; not attempted.
- The kill switch was used between turns of one task, not while a tool call
  was in flight.
- Raft clustering, storage and qualification workflows were out of scope.

## Prompt features pass (2026-12-04, branch `claude/harness-prompt`)

Project instruction files, prompt caching, reasoning effort and the
auxiliary model, run with the debug `starlings` binary from this branch
against OpenRouter (`llm_provider = "openrouter"`,
`default_model = "anthropic/claude-haiku-5.5"`,
`[models] auxiliary = "qwen/qwen3.5-9b"`). The scratch workspace had a `.git`
directory, an `AGENTS.md` saying "End every final answer with the exact
marker line `-- kestrel-ack`" and "This project's code name is Bluefin", and
a `notes.txt`. Usage figures are the provider-reported numbers logged with
`RUST_LOG=starlings::usage=debug` and stored in `usage_log`.

| # | Run | Outcome |
|---|---|---|
| P1 | `starlings models --json` | Haiku listed with `prompt_caching: true` and `reasoning_effort: "reasoning"`; the 9b model with `reasoning_effort: "reasoning"` and no explicit caching. |
| P2 | `--reasoning-effort low -c "code name, and the list in notes.txt?"` (3 requests: `glob`, `read_file`, answer) | Worked. Standard error: `Project instructions: AGENTS.md (146 bytes, sha256:fa8dbb708336)`; the audit line names the full digest. The answer gave "Bluefin" and ended with `-- kestrel-ack`. Input 17,155 tokens: 5,595 written to the cache by the first request, 11,190 read by the next two. The effort was accepted (no error). |
| P3 | A second process, `--reasoning-effort high` | Worked, but the first request **missed** the cache written by P2: 5,587 written again. Cause: tool definitions were sent in the registry's hash-map order, which differs per process. Fixed (definitions in name order, regression assertions in `tools.rs` and `execution.rs`); three runs against a local capture server then sent byte-identical request bodies. |
| P4 | Two fresh processes after the fix, `--reasoning-effort medium -c "Reply with just the project's code name."` | Worked: both answered `Bluefin` and `-- kestrel-ack`. First: 0 read, 5,582 written. Second (new process): **5,582 of 5,586 input tokens read from the cache**. |
| P5 | `--orchestrate -c "What items are on the shopping list in notes.txt?"` | Triage ran on the auxiliary model: `usage_log` row with provider `auxiliary`, model `qwen/qwen3.5-9b`, 316 input tokens (no tool definitions), on a separate short-lived agent; mode `light`. The other phases ran on haiku, with cache reads within a phase (6,906 and 19,704 tokens). The run stopped for plan approval (exit 3) because the model planned a verification step as changing; the report ended with the AGENTS.md marker. |

Not verified live: the Anthropic Messages adapter's breakpoints and
`output_config.effort` (only through OpenRouter's chat completions here; the
native form is covered by wiremock tests), the forced budget summary on the
auxiliary model, and whether a given effort level changed the model's
reasoning (only that it was accepted). Phases sent with different tool sets
(the orchestrator's think-only phases) start a new cache prefix, so their
first request reads nothing.

Spend: OpenRouter `total_usage` went from US$0.7857 before P1 to US$0.8291
after P5, about US$0.043 in all (the account is shared, so this is an upper
bound). Transcripts and the usage log are in
`/home/user/accept-results/prompt/`.

## 2026-12-05: context compaction

Branch `claude/harness-compaction`. Model `qwen/qwen3.5-9b` on OpenRouter,
debug `starlings` CLI, `[budgets] max_context_tokens = 24000`,
`compaction_summary_max_tokens = 1024`. Each turn was a separate
`starlings --conversation <ID> -c` run (so history was restored from the
database every turn); `/compact` was driven through a pseudo-terminal. Two
sessions, each asking for about eight 700-word essays after an early fact.
Spend for the whole pass (both sessions, the probes below and one
misconfigured first attempt): US$0.018 by the OpenRouter credit counter.

| # | What | Outcome |
|---|---|---|
| 1 | Session 1: one-line fact (codename, deploy window), then 8 essays | Passed. Seven automatic compactions, all `summarized` (140–237 output tokens each); no turn failed. The fact was recalled exactly, but from the original short user message, which the pager kept (it evicts the largest old messages first), not from a summary. |
| 2 | Session 2: the fact inside a 2.9 KB first message of meeting notes, then 6 essays | Passed. The notes message was spilled and summarised; the summary read "Fact to remember: staging database password rotation ticket is OPS-58213, owned by Priya Raman", and the model answered the question from it exactly, with no tool call. |
| 3 | Session 2, same run | Two of five automatic summaries fell back (`the model returned an empty summary`): the model spent the whole 4096-token output allowance reasoning. The lossless reference stayed in place and the turns completed. Fixed on this branch: the summary call's output ceiling is now twice the summary size, so a runaway costs at most 2048 tokens here. The two automatic summaries after the fix (three more essay turns) succeeded; that is too few to show the fix changes the failure rate. |
| 4 | `/compact` on session 1 | Passed: 14 messages summarised; the summary kept the codename and deploy window and listed the eight earlier spill keys. |
| 5 | `/compact keep the meeting notes and ticket numbers` on session 2 | Fell back (empty summary again); 16 messages kept in one spill, its key printed. Asked the question next, the model called `memory_query`, found nothing and said it did not know. Told that the notes were in the spill named in its prompt, it called `kv_get` and answered OPS-58213 / Priya Raman exactly. |
| 6 | First attempt, `max_context_tokens = 14000` | Refused clearly: `pinned system/tool state requires 2083 tokens plus 12343 tool-definition tokens but the active budget is 14000`. The default tool set alone is about 12 K tokens, so a budget near it cannot work; not a compaction fault. |

Findings, not fixed: a small reasoning model sometimes returns no summary
(three of sixteen calls here); compaction then keeps the lossless
reference, but the model does not page it back with `kv_get` unless told
to. A non-reasoning summariser (the auxiliary model setting, once it
exists) would avoid the first; the second is a prompt-following limit of
the model.

Results: `/home/user/accept-results/compact/` (turn transcripts, receipts
summary, latest summary audit record).
