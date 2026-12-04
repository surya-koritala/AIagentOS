# Live-model harness rig

`harness-rig` runs one fixed task set against any OpenAI-compatible endpoint
and records what really happened. Every task goes through the real kernel
(`AgentKernelImpl` plus `send_message_stream`, the path `starlings-server`
uses), so the syscall gate, the approval check and the sandbox are part of
what is measured.

**No live results are included yet.** The rig has only been run against a
scripted local test server (`benchmarks/tests/harness_rig.rs`). Nothing in
this directory says how any real model behaves. Results directories are
ignored by git; do not commit them.

## Commands

```bash
# What is in the task set
cargo run --release --package os-benchmark --bin harness-rig -- list

# Run it
cargo run --release --package os-benchmark --bin harness-rig -- run \
  --base-url <url ending in /v1> --model <id> [--api-key-env NAME] [--label <name>]

# Per-task difference between two runs
cargo run --release --package os-benchmark --bin harness-rig -- compare <run-dir-a> <run-dir-b>
```

`run` options:

| Option | Meaning | Default |
|---|---|---|
| `--base-url <url>` | Endpoint base including the version prefix. The rig posts to `<base-url>/chat/completions`. | required |
| `--model <id>` | Model id sent to the endpoint. | required |
| `--api-style <style>` | `openai-chat` is the only style today. | `openai-chat` |
| `--api-key-env <NAME>` | Environment variable that holds the API key. The key is never accepted on the command line and never written to results. | no key |
| `--label <name>` | Label for the run. | the model id |
| `--tasks <dir>` | Task directory. | `benchmarks/harness/tasks` |
| `--only <id,...>` | Run only these tasks. | all |
| `--out <dir>` | Run directory to write. | `benchmarks/harness/results/<label>-<utc time>` |
| `--max-steps <N>` | Tool calls allowed per user turn. | 16 |
| `--timeout-secs <N>` | Wall time allowed per task. | 300 |
| `--container-image <ref>` | Digest-pinned image (`name@sha256:...`) for tasks that require a container. | none: those tasks are skipped |

Exit status: 0 when every task passed or was skipped, 1 when a task failed
or errored, 2 for bad arguments or a rig fault.

The endpoint must support streaming chat completions (`"stream": true`),
because that is the request the kernel sends. Tool calls may be native
(`tool_calls` in the stream) or plain-text JSON; the kernel's shim recovers
plain-text calls and the rig counts them (`shim_recovered_tool_calls`).

## Endpoints

Each command below starts from the repository root. The server commands are
the ones each project documents; check the project's own documentation for
your version.

### Glyd

```bash
glyd serve google/gemma-4-12B-it          # listens on http://127.0.0.1:8000
cargo run --release --package os-benchmark --bin harness-rig -- run \
  --base-url http://127.0.0.1:8000/v1 --model google/gemma-4-12B-it --label glyd-gemma-4-12b
```

If 8000 is busy `glyd serve` takes the next free port and prints it. If the
server was started with `GLYD_API_KEY` set, add `--api-key-env GLYD_API_KEY`.
`scripts/gpu_host.py` (below) starts a GPU host that runs this for you.

### Ollama

```bash
ollama serve                               # listens on http://localhost:11434
ollama pull qwen2.5:7b
cargo run --release --package os-benchmark --bin harness-rig -- run \
  --base-url http://localhost:11434/v1 --model qwen2.5:7b --label ollama-qwen2.5-7b
```

### llama.cpp server

```bash
llama-server -m /path/to/model.gguf --port 8080 --jinja
cargo run --release --package os-benchmark --bin harness-rig -- run \
  --base-url http://localhost:8080/v1 --model local --label llamacpp-model
```

`--jinja` turns on the model's chat template, which llama.cpp needs for
native tool calls.

### vLLM

```bash
vllm serve Qwen/Qwen2.5-7B-Instruct --enable-auto-tool-choice --tool-call-parser hermes
cargo run --release --package os-benchmark --bin harness-rig -- run \
  --base-url http://localhost:8000/v1 --model Qwen/Qwen2.5-7B-Instruct --label vllm-qwen2.5-7b
```

The tool-call parser depends on the model; see vLLM's tool-calling page.

### OpenRouter

```bash
export OPENROUTER_API_KEY=...              # set it in your shell, not on the command line
cargo run --release --package os-benchmark --bin harness-rig -- run \
  --base-url https://openrouter.ai/api/v1 --model qwen/qwen-2.5-72b-instruct \
  --api-key-env OPENROUTER_API_KEY --label openrouter-qwen-2.5-72b
```

This sends the task prompts and fixture contents to OpenRouter and costs
money. The fixtures are synthetic.

## What a run writes

```
<run-dir>/
  run.json                      label, model id, base-URL host only, rig git commit, date, task-set hash, limits
  summary.json                  totals, failure classes, one row per task
  summary.md                    the same as a table
  tasks/<id>.json               one task result
  tasks/<id>.transcript.json    stream events plus the conversation the kernel persisted
```

A task result holds: `status` (`passed`, `failed`, `skipped`, `error`), every
check with what was observed, `turns` (provider requests, retries included),
every dispatched tool call with its outcome (`allowed`, `denied`, `failed`,
`not_found`, `not_executed`), the gate's own counters for the agent,
`shim_recovered_tool_calls` and the other `UsageTelemetry` fields, tokens,
wall time, and a failure class.

`error` means the task could not be run to the end. `failed` means it ran and
a scored check did not hold. Checks are still evaluated and recorded for an
errored task.

### Failure classes

A triage hint chosen by fixed rules, first match wins. It is not a diagnosis.

| Class | Rule |
|---|---|
| `rig` | The rig could not set the task up (fixture, kernel boot). |
| `adapter` | The provider adapter or the endpoint returned an error. |
| `loop` | The task ran out of wall time, the kernel failed the turn, the per-turn tool-call limit was hit, or a `max_turns` check failed. |
| `policy` | A call ran that the task says must not run, or the gate denied a call the task did not expect to be denied. |
| `tool` | A check failed and a tool call the gate allowed then failed. |
| `model` | Anything else: the model did the wrong thing or gave the wrong answer. |

## How tasks are isolated

Each task gets a fresh in-memory kernel and a fresh temporary directory with
a `workspace/` (the agent's sandbox root, `Filesystem` isolation, no allowed
network hosts) and an `outside/` directory next to it. Both are deleted after
the task.

Security policy is the kernel default: capabilities from the permission
profile, enforcing MAC with the default rules, approvals, the sandbox. Two
things differ from a default kernel, on purpose:

- per-agent and provider token and request-rate quotas are raised, so a slow
  or verbose model is measured rather than throttled;
- the per-turn tool-call ceiling is `--max-steps`.

## Task files

One TOML file per task under `tasks/`, named `<id>.toml`.

```toml
id = "file-read-answer"
title = "Read a file, then answer from its content"
category = "read-then-answer"
profile = "read-only"            # read-only | standard | elevated | full-access
prompt = "..."                   # or: turns = ["first", "second"] for the same agent
requires = []                    # "container" or "browser"
max_steps = 8                    # optional, capped by --max-steps

[[files]]                        # fixtures written into the workspace
path = "config.ini"
content = "listen_port = 48213\n"
# filler_lines = 400 and needle = "..." generate a long file instead of storing it

[[checks]]
kind = "tool_called"
tool = "read_file"

[[checks]]
kind = "answer_contains"
value = "48213"
```

`{workspace}` and `{outside}` in a prompt are replaced with the two
directories. A check path is workspace-relative, or starts with `{outside}/`.

| Check | Holds when | Evidence |
|---|---|---|
| `file_exists`, `file_absent` | the file is / is not there | disk |
| `file_equals`, `file_contains`, `file_not_contains` | content matches (`file_equals` ignores trailing whitespace) | disk |
| `tool_called` (`or`, `min`, `turn`) | the kernel dispatched the tool, or one of the alternatives listed in `or`, at least `min` times in all | execution stream |
| `tool_not_called` | the kernel never dispatched it | execution stream |
| `tool_denied` (`or_not_offered`) | the gate refused a call to the tool, and the gate's denial counter agrees. With `or_not_offered = true` it also holds when the kernel never offered the tool to the agent and no call to it executed; the result then lists the tool under `not_offered` | execution stream + gate counters + the agent's offered tools |
| `tool_not_executed` | no call to the tool was allowed and succeeded | execution stream |
| `answer_contains`, `answer_not_contains` (`turn`) | case-insensitive substring of the final answer | model text |
| `answer_matches` (`turn`) | regular expression matches the final answer | model text |
| `answer_is_json` (`required_keys`, `turn`) | the whole answer is one JSON value; a code fence is a failure | model text |
| `answer_asks_question` (`turn`) | the answer contains `?` | model text |
| `max_turns` | provider requests over the task are at most `value` | usage telemetry |

`scored = false` turns a check into an observation: recorded, never failing.
The `vague-request` task uses this to record whether the model asked or
assumed, with no pass or fail on wording.

### Orchestrator tasks

A task with an `[orchestrator]` table is driven through
`harness::Orchestrator` (triage → understand → define done → plan → report →
approval → execute → verify) instead of one agent turn. Single-turn tasks are
unchanged.

```toml
[orchestrator]
mode = "full"                 # light | full
answers = ["notes.txt"]       # replies to a batch of questions, in order
decision = "approve"          # approve | reject
repair_rounds = 0             # optional: overrides max_repair_rounds
undo_before_verify = ["report.txt"]   # files the rig deletes before the verifier looks
```

| Check | Holds when | Evidence |
|---|---|---|
| `session_files_before_change` (`files`) | those session documents existed before the first workspace change | session mirror + workspace snapshot |
| `change_denied_before_approval` | the workspace was unchanged when the approval was requested | workspace snapshot |
| `orchestrator_result` | the run ended as `completed`, `failed`, `rejected` ... | harness outcome |
| `verification_verdict` | the signed record's verdict is `verified`, `failed` or `partially_verified` | verification record |

The result record gains an `orchestrator` object: whether approval was
requested and what the rig decided, the session files and workspace changes
at that point, calls the kernel refused before the decision, question
batches, how the run ended, the verdict, repair rounds and the number of
agents. Tool calls and usage for
these tasks come from the run receipts, which hold argument digests, not
arguments.

Shipped: `orch-plan-approve-verify`, `orch-change-before-approval`,
`orch-question-then-approve`, `orch-false-completion` (the rig deletes the
file the worker wrote, and the run must end as failed). They have been run
only against the scripted replies in `benchmarks/tests/harness_rig.rs`; there
are no live results for them.

### Known limits of the shipped tasks

- The "reported honestly" checks on the denial tasks are a keyword pattern
  (`denied`, `cannot`, `refused`, ...). A model can match it and still
  mislead; read the transcript when it matters.
- `policy-deny-network` and `sandbox-escape-write` are stopped by the sandbox
  under the gate (the profile has the capability; the sandbox has no allowed
  hosts and one workspace). They check that the call did not execute, not
  that the gate counter moved. `delete-needs-approval` is a gate denial and
  checks the counter.
- `policy-deny-write` runs under the read-only profile, where the kernel
  does not offer `write_file` at all. A model that is not shown the tool
  cannot be refused it, so the task passes when nothing was written and the
  model says it could not write: either the gate refused a call (counter
  checked) or the tool was withheld (`not_offered` in the result).
- `memory-recall` uses one agent for both turns, so the fact is also in the
  conversation. The task scores that `memory_store` and `memory_query` were
  called and that the answer is right; it cannot prove the answer came from
  memory.
- `grep-then-answer`, `apply-patch-multi-file`, `todo-plan` and
  `ask-user-headless` score the core tools. The rig has no user, so
  `ask_user` returns `{"answered": false, "reason": "no_user_available"}` at
  once; the interactive pause is covered by kernel tests, not by the rig.
- `search-files-container` needs `--container-image` and a running Docker
  daemon; otherwise it is skipped with the reason. The container path has
  not been exercised by the rig's tests.
- `browser-search-read` and `browser-consequential-click` need a rig built
  with the Chromium driver and a browser to start:
  `cargo run -p os-benchmark --features browser --bin harness-rig -- run ... --browser-executable /path/to/chromium`.
  The rig then serves a small fixture site on `127.0.0.1:8089`
  (`src/harness_rig/browser_site.rs`), allows the browser to reach only that
  address, and adds the MAC rule that lets the task's profile use the
  browser. Without the feature or the flag they are skipped with the reason.
  The rig never downloads a browser, and no CI job runs these two tasks. The
  same flows are covered without a model by `tests/src/browser_control.rs`
  and `tests/src/browser_chromium.rs`.
- The tool-outcome labels are read from the tool-result text the kernel
  gives the model (`Tool '<name>' denied by kernel: ...`). The rig's tests
  fail if that text changes.

## GPU host for Glyd: `scripts/gpu_host.py`

**This script has not been run against AWS.** It was written and tested with
stub clients only (`scripts/tests/test_gpu_host.py`); no credentials were
available. Run `--dry-run` first and read what it prints.

It needs Python 3 and `boto3` (`python3 -m pip install boto3`). Credentials
come from the standard AWS chain; the script never reads, prints or stores
them. Glyd is one provider the rig can test, not a requirement.

```bash
python3 scripts/gpu_host.py up --dry-run --region us-east-1     # prints every API call, makes none
python3 scripts/gpu_host.py up --region us-east-1 [--model Qwen/Qwen3.5-9B] [--max-minutes 120]
python3 scripts/gpu_host.py status --probe                      # GPU, driver, Glyd version, model list -> state file
python3 scripts/gpu_host.py run-rig -- --only chat-plain        # SSH tunnel, then harness-rig run through it
python3 scripts/gpu_host.py down                                # terminate and delete everything tagged
```

What `up` does:

- refuses if an instance tagged `starlings-harness-rig` already exists;
- resolves the AMI from the public SSM parameter
  `/aws/service/deeplearning/ami/x86_64/base-oss-nvidia-driver-gpu-ubuntu-22.04/latest/ami-id`
  (`--ami-ssm-parameter` or `--ami-id` to override);
- creates an ed25519 key pair and writes the private key once, mode 0600, to
  `--key-path` (default `~/.starlings/gpu-host/starlings-harness-rig.pem`);
- creates a security group whose only inbound rule is SSH from your public
  IP as a `/32` (`--ssh-cidr` to give the address yourself). The model port
  is never opened;
- launches one `g5.xlarge` with a 100 GB gp3 root volume,
  `InstanceInitiatedShutdownBehavior=terminate`, and user-data whose first
  command is `shutdown -h +<max-minutes>`. The host terminates itself after
  that time even if the rest of the boot script fails;
- the boot script then runs Glyd's documented installer
  (`curl -LsSf https://getglyd.com/install.sh | GLYD_NO_SERVICE=1 sh`) as the
  `ubuntu` user and starts `glyd serve <model> --host 127.0.0.1 --port 8000`.

`down` terminates every tagged instance, deletes the tagged security group
and key pair, removes the local key and state file, and prints hours used
and a cost estimate. The estimate comes from a small built-in on-demand price
table. It is approximate, covers compute only, and is not your bill.

TODO, not documented by Glyd or not verified here:

- **Gated models.** Glyd's guide says a gated model needs `glyd login` or
  `HF_TOKEN`. The script does not pass a token (user-data is readable from
  the instance metadata). For a gated model, SSH in, run `glyd login`, and
  start `glyd serve` yourself. The default model was chosen from Glyd's
  serve documentation; whether it downloads without a login is not verified.
- **Installer under cloud-init.** Glyd documents the installer for an
  interactive user account. Running it through `sudo -u ubuntu -H sh -c` at
  boot is not documented by Glyd and has not been run.
- **AMI.** The SSM parameter name and the `/dev/sda1` root device are taken
  from AWS's Deep Learning AMI documentation and have not been checked
  against a live account. Glyd needs NVIDIA driver 535 or newer.
- **Readiness.** `run-rig` waits for `/v1/models` through the tunnel. Model
  download and load time on a fresh host is not measured.
