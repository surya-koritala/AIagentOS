# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Starlings is a Rust workspace that implements a Linux-kernel-inspired runtime for managing AI agents. The mental model is the load-bearing thing here: **agents are processes, context is virtual memory, tools are files, and the kernel orchestrates them**. Every module name in `crates/kernel/src/` maps to a Linux kernel subsystem — see `docs/ARCHITECTURE.md` for the mapping table. When in doubt about where something belongs, find its Linux analogue first.

## Common Commands

```bash
# Workspace tests (CI runs exactly this — tauri-app is excluded because it needs system libs)
cargo test --workspace --exclude tauri-app

# Test a single crate / module / test name
cargo test --package starlings-kernel
cargo test --package starlings-kernel execution            # filter by name substring
cargo test --package starlings-adapters
cargo test --package integration-tests           # property + e2e tests in tests/src/

# Lint / format (CI gates on fmt; clippy is continue-on-error but treats warnings as errors locally)
cargo fmt --all -- --check
cargo clippy --workspace --exclude tauri-app -- -D warnings

# Run the headless agent CLI (binary is `starlings`, not `starlings-cli`)
cargo run --package starlings-cli                          # interactive REPL
cargo run --package starlings-cli -- -c "do something"     # one-shot
cargo run --package starlings-cli -- --conversation <ID>   # resume
echo "input" | cargo run --package starlings-cli -- "prompt"  # pipe mode

# Tauri desktop app (requires libgtk-3-dev, libwebkit2gtk-4.1-dev, libayatana-appindicator3-dev, librsvg2-dev on Linux)
cd crates/tauri-app/ui && npm install && npx vite build
cargo build --package tauri-app

# Benchmarks (package is `os-benchmark`; bin names use hyphens, not underscores)
cargo run --package os-benchmark --bin os-benchmark
cargo run --package os-benchmark --bin stress-test
```

LLM provider config is via env vars (see `.env.example`) and the `[provider]` config table; Azure OpenAI is the default. Other supported providers include `openai`, `anthropic`, `local` (Ollama), `vllm`, the generic `openai-compatible`, and its presets `glyd`, `openrouter`, `llamacpp` (see `docs/PROVIDERS.md`). `starlings models` lists what the configured provider reports. The CLI reads `config.llm_provider` to decide which adapter to register — see `crates/cli/src/main.rs` `register_providers`.

## Architecture

### Workspace layout

```
crates/
  kernel/      # The OS kernel — 50+ modules, each maps to a Linux subsystem
  adapters/    # LLM provider adapters (Azure OpenAI, OpenAI, Anthropic, local Ollama)
  resources/   # Resource providers (filesystem, network, application)
  harness/     # User-space orchestrator (package `starlings-harness`): understand → plan → report → approval
  harness-server/ # Conversation hub (package `starlings-harness-server`): hosts threads/turns/server requests and the orchestrator for every surface
  cli/         # `starlings` binary — terminal client on the conversation hub; also `starlings acp`
  tauri-app/   # Desktop app (Rust backend + Svelte/Vite frontend)
tests/         # Property-based + e2e tests (proptest, wiremock); package name `integration-tests`
benchmarks/    # OS-level benchmarks + SWE-bench harness
examples/      # CLI usage examples
```

### Kernel orchestrator

`AgentKernelImpl` in `crates/kernel/src/lib.rs:667` is the wired root object that owns every subsystem (`agent_manager`, `scheduler`, `context_manager`, `permission_manager`, `sandbox_manager`, `ipc`, `observability`, `connector`, `resource_broker`, `tool_registry`, `rate_limiter`, `cgroups`, `syscall_gate`). Constructors:

- `AgentKernelImpl::new()` — in-memory SQLite, used by tests
- `AgentKernelImpl::with_db_path(path)` — persistent SQLite at a chosen path
- `AgentKernelImpl::from_config(&config)` — reads `config.data_dir` and persists to `starlings.db` (a pre-rename data directory that only has `agent_os.db` keeps using it in place; always derive the path with `storage::resolve_database_path`, never by joining the filename yourself)

The documented top-level entry points are the free functions `kernel::boot(&config)` and `kernel::boot_in_memory()` (lib.rs): they build the kernel **and** call `AgentKernelImpl::start_runtime()`, which spawns the scheduler observer that publishes the CFS pick into procfs as `current_agent`. Token-rate windows use durable fixed epochs and therefore do not need an in-process reset timer. `from_config`/`new` do *not* start the runtime themselves. The CLI, Tauri app, and `starlings-server` intentionally construct from config and then call `start_runtime`; new entry points must use `boot()` or perform that same explicit startup.

Agent creation flows through `create_agent_full`, which *admits* the agent to the priority `scheduler` (non-blocking — `scheduler.admit`) and enqueues it into the CFS run queue. Admission is to the *system*, not the CPU: a freshly-created agent isn't executing, so creation never blocks on the concurrency gate (this is the #38 fix — previously creation called the blocking `schedule()`, so the 11th live agent stalled ~10s then failed with `QueueFull`). The agent is marked `Running` only for the duration of each turn in `send_message` (`set_running`/`set_queued`), so `running_agents` reflects real concurrency; concurrent *execution* is bounded by the `rate_limiter` (`budgets.max_concurrent`, default 3). The blocking `AgentScheduler::schedule` / `MAX_CONCURRENT_AGENTS = 10` machinery remains as a standalone primitive but is no longer on the creation path.

When adding a new subsystem, wire it through `AgentKernelImpl::with_context_manager`. The CLI and Tauri app both go through this orchestrator — never instantiate subsystems directly in entry points.

### The syscall gate (load-bearing OS layer)

`crates/kernel/src/syscall_gate.rs` is the **chokepoint that makes declarations, namespaces, capabilities, MAC, approvals, and cgroup membership load-bearing**. Every executable tool call from `AgentExecutor`, the syscall wire, and MCP passes through `ToolRegistry::authorize_and_acquire_call` into the combined declaration-aware gate, which runs these checks in order (first failure wins):

0. **Declaration check** — the tool must have a validated security declaration; unknown or undeclared tools fail closed.
1. **Namespace visibility** — if the tool is tagged with a namespace, the calling agent must be a member; `NotInNamespace` otherwise. Untagged tools are global.
   - **Run mode (lockdown)** — an agent in research mode (see Harness below) may only call tools whose declaration is read-only until its plan is approved; `ChangeRequiresPlanApproval` otherwise. Agents with no run mode are unaffected. This stage runs before the capability check, so no capability lifts it.
   - **Skill restriction** — after an agent turn loads a skill that is restricted (untrusted skills by default, see `docs/SKILLS.md`), tools that are not read-only and not declared by the skills loaded in that turn are denied until the turn ends; `OutsideSkillDeclaration` otherwise. It only narrows: loading a skill never adds a capability, approval, MAC rule or run mode.
2. **Capability check** — the validated declaration supplies the required capabilities (for example, `http_get` requires `CAP_NET_ACCESS`); `MissingCapability` otherwise.
3. **MAC check** — `MacEngine::check(pid, action, resource)`; `MacDeny` if the policy returns Deny.
   - **Hooks** — when operator hooks are configured, `ToolRegistry::authorize_and_acquire_call` runs matching `pre_tool_use` hooks only after a side-effect-free evaluation shows every stage before approval admits the call, then runs the full gate anyway; a hook can only deny (`HookDenied`), never approve (`crates/kernel/src/hooks.rs`, `docs/HOOKS.md`).
4. **Approval check** — tools with a non-`None` approval policy require an exact, single-use grant.
5. **Cgroup membership and concurrent-slot admission** — the registered hierarchy must be available and consistent; the returned RAII guard is held through binding execution.

Tool authorization does **not** charge provider tokens: its payload estimate is compatibility input only. Durable cgroup token reservations and reconciliation happen on the LLM-provider path.

`ToolRegistry::authorize_call` and `SyscallGate::check_tool_call_declared` are authorization-only compatibility APIs. They do not reserve concurrent capacity and must not be used as execution entry points.

The gate maintains a translation table from kernel `Uuid` agent IDs to `agent_struct::AgentId` (u64 "PIDs") so the older OS-style subsystems (which use u64) can talk to the newer kernel orchestrator (which uses Uuid) without either side changing. Capabilities are derived from the `permission_profile` string at agent creation via `caps_for_profile` in `lib.rs`. The contract is locked by the `tests/src/os_enforcement.rs` and `tests/src/gate_adversarial_props.rs` suites (declaration/namespace/capability/MAC/approval/membership ordering, namespace isolation for both tools and IPC, provider-quota separation, and scheduler `pick_next` honoring nice values) — if those tests fail, the OS framing is broken.

When adding a new tool, **classify it in `syscall_gate::classify_tool`** so it inherits the right action label and capability requirement. Don't bypass the gate from new code paths.

### Harness (user-space orchestrator)

`crates/harness` drives one request through Triage → Understand → DefineDone → Plan → Research → Report → AwaitApproval → Execute → Verify → Final (see `docs/HARNESS.md`). It is user space: it talks to the kernel only through `harness::KernelPort`, and it must stay out of the kernel crate. The rule it exists for, **research runs, changes wait for approval**, is enforced by the gate's run-mode stage (`crates/kernel/src/syscall_gate/run_mode.rs`), not by prompts: approvals are bound to `(conversation, plan_version, digest)` and never survive a plan change or a restart. Sub-agents are created with `AgentKernelImpl::spawn_supervised_agent` (`crates/kernel/src/supervisor.rs`), which attenuates capabilities and gives each its own cgroup. Session documents (`brief.md`, `done.md`, `plan.md`, `findings.md`, `decisions.md`, `log.md`) live in the agent's KV data under `session:<conversation>:` and are mirrored to `<workspace>/.starlings/session/`. After Execute, the done-contract is checked by `harness::IndependentVerifier`: file checks by harness code, `state_assertion` by a separate read-only verifier agent (`spawn_verifier_agent`) whose verdicts must cite evidence found in its own signed receipt; a failed check starts a bounded repair loop and the result is a signed verification record (`crates/kernel/src/receipt/verification.rs`). Prompts are files in `crates/harness/prompts/`. Tests use a scripted in-process model (`crates/harness/tests/suite/common.rs`); the one live-model pass and its open faults are in `docs/LIVE_ACCEPTANCE.md`.

```bash
cargo test --package starlings-harness
cargo run --package starlings-cli -- --orchestrate
```

### Conversation protocol (one runtime for every surface)

Threads, turns, typed items and server requests (`user_question`, `tool_approval`, `plan_approval`) are wire types in `crates/kernel/src/conversation.rs` (protocol 2; see `docs/PROTOCOL.md`). The kernel authorizes each operation and routes it to a registered `ConversationHost`; the host is `harness_server::ConversationHub` in `crates/harness-server`, which is user space because it runs `harness::Orchestrator` for orchestrated turns. `starlings-server` installs the hub for wire clients (SDK `ThreadClient`, TUI, desktop). **The `starlings` CLI no longer builds its own `AgentExecutor`**: it installs the same hub in process and drives it through `crates/cli/src/session.rs::run_turn`, so a direct turn is the kernel's `send_message` path with its budgets, receipts and gate. `starlings acp` (`crates/cli/src/acp/`, ACP protocol version 1, see `docs/ACP.md`) is another client of the hub.

Rules that must hold: a turn pauses to ask only for the request kinds its client declared (`ClientCapabilities`; all-false is the unchanged headless behaviour); only `conversation::authorize_answer` decides who may answer, and `approve_tool_call` stays off the wire and off MCP so an agent can never approve its own call; an approved call still goes through `authorize_and_acquire_call`. Each surface crate exports `surface_capabilities()`; `tests/src/surface_parity.rs` renders `docs/PARITY.md` from them (regenerate with `STARLINGS_UPDATE_PARITY=1`).

```bash
cargo test --package starlings-harness-server     # wire, authorization, reconnect, orchestrator-over-wire
cargo test --package starlings-cli --test acp
```

### Linux → Starlings mapping (load-bearing convention)

| Module | Role |
|---|---|
| `agent_struct`, `agent`, `agent_syscalls` | task_struct + fork/exec/signals |
| `cfs`, `scheduler` | CFS-style fair scheduling with vruntime/nice |
| `context`, `context_paging` | Virtual memory: token budgets, LRU eviction, OOM kills lowest-priority agent |
| `tools`, `tool_descriptors`, `mount_table`, `custom_tools` | VFS: tools are files, descriptors mount at paths |
| `ipc` | Inter-agent messaging + delegation, broker-routed; agent discovery is via the agent directory (`discover_agents`). (Raw socket/pipe primitives were unwired scaffold and removed — `IpcManager` is the live path.) |
| `mac`, `permissions`, `namespaces`, `sandbox`, `cgroups` | Security: SELinux-style MAC, capabilities, isolation |
| `overlay` | Overlay mount in a private mount namespace: a write-capable sub-agent's private workspace copy (`SubagentSpec::private_workspace`), returned to the parent as an `apply_patch` envelope, never merged by the kernel |
| `hooks` | LSM/audit hooks in the syscall path (decided in user space like `seccomp` user notification): operator programs run in the process sandbox before/after tool calls, at turn end and session start; can only deny (`docs/HOOKS.md`) |
| `init_system`, `starlingsctl`, `agentps` | systemd-style service files + dependency ordering |
| `syscall_interface` | Numbered syscalls with errno + capability checks |
| `procfs`, `observability`, `event_loop` | /proc filesystem + audit logging |
| `agentpkg`, `package`, `marketplace` | apt-like package manager |
| `skills` | Loadable modules with module signing: signed, declared procedures loaded as data |
| `execution`, `planning`, `editing`, `delegation` | The think→act→observe loop and multi-agent delegation |
| `connector`, `mcp`, `github`, `database` | External-system integrations |

The mapping isn't cosmetic — module boundaries, naming, and even error semantics deliberately echo the Linux kernel. Don't introduce abstractions that break the mapping; if a feature has no Linux analogue, that's a signal to reconsider where it should live.

### Persistence

State persists through `SqliteContextManager` (`crates/kernel/src/context.rs`) using bundled `rusqlite`. Both the `starlings.db` schema and conversation/message structures are owned there — don't open separate SQLite handles elsewhere in the kernel.

### LLM adapters

Each adapter in `crates/adapters/src/` implements `LlmProviderAdapter` (defined in `kernel::connector`). Adapters are registered into the kernel via `kernel.register_provider(Arc::new(adapter))`. Streaming is centralized in `crates/adapters/src/streaming.rs`. Adapter tests use `wiremock` (see `*_tests.rs` siblings) — never hit real APIs from tests.

### Testing strategy

- **Unit tests** live next to source under `#[cfg(test)]`.
- **Property tests** live in `tests/src/*_props.rs` using `proptest` — these encode correctness invariants (lifecycle, scheduler fairness, permission monotonicity, etc.). When changing a subsystem, run/extend the matching `*_props.rs` file.
- **E2E tests** live in `tests/src/e2e_pipeline.rs` and exercise the full kernel through `wiremock`-backed adapters.
- The `tests/` crate is named `integration-tests` (see `tests/Cargo.toml`).

## Conventions

- **Conventional Commits** are required (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`).
- **License**: Apache-2.0 (see `LICENSE` and `NOTICE`). Releases up to v0.3.0 were AGPL-3.0-only.
- **Rust toolchain**: MSRV 1.97; `rust-toolchain.toml` pins CI/local work to
  Rust 1.97.1.
- **Workspace deps**: shared versions live in the root `Cargo.toml` `[workspace.dependencies]` table; member crates should reference them via `workspace = true` rather than pinning their own versions.
- **Desktop CI**: the default workspace test excludes `tauri-app` because it
  needs platform UI libraries. A separate blocking matrix runs Tauri Clippy on
  Linux, macOS, and Windows, while the Svelte job rejects compiler/type/a11y
  warnings and high/critical npm advisories.
