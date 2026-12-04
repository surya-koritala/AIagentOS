<p align="center">
  <img src="docs/assets/system-map.jpg" alt="Starlings system map: entry surfaces flow through the ToolRegistry, mandatory SyscallGate checks, ResourceBroker, and then host resources" width="100%">
</p>

<p align="center"><em>Deterministically rendered from <a href="docs/assets/system-map.html">HTML/CSS source</a>; the flow mirrors the public authorization path in this repository.</em></p>

<h1 align="center">Starlings</h1>

<p align="center">
  <strong>A Rust runtime that governs AI agents like an operating system governs processes.</strong>
</p>

<p align="center"><em>Formerly AI Agent OS.</em></p>

<p align="center">
  <a href="https://github.com/surya-koritala/starlings/actions"><img src="https://github.com/surya-koritala/starlings/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="https://github.com/surya-koritala/starlings/releases/latest"><img src="https://img.shields.io/github/v/release/surya-koritala/starlings?display_name=tag" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="Apache-2.0 license"></a>
  <img src="https://img.shields.io/badge/Rust-workspace-f46623?logo=rust" alt="Rust workspace">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="ROADMAP.md">Roadmap</a> ·
  <a href="docs/capabilities.toml">Capability evidence</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

> [!IMPORTANT]
> **v0.3.0 is the latest stable release. v0.4.0-rc.1 is the restricted
> Ubuntu 22.04 x86_64 CLI candidate and is not a production-qualified v1.0
> application.** Trust that candidate only when its
> [GitHub prerelease](https://github.com/surya-koritala/starlings/releases/tag/v0.4.0-rc.1)
> contains all five signed qualification reports and every artifact described
> in the [verification and install guide](docs/LINUX_CLI_RC.md). Publication is
> blocked until the
> [Phase 1 evidence campaign](docs/PHASE1_PROMOTION_QUALIFICATION.md)
> authenticates and binds the exact provider, GGUF, recovery, deletion, soak,
> SLO, and game-day workflow results.
> Remaining security,
> isolation, recovery, provider, UX, and release-governance work is tracked in
> the [production roadmap](https://github.com/surya-koritala/starlings/issues/105).
> Use [CHANGELOG.md](CHANGELOG.md) to distinguish stable, candidate, and
> unreleased behavior.

See the [platform and installation evidence matrix](docs/SUPPORTED_PLATFORMS.md)
for exact native targets, runtime dependencies, candidate asset names, and
verification commands. The stable release currently has no downloadable binaries;
native ARM CI evidence does not yet establish a public installer support promise.

## What is Starlings?

Starlings is a user-space control plane and runtime for long-lived AI agents.
It creates agents, schedules their work, bounds context and resource use,
brokers communication, persists state, and authorizes tool calls outside the
language model.

Starlings is the agent layer; it does not run models. Inference belongs to an
engine such as [Glyd](https://github.com/surya-koritala/Glyd), which loads a
model and serves tokens over an HTTP API. Starlings talks to that API (or to a
hosted provider) and owns everything around the model call: the agent loop,
tools, policy checks, budgets, memory and audit. Neither project links the
other's code.

It is **not** a chatbot, a Linux distribution, a bootable kernel, or a replacement
for the host operating system. The Linux analogy describes its responsibility:
agents are treated like governed processes, while Linux, macOS, or Windows still
provides the actual host kernel and isolation primitives.

## Why an OS layer?

Running one agent is straightforward. Running many agents with different
permissions, budgets, workspaces, lifecycles, and communication boundaries
requires a shared governance layer.

Starlings provides:

- **Process management** — create, pause/resume, checkpoint, stop, and kill agents
- **Fair scheduling** — cooperative, CFS-inspired weighted turn admission
- **Context management** — per-agent/tenant/kernel active and durable bounds, verified spill references, explicit backpressure
- **Logical isolation** — tenant ownership, namespaces, cgroup-style quotas, and sandbox identities
- **Security** — fail-closed tool declarations, MAC policies, capabilities, approvals, and audit logging
- **IPC** — inter-agent messaging, delegation, and discovery (broker-routed via `IpcManager`)
- **Service supervision** — validated dependency graphs, durable ownership/history, health-driven restart/backoff, and atomic rolling reload
- **Packages** — signed archives, tenant trust roots, deterministic dependency locks, and transactional installs
- **LLM and memory backends** — typed provider failures, bounded resilient routing, actual provider/model accounting, and versioned semantic memory

> [!CAUTION]
> Capability-mediated workspace and HTTP isolation is public-API E2E tested.
> Digest-pinned Linux containers are live-qualified on a rootless daemon for
> breakout prerequisites, cancellation, and crash cleanup. Native host
> processes, unisolated browsers/peripherals, outbound host MCP, and
> macOS/Windows process containers are explicitly unsupported for untrusted
> agents and fail closed. See the
> [sandbox qualification contract](docs/SANDBOX_QUALIFICATION.md); independent
> penetration testing remains tracked by
> [#127](https://github.com/surya-koritala/starlings/issues/127).
> Signed packages are engineering-qualified; the project-wide independent
> penetration test and v1 release decision remain tracked by
> [#127](https://github.com/surya-koritala/starlings/issues/127).

## See governance in action

<p align="center">
  <img src="docs/assets/governance-demo.gif" alt="Real Starlings terminal demo showing capability, quota, namespace and MAC enforcement with four violations contained" width="100%">
</p>

The animation is generated from the real keyless demo—not a mocked interface.
It boots the kernel, creates five agents, contains capability, quota, namespace,
and MAC violations, records the audit decision, and proves compliant agents keep
running. Reproduce it without an API key, model, or network connection:

```bash
cargo run --package os-benchmark --bin governance-demo --locked
```

Durable pause/resume semantics and their hosted-provider limitations are
documented in [docs/CHECKPOINTS.md](docs/CHECKPOINTS.md).
Durable agent cloning, capability attenuation, fresh workspace/handle semantics
and explicit retry reconciliation are documented in
[docs/DURABLE_EXECUTION_HISTORY.md](docs/DURABLE_EXECUTION_HISTORY.md).
The scheduling states, fairness unit, queue bounds, and Linux EEVDF differences
are documented in [docs/SCHEDULER.md](docs/SCHEDULER.md).
The token estimate, pinned-state, durable spill, page-in, and backpressure
contract is documented in [docs/CONTEXT_PRESSURE.md](docs/CONTEXT_PRESSURE.md).
The tenant-safe live snapshot used by the SDK, `starlingsctl`, TUI, and desktop is
documented in [docs/OPERATIONS_API.md](docs/OPERATIONS_API.md). The focused TUI
and desktop Operations views expose scope-safe agent enforcement and context
pressure, provider health, loaded packages, services, tunables, and gate
counters; protected sections are shown as unavailable rather than fabricated.
The TUI and desktop also list tenant-installed signed packages and can
install/upgrade, run, roll back, or remove them through the same public client.
Rollback and removal freeze the displayed version and digest, require exact
`version|name` confirmation, and fail if the package changes before
confirmation. TUI message turns stream without blocking operator refreshes;
press `C` to cancel the exact active request. Stream, cancellation, and ordinary
operator work use separate authenticated public-wire connections, and the TUI
bounds both its pending event projection and retained output.
Press `g` to load durable checkpoints for the selected agent, `(`/`)` to select
one, `e` to resume it explicitly, or `K` to delete it only after typing the full
frozen checkpoint ID. These operations use the same authenticated public
`KernelClient` path as `starlingsctl` and the desktop client.
Press `A` in the TUI, or use **Load audit** in the desktop Operations view, to
load bounded node-control, cluster-membership, and certificate-rollout history.
These are sequential system-only public API reads, not an atomic snapshot;
failed refreshes retain the last successfully loaded projection, and
cluster-only history is explicitly unavailable when the single-node runtime
does not own replicated cluster authority.
Declarative service boot ordering and the current supervision boundary are in
[docs/SERVICES.md](docs/SERVICES.md).

## Quick Start

### Three commands: a terminal agent on Linux

Install, point it at any OpenAI-compatible model endpoint (a local llama.cpp,
Ollama or vLLM server, OpenRouter, Glyd, or another URL), run:

```bash
# 1. Install into ~/.local/bin. Read the script first; it verifies the
#    release's SHA-256 (and Sigstore signature when cosign is installed).
curl --proto '=https' --tlsv1.2 -fsSLO https://raw.githubusercontent.com/surya-koritala/AIagentOS/main/scripts/install.sh
bash install.sh                  # no release archive yet? bash scripts/install.sh --from-source in a clone

# 2. Configure a model (docs/QUICKSTART.md has a recipe per endpoint), then check it
starlings models

# 3. Run
starlings -c "summarize what this project does"
```

[docs/QUICKSTART.md](docs/QUICKSTART.md) has the configuration for each
endpoint, where to keep API keys, the sandbox prerequisite (bubblewrap) and
uninstalling. No model endpoint was reachable while this was developed: the
install path was run end to end, the provider recipes were not exercised
against a live endpoint.

### One command: bring up the server

The primary entry surface is `starlings-server` — a long-lived kernel exposing the
JSON syscall protocol over TCP. One command builds the image, starts it, waits
until it actually answers a syscall, and prints the reply:

```bash
./scripts/quickstart.sh
```

That brings up a running, reachable, persistent server on
`tcp://localhost:7777` with **no API keys and no Ollama required** (the
enforcement / non-LLM syscalls boot keyless). State (the SQLite DB + rendered
config) persists in the `starlings-data` volume across restarts.

Equivalent raw one-liner, plus a manual round-trip:

```bash
docker compose up -d --build starlings-server
# Send a real NodeInfo syscall and read the reply:
exec 3<>/dev/tcp/127.0.0.1/7777; printf '{"op":"node_info"}\n' >&3; head -1 <&3
# -> {"status":"node_info","agent_count":0,"running_agents":0}
```

### Manage signed agent packages

`starlingsctl` uses the authenticated public wire API for the complete signed
package lifecycle. Trust a publisher's raw Ed25519 public key, publish its
bounded `.agent` archive, install an exact version, and run it:

```bash
cargo run -p starlings-cli --bin starlingsctl --locked -- \
  --addr 127.0.0.1:7777 --token "$STARLINGS_SERVER_TOKEN" \
  package-trust-key publisher-id release-1 publisher.ed25519.pub \
  2026-01-01T00:00:00Z
cargo run -p starlings-cli --bin starlingsctl --locked -- \
  --addr 127.0.0.1:7777 --token "$STARLINGS_SERVER_TOKEN" \
  package-publish example-agent-1.0.0.agent
cargo run -p starlings-cli --bin starlingsctl --locked -- \
  --addr 127.0.0.1:7777 --token "$STARLINGS_SERVER_TOKEN" \
  package-install example-agent =1.0.0
cargo run -p starlings-cli --bin starlingsctl --locked -- \
  --addr 127.0.0.1:7777 --token "$STARLINGS_SERVER_TOKEN" \
  package-run example-agent
```

Search, fetch, list, upgrade, rollback, yank, remove, and key revocation are
also exposed. Fetch refuses to overwrite an existing output file. Revocation,
yanking, rollback, and removal require `--confirm` plus the exact target; run
`starlingsctl --help` for the full usage contract.

### Validate policy and inspect system audits

Canonical policy authoring is offline and machine-readable; it uses the same
MAC evaluator as the runtime:

```bash
starlingsctl policy-validate config/policy.toml
starlingsctl policy-explain config/policy.toml \
  --subject profile:read-only --action read --object /workspace/notes
```

Trusted system operators can inspect live gate counters and durable node or
cluster audit records through the public SDK/wire path:

```bash
starlingsctl --addr 127.0.0.1:7777 --token "$STARLINGS_SERVER_TOKEN" gate-stats
starlingsctl --addr 127.0.0.1:7777 --token "$STARLINGS_SERVER_TOKEN" node-control-audit 100
starlingsctl --addr 127.0.0.1:7777 --token "$STARLINGS_SERVER_TOKEN" cluster-membership-audit 100
starlingsctl --addr 127.0.0.1:7777 --token "$STARLINGS_SERVER_TOKEN" cluster-certificate-rollout-audit 100
```

Tenant API keys, including tenant Admin keys, cannot read these global views.
See [docs/POLICY.md](docs/POLICY.md) and
[docs/OPERATIONS_API.md](docs/OPERATIONS_API.md).

### Back up and recover persistent state

Inspect the versioned storage policy before provisioning retention and recovery.
This system-only command reports policy metadata—never live content, credentials,
or filesystem paths—and includes unresolved protection and external-system
boundaries:

```bash
cargo run -p starlings-cli --bin starlingsctl --locked -- \
  --addr 127.0.0.1:7777 --token "$STARLINGS_SERVER_TOKEN" data-inventory
```

The Compose server creates or reuses an owner-only SQLCipher key in the separate
`starlings-keys` volume, fails closed if that key cannot authenticate persistent
state, and encrypts the database, WAL, and backups. It also enables automatic
hourly integrity-verified backups in `starlings-backups`, runs one at startup,
keeps at least 24, and expires additional backups after seven days. Back up the
key volume independently: an encrypted backup intentionally does not contain
its decryption key. Inspect bounded health:

```bash
cargo run -p starlings-cli --bin starlingsctl --locked -- \
  --addr 127.0.0.1:7777 --token "$STARLINGS_SERVER_TOKEN" backup-status
```

Create a consistent backup while the server is running. The supplied path must
exactly match the server's configured `backup.root`; the server will not publish
untracked snapshots to arbitrary host paths. The operation requires trusted
system-operator access:

```bash
cargo run -p starlings-cli --bin starlingsctl --locked -- \
  --addr 127.0.0.1:7777 --token "$STARLINGS_SERVER_TOKEN" \
  backup-create /var/lib/starlings/backups nightly_2026_07_25
```

Confirmed agent, user, or tenant erasure first locks this managed root and
removes every verified backup for the installation. If any entry is unknown,
unsafe, corrupt, foreign, or cannot be opened with a configured active/retired
storage key, erasure fails before the live database is changed. Replicated or
offline-created copies remain governed by their external retention/deletion
policy.

The versioned
[external deletion and retention qualification](docs/EXTERNAL_DELETION_QUALIFICATION.md)
maps every external-system inventory entry to a configured lifecycle exercise
or an exact-configuration `not-configured` disposition. Its protected exact-RC
gate recalculates deletion timelines and requires fresh-principal absence plus
independent review. The gate is implemented, but no eligible target exercise
has been published; it does not make external deletion automatic.

For production, generate an operator signing identity once, retain the public
trust JSON in an independent recovery location, and mount the owner-only
private key into the server:

```bash
cargo run -p starlings-cli --bin starlingsctl --locked -- \
  backup-key-generate release-2026.1 \
  /etc/starlings/backup-keys/release-2026.1.pk8 \
  /srv/recovery/starlings-trust/release-2026.1.json
```

Set `STARLINGS_BACKUP_SIGNING_KEY_PATH` and
`STARLINGS_BACKUP_SIGNING_KEY_ID=release-2026.1` together. New scheduled and live
operator backups will be signed. After selecting a recovery point, create its
non-overwriting recovery anchor in a separately governed location. The
signature proves who created the backup; the anchor pins the exact signed
manifest so a different, older valid backup is rejected:

```bash
cargo run -p starlings-cli --bin starlingsctl --locked -- \
  backup-anchor-create /var/lib/starlings/backups/nightly_2026_07_25 \
  /srv/recovery/starlings-trust/release-2026.1.json \
  /srv/recovery/starlings-anchors/nightly_2026_07_25.json \
  --storage-key /etc/starlings/storage-keys/storage-generation-1.json

cargo run -p starlings-cli --bin starlingsctl --locked -- \
  backup-verify /var/lib/starlings/backups/nightly_2026_07_25 \
  --storage-key /etc/starlings/storage-keys/storage-generation-1.json \
  --require-signature /srv/recovery/starlings-trust/release-2026.1.json \
  --require-anchor /srv/recovery/starlings-anchors/nightly_2026_07_25.json

# Stop starlings-server first. The confirmation flag cannot bypass the lock.
cargo run -p starlings-cli --bin starlingsctl --locked -- \
  backup-disaster-recover \
  /var/lib/starlings/backups/nightly_2026_07_25 \
  /etc/starlings/config.toml \
  /srv/recovery/starlings-trust/release-2026.1.json \
  /srv/recovery/starlings-anchors/nightly_2026_07_25.json \
  --confirm-offline
```

Production disaster recovery consumes the exact new-host `config.toml`, derives
the destination and storage key from it, and refuses to run while a kernel owns
the destination. Keep each anchor outside its backup directory and failure
domain. The CLI rejects direct co-location, but filesystem paths alone cannot
prove independent or immutable custody.

The command keeps the old database as rollback until the restored configuration
boots the full kernel and every persisted agent is re-admitted to enforcement.

For off-host retention, publish that signed, anchor-bound backup to a versioned
S3-compatible Object Lock bucket and later fetch the exact locked versions using
the retained publication receipt. The implementation requires compliance-mode
retention and never treats the object store as a trust root. See
[`docs/REMOTE_BACKUP_QUALIFICATION.md`](docs/REMOTE_BACKUP_QUALIFICATION.md) for
the bucket policy, credentials, CLI commands, measured recovery report, and
qualification boundary. Its protected exact-RC target-service workflow retains
replayable public trust/anchor fixtures without private keys or credentials;
an actual eligible target run is still required.

Real power-loss, torn-write, and storage-device-loss proof uses the separate
[destructive storage profile qualification](docs/STORAGE_PROFILE_QUALIFICATION.md).
That protected gate recalculates the published 300-second RPO and 3,600-second
RTO objectives from externally collected, independently reviewed evidence. The
gate is implemented, but no eligible target exercise has been published; CI
fault fixtures are never presented as physical-storage proof.

If the configured database itself is corrupt and normal restore refuses to
checkpoint it, keep the server stopped and use the separate forensic path. The
expected installation UUID must come from independently retained installation
records; do not copy it blindly from the candidate backup:

```bash
cargo run -p starlings-cli --bin starlingsctl --locked -- \
  backup-corruption-recover \
  /var/lib/starlings/backups/nightly_2026_07_25 \
  /etc/starlings/config.toml \
  /srv/recovery/starlings-trust/release-2026.1.json \
  /srv/recovery/starlings-anchors/nightly_2026_07_25.json \
  5df0185b-03c3-4f1d-8026-2d99d4d82f22 \
  --confirm-offline
```

Successful recovery reports an owner-only quarantine containing the original
database and any WAL/SHM files. Treat it as sensitive forensic evidence and
securely remove it only after independently accepting the recovered state.
See [the durability runbook](docs/DURABILITY.md#corrupt-database-recovery).

To move a complete installation to a fresh database or a new storage-key
generation, stop the server and use the versioned portable format. The bundle
is intentionally plaintext and contains every durable tenant and system record,
so transport it through a trusted channel, keep its directory owner-only, and
securely remove it after the destination is verified:

```bash
cargo run -p starlings-cli --bin starlingsctl --locked -- \
  storage-portable-export /var/lib/starlings/starlings.db \
  /srv/transfer/starlings-portable \
  --storage-key /etc/starlings/storage-keys/storage-generation-1.json \
  --confirm-offline
cargo run -p starlings-cli --bin starlingsctl --locked -- \
  storage-portable-verify /srv/transfer/starlings-portable
cargo run -p starlings-cli --bin starlingsctl --locked -- \
  storage-portable-import /srv/transfer/starlings-portable \
  /var/lib/starlings-new/starlings.db \
  --storage-key /etc/starlings/storage-keys/storage-generation-2.json \
  --confirm-offline
```

Automatic backup configuration, exact durability boundaries, lower-level
offline restore, and remaining disaster-recovery work are documented in
[docs/DURABILITY.md](docs/DURABILITY.md).

Connect with the SDK or any client speaking newline-delimited JSON syscalls.
See [the public protocol contract](docs/PROTOCOL.md) for version negotiation,
machine-readable schemas, typed errors, ordered token streaming, exact-request
cancellation, framing/deadline limits, and conformance fixtures;
[docs/SERVER_QUICKSTART.md](docs/SERVER_QUICKSTART.md) covers deployment. The
desktop client's WCAG 2.2 AA target, automated gates, remaining manual
qualification, and exact-artifact release checklist are documented in
[docs/ACCESSIBILITY.md](docs/ACCESSIBILITY.md).

### From source

```bash
# Clone
git clone https://github.com/surya-koritala/starlings.git
cd Starlings

# Run the complete locked workspace regression suite
cargo test --workspace --exclude tauri-app --locked

# Run the deterministic enforcement demo (no API key or model)
cargo run --package os-benchmark --bin governance-demo --locked

# Run the CLI agent (configure a model provider first: docs/QUICKSTART.md)
cargo run --package starlings-cli
```

## Kernel modules

| Category | Modules |
|----------|---------|
| **Process Mgmt** | `agent_struct`, `agent_syscalls`, `agent` |
| **Scheduling** | `cfs`, `scheduler` |
| **Memory** | `context`, `context_paging` |
| **Tool System** | `tools`, `custom_tools` (descriptor/mount prototypes are experimental) |
| **Networking** | `ipc` |
| **Security** | `mac`, `permissions`, `namespaces`, `sandbox` |
| **Resource Control** | `cgroups`, `rate_limit`, `production` |
| **Init & Services** | `init_system`, `agentps` (the `starlingsctl` operator is an SDK-backed CLI binary) |
| **Observability** | `observability`, `procfs`, `event_loop` |
| **Syscall Layer** | `syscall_server` JSON ABI (`syscall_interface` is experimental) |
| **Execution** | `execution`, `planning`, `editing`, `delegation` |
| **Integrations** | `connector`, `mcp`, `github`, `database` |
| **Platform** | `config`, `sysctl`, `package`, `marketplace`, `auth` |
| **Intelligence** | `learning`, `indexer`, `vision` |
| **Infrastructure** | `docker_sandbox`, `modules`, `prerequisites`, `shell`, `agentpkg` |

## How It Maps to Linux

Capability maturity is controlled by the machine-readable
[capability registry](docs/capabilities.toml), using the five levels Scaffolded,
Unit-tested, Integrated, Public-API E2E, and Production-qualified. CI verifies
that every public kernel module is classified and rejects unsupported maturity
promotions. The table below is a concise registry view, not a separate status
source. Standalone supporting modules are classified individually in the
[secondary-capability disposition](docs/SECONDARY_CAPABILITIES.md); their mere
presence in the Rust crate is not a v1 support claim.

| Linux | Starlings | Status |
|-------|-------------|--------|
| Capabilities | Validated declarations plus gate checks on every public tool path | Public-API E2E — [#108](https://github.com/surya-koritala/starlings/issues/108) |
| SELinux / AppArmor | `MacEngine` and declarative policy | Public-API E2E — [#108](https://github.com/surya-koritala/starlings/issues/108) |
| cgroups | Token and agent-count accounting/limits | Integrated — [#109](https://github.com/surya-koritala/starlings/issues/109) |
| `task_struct` | `AgentStruct` (Uuid + u64 PID translation) | Unit-tested — [#112](https://github.com/surya-koritala/starlings/issues/112) |
| Signals (SIGKILL, SIGSTOP) | Agent signal/state primitives | Unit-tested — [#112](https://github.com/surya-koritala/starlings/issues/112) |
| Unix sockets / IPC | Messaging, delegation, and discovery | Unit-tested — [#112](https://github.com/surya-koritala/starlings/issues/112) |
| systemd | Validated service files, dependencies, durable health/restart supervision, and rolling reload | Production-qualified — [#118](https://github.com/surya-koritala/starlings/issues/118) |
| syscall interface | Versioned JSON wire protocol; numbered table explicitly experimental | Public-API E2E — [#116](https://github.com/surya-koritala/starlings/issues/116) |
| `fork()/clone()` | `agent_clone(flags)` primitive | Unit-tested — [#112](https://github.com/surya-koritala/starlings/issues/112) |
| CFS-inspired scheduler | Cooperative weighted turn/provider admission, bounded aging, priority inheritance, and metrics | Production-qualified — [#114](https://github.com/surya-koritala/starlings/issues/114) |
| Context pressure (not virtual memory) | Hierarchical active-prompt admission, durable-byte quotas, verified/retained spills, explicit backpressure | Production-qualified — [#115](https://github.com/surya-koritala/starlings/issues/115) |
| Namespaces | Tool and IPC visibility primitives | Unit-tested — [#107](https://github.com/surya-koritala/starlings/issues/107) |
| VFS + mount | Experimental descriptor/mount prototypes, excluded from v1 | Scaffolded — [ADR 0001](docs/ADR-0001-PUBLIC-ABI.md) |
| `/proc` + sysctl analogue | Remote tenant-safe typed snapshot, scoped gate/package views, and durable audited tunables | Production-qualified — [#117](https://github.com/surya-koritala/starlings/issues/117) |
| apt/rpm | Signed data archives, tenant trust/revocation, semver lockfiles, durable registry, and transactional install/upgrade/rollback/remove | Production-qualified engineering path — [#119](https://github.com/surya-koritala/starlings/issues/119) |

## How enforcement works in practice

Every executor, JSON syscall, MCP, and SDK-backed tool call uses
`ToolRegistry::authorize_and_acquire_call` and the declaration-aware syscall
gate:

```
agent → AgentExecutor::execute_tool
      → ToolRegistry::authorize_and_acquire_call
          declaration validation + typed resource extraction
      → SyscallGate::authorize_and_acquire_tool_call_declared
                                                (first failure wins)
          0. namespace visibility (tool tagged to a namespace ⇒ caller must be a member)
          1. capability checks    (every declared capability is required)
          2. MAC policy check     (subject/action/resource rule match)
          3. approval check       (exact contract + resource, atomically one-shot)
          4. cgroup membership validation
          5. concurrent tool slot (guard returned)
      → ResourceBroker            (permission + sandbox boundary)
      → binding execution         (guard held through filesystem/network/app/IPC)
```

A separate LLM admission path snapshots the agent's stable
root → tenant → profile → agent cgroup hierarchy, atomically reserves provider
RPM/TPM plus every hierarchical token scope and a provider-enforced output
allowance in SQLite, verifies that membership did not change, and then invokes
the model. A successful response reconciles quota to the larger of provider
total usage and the serialized prompt floor plus output, in the original fixed
Unix-minute epoch. Provider-reported usage remains the separate invoice/billing
record. The tool gate's payload-size compatibility field is never charged.
Tool-call JSON and results that later become part of an LLM prompt are counted
as real provider input.

A denial returns a structured tool failure, so the model can recover without the
kernel trusting it to obey policy. Registration, adversarial ordering, approval
replay, namespace/tenant isolation, and public-path behavior are covered by
`crates/kernel/src/tools.rs`, `crates/kernel/src/syscall_gate.rs`,
`tests/src/gate_adversarial_props.rs`, and `tests/src/os_enforcement.rs`.

The MAC policy at step 2 is **authorable as a declarative document** —
operators write rules in TOML, validate and dry-run them with canonical
`starlingsctl policy-validate` / `starlingsctl policy-explain` JSON commands, and point
the kernel at a `policy_file`. See [docs/POLICY.md](docs/POLICY.md).

## Demos and benchmarks

The repository keeps demonstrations reproducible instead of publishing hardware-
independent performance claims without a qualification run:

```bash
# Keyless proof of capability, quota, namespace, MAC, audit, and containment
cargo run --package os-benchmark --bin governance-demo --locked

# Keyless enforcement, scheduler, and procfs checks with a pass/fail result
cargo run --package os-benchmark --bin os-demo --locked

# Broader benchmark suite; results depend on the host and provider configuration
cargo run --package os-benchmark --bin os-benchmark --locked

# Deterministic exact-vs-ANN retrieval gate (JSON output; no model/network)
cargo run --package os-benchmark --bin memory-qualification --locked

# Validate the versioned eight-profile capacity suite
cargo run --package os-benchmark --bin capacity-qualification --locked -- --validate

# Non-publishable development smoke across every capacity profile
cargo run --package os-benchmark --bin capacity-qualification --locked -- \
  --all --smoke --output target/qualification/capacity-smoke.json

# Validate and smoke-test bounded overload and graceful degradation
cargo run --package os-benchmark --bin resilience-qualification --locked -- --validate
cargo run --package os-benchmark --bin resilience-qualification --locked -- \
  --all --smoke --output target/qualification/resilience-smoke.json

# Validate the full-day resource/leak soak contract
cargo run --package os-benchmark --bin soak-qualification --locked -- --validate

# Non-evidence five-second resource sampler regression
export STARLINGS_QUALIFICATION_ENVIRONMENT="local-smoke"
cargo run --package os-benchmark --bin soak-qualification --locked -- \
  --smoke --state-dir target/qualification/resource-soak-smoke-state \
  --output target/qualification/resource-soak-smoke.json

# Validate and run all six automated incident technical-control drills
python3 scripts/incident_drill_qualification.py --validate
python3 scripts/incident_drill_qualification.py \
  --output target/qualification/incident-drill.json
```

The versioned [production observability contract](docs/OBSERVABILITY.md) now
defines bounded metrics, request correlation, release-candidate SLO targets,
checked-in Prometheus alerts, and their runbooks. The 24-hour soak, chaos,
executed human game-day, and publishable performance qualification still remain tracked by
[#125](https://github.com/surya-koritala/starlings/issues/125).
The [capacity qualification guide](docs/CAPACITY_QUALIFICATION.md) defines the
strict idle, many-agent, long-context, tool-heavy, provider-latency,
tenant-contention, signed-package, and restart workload suite. Fixture results
are always labeled non-publishable until an exact release candidate is run on
the intended deployment and completes the remaining #125 proof.
The [resilience qualification guide](docs/RESILIENCE_QUALIFICATION.md) covers
turn overload, slow clients, provider outage, exact-request cancellation
storms, disk-full rollback, prolonged database locks, and provider-network
partition recovery, including the explicit `max_waiting_turns` admission limit.
Its delayed-provider and slow-client paths repeat four bounded waves and retain
baseline, peak, and settled process RSS checks. The extended-security workflow
rejects missing memory evidence and retains a fail-closed release-mode report
for all seven deterministic scenarios, bound to the exact clean commit.
The [resource and leak soak guide](docs/SOAK_QUALIFICATION.md) defines the
separate 24-hour target-host run, retained process/SQLite/admission samples,
proof eligibility, and the exact work that remains after the harness exists.
The [incident-response runbook](docs/INCIDENT_RESPONSE.md) defines containment,
evidence preservation, recovery, and verification for credential compromise,
tenant leak, malicious package, node loss, corrupt database, and provider
outage. Its retained automated drill proves deterministic technical controls;
it does not replace the required human game day. The
[human game-day qualification guide](docs/GAME_DAY_QUALIFICATION.md) defines
the protected exact-RC observation, independent review, and bounded report
that must be produced when people run the exercise.

## Architecture Docs

- [`ROADMAP.md`](ROADMAP.md) — current phase plan with exit criteria (start here)
- [`CLAUDE.md`](CLAUDE.md) — orientation for AI assistants working in the repo
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Linux kernel → Starlings mapping
- [`docs/POLICY.md`](docs/POLICY.md) — authoring, validating, and explaining MAC policy
- [`docs/ACCOUNTING.md`](docs/ACCOUNTING.md) — usage, pricing, quotas, and metrics contract
- [`docs/OBSERVABILITY.md`](docs/OBSERVABILITY.md) — SLOs, traces, metrics, alerts, and runbooks
- [`docs/CAPACITY_QUALIFICATION.md`](docs/CAPACITY_QUALIFICATION.md) — reproducible workload profiles and sizing method
- [`docs/RESILIENCE_QUALIFICATION.md`](docs/RESILIENCE_QUALIFICATION.md) — overload, slow-peer, and dependency-failure evidence
- [`docs/SOAK_QUALIFICATION.md`](docs/SOAK_QUALIFICATION.md) — 24-hour target resource/leak evidence contract
- [`docs/GAME_DAY_QUALIFICATION.md`](docs/GAME_DAY_QUALIFICATION.md) — exact-RC human incident exercise and independent-review evidence contract
- [`docs/INCIDENT_RESPONSE.md`](docs/INCIDENT_RESPONSE.md) — six incident playbooks and automated drill boundary
- [`docs/COMPLETE_SPEC.md`](docs/COMPLETE_SPEC.md) — long-form implementation spec
- [`docs/FULL_ROADMAP.md`](docs/FULL_ROADMAP.md) — long-form vision roadmap

## LLM Providers

Adapters run behind a connector with typed errors, circuit breaking,
compatibility-checked failover, bounded retry/backoff, cancellation/timeouts,
and durable worst-case attempt admission. Pull-request tests use local fixtures;
nightly protected workflows separately record `passed`, `failed`, or `not_run`
live evidence. No provider is production-qualified merely because its fixture
passes. See the complete [provider and memory qualification
contract](docs/PROVIDERS.md).

| Provider | Status |
|----------|--------|
| Azure OpenAI | Fixture-qualified native SSE, tools, usage, typed errors; protected live evidence not yet run |
| OpenAI | Fixture-qualified text/tools/usage, configured model, typed errors; protected live evidence not yet run |
| Anthropic (Claude) | Fixture-qualified text/tools/usage, configured model, typed errors; protected live evidence not yet run |
| Gemini | Fixture-qualified text/usage; native tools unsupported; protected live evidence not yet run |
| Groq | Fixture-qualified text/tools/usage; protected live evidence not yet run |
| DeepSeek | Fixture-qualified text/tools/usage; protected live evidence not yet run |
| Hugging Face | Fixture-qualified text; native tools and provider usage unsupported; protected live evidence not yet run |
| vLLM | Fixture-qualified OpenAI-compatible text/tools/usage; protected endpoint evidence not yet run |
| Local (Ollama) | Fixture-qualified text/usage with explicit local-to-cloud failover protection; protected endpoint evidence not yet run |
| On-device Candle/GGUF | CPU-only quantized Llama-family path with template, size, context, cancellation, and failure checks; provisioned real-model evidence not yet run |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions are accepted under the Apache License 2.0.

## License

[Apache-2.0](LICENSE); see [NOTICE](NOTICE). Releases up to and including v0.3.0 were published as AI Agent OS under AGPL-3.0-only and remain under that license.
