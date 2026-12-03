# Starlings

**An OS kernel for AI agents.** Tool calls go through a real syscall gate for
namespace, capability, MAC, approval, and cgroup-membership enforcement. LLM
calls separately cross an atomic durable provider + cgroup quota boundary.

Starlings is not a chatbot and not a coding assistant. It is the **platform
layer** that sits beneath AI agents and manages them, the same way Linux sits
beneath applications.

## The mental model

The load-bearing idea is a direct mapping from the Linux kernel:

- **Agents are processes.** Each agent is a `task_struct`-style record you can
  create, clone, signal, and kill.
- **Context is virtual memory.** Token budgets, context windows, and LRU
  durable prompt spills and explicit pressure errors stand in for paging.
- **Tools are governed resources.** Named calls have validated declarations and
  cross one authorization/sandbox/accounting route. Descriptor/mount prototypes
  remain an explicitly experimental VFS analogy outside v1.
- **The kernel orchestrates.** A CFS-style scheduler, cgroups, namespaces, a MAC
  engine, capabilities, an init system, and a syscall gate tie it together.

Every module under `crates/kernel/src/` is named after its Linux analogue. The
mapping is not cosmetic — module boundaries, naming, and error semantics
deliberately echo the kernel. See [Architecture](./architecture.md) for the full
table.

## Why an OS?

Running one agent is easy. Running **ten agents at once** — with different
permissions, resource budgets, isolated workspaces, and the ability to talk to
each other — is an operating-systems problem. Starlings provides:

- **Process management** — create, clone, signal, kill agents.
- **Fair scheduling** — CFS keeps every agent's share proportional.
- **Context management** — active token budgets, durable spills, and explicit backpressure.
- **Isolation** — namespaces, cgroups, sandboxes.
- **Security** — MAC policies, capabilities, audit logging.
- **IPC** — inter-agent messaging, delegation, and discovery (broker-routed via
  `IpcManager`).
- **Init system** — service files, dependency ordering, supervised restart.
- **Package manager** — declarative agent packages the kernel can load and run.

## What's enforced today

The differentiator is that enforcement is **live on the runtime path**, not
mocked. Every tool call from an agent flows through `SyscallGate`, which applies
namespace visibility, capabilities, MAC, exact approval, and valid cgroup
membership in order. Every provider attempt atomically reserves provider
RPM/TPM and the stable root → tenant → profile → agent token hierarchy, then
reconciles actual model usage. A denial is returned to the model as a structured
failure, so the kernel never trusts the model to obey policy. See [The Syscall
Gate](./syscall-gate.md) for how the tool chokepoint works.

## Where to go next

- [Getting Started](./getting-started.md) — build the workspace, run the CLI, run
  the kernel as a syscall server, and drive it from the Rust SDK.
- [Concepts](./concepts.md) — the architecture, the syscall gate, the agent
  package format, and the platform roadmap.
- [Tutorials](./tutorials/service-files.md) — write a service file, add a custom
  tool.

## License

Apache-2.0. Releases up to and including v0.3.0 were published as AI Agent OS
under AGPL-3.0-only and remain under that license.
