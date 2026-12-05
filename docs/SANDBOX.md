# Command sandbox

How Starlings confines the commands an agent runs (`run_command` and the
command-template tools), per platform, and what is and is not enforced. The
qualified isolation contract for untrusted agents remains
[SANDBOX_QUALIFICATION.md](SANDBOX_QUALIFICATION.md); this page describes the
backends and is explicit about which one that contract covers.

Confinement comes from the operating system. Starlings never decides whether a
command is safe by reading the command string, never runs a command through an
implicit shell, and never falls back to unconfined execution: if a backend is
missing, the command is refused.

## Platform support

| Platform | Backend | `IsolationLevel` | Status |
|---|---|---|---|
| Linux | Process sandbox: bubblewrap namespaces + seccomp + egress proxy | `Process` | Implemented, opt-in. Escape-tested in `crates/kernel/tests/process_sandbox.rs`. Not yet part of the qualified contract and not independently reviewed (#127). |
| Linux | Rootless Docker, digest-pinned image | `Container` | Implemented and qualified (existing; see SANDBOX_QUALIFICATION.md). No network, no escalation. |
| macOS | none | — | Not available. `Process` and `Container` are refused when the sandbox is created. Tracked in #335; see [MACOS_PROCESS_ISOLATION.md](MACOS_PROCESS_ISOLATION.md). |
| Windows | none | — | Not available. `Process` and `Container` are refused when the sandbox is created. Tracked in #336. |

With the default `Filesystem` isolation no command runs on any platform; only
the workspace-confined file tools and allow-listed HTTP work.

**MCP servers.** A stdio MCP server configured under `[[mcp.servers]]` is
started only in this sandbox (as a long-lived service: `process_sandbox::spawn_service`),
with a private state directory at `/workspace` and network only through its
own egress allow-list. Where the sandbox is unavailable it is not started;
there is no unconfined fallback. See [MCP.md](MCP.md).

**Hooks.** Operator hooks ([HOOKS.md](HOOKS.md)) run in the Linux process
sandbox, with the workspace read-only and no network.

**Not covered.** Browser automation is not confined by this
sandbox either.

## Selecting process isolation

The default isolation level is unchanged (`Filesystem`). To run commands
without Docker on Linux, install bubblewrap (`bwrap`) and set, in the
configuration file:

```toml
[sandbox]
isolation = "process"            # default: "filesystem"
allowed_network_hosts = []       # empty: commands have no network
denied_network_hosts = []        # deny wins over every allow list
allowed_ports = []               # empty: 80 and 443
readonly_paths = []              # extra host directories, bound read-only
# bwrap_path = "/usr/bin/bwrap"  # default: searched on PATH
# forwarder_path = "/usr/libexec/starlings-sandbox-forwarder"
# workspace_root = "/data/workspaces"  # default: <data_dir>/workspaces

[sandbox.escalation]
writable_roots = []              # extra writable paths granted without approval
network_hosts = []               # extra hosts granted without approval
```

This applies to agents created without an explicit `SandboxConfig`. In-process
callers can also pass `IsolationLevel::Process` in a `SandboxConfig`. `bwrap`
is located and probed when a command runs; when it is absent, or the host
forbids unprivileged user namespaces, the command fails with
`process sandbox unavailable: …` and nothing is executed. `run_command` still
requires its own exact, single-use approval at the syscall gate.

## Where workspaces live

An agent created without an explicit `workspace_dir` gets a managed
workspace: a private (`0700`) directory named after a UUID in its kernel's
own root, which is a directory of the workspace base named after the store:

| Kernel | Managed workspace |
|---|---|
| Persistent store (`from_config`, `with_db_path`) | `<base>/<installation_id>-<digest>/<uuid>` |
| In-memory (`AgentKernelImpl::new`) | `<temp>/starlings-workspaces/instance-<uuid>/<uuid>`; the `instance-` directory is removed when the kernel is dropped |

The base is `workspace_root`: a kernel started from a configuration file puts
it at `<data_dir>/workspaces` unless `[sandbox] workspace_root` names another
directory, so workspaces sit on the same durable volume as the database;
`with_db_path` uses `workspaces` beside the database file; a kernel with no
configured base uses `<system temporary directory>/starlings-workspaces`.
`installation_id` is the store's immutable id (`storage_meta`) and `<digest>`
is 16 hex characters of the SHA-256 of the canonical database path, so a copy
of a database opened at another path gets its own directory. The same store at
the same path always gets the same directory; the exclusive database lease
means one running kernel owns it at a time (an empty one is removed when the
kernel stops and recreated on demand).

After a restart each agent is re-attached to the workspace recorded for it;
files written before the restart are still there. Stopping an agent removes
its workspace. At boot a kernel removes UUID-named workspaces **in its own
directory only** whose agent is not running or paused (crash leftovers).
Several stores may share a base (two databases in one directory, one
`workspace_root` configured for several data directories, every in-memory
kernel and test process sharing `TMPDIR`), so a kernel never sweeps the base,
another store's directory or another kernel's `instance-` directory (#429).
Ownership comes from that directory and the store's agent rows; the
`.starlings-managed` file inside a workspace is informational only.

**Workspaces from earlier builds.** Earlier builds put workspaces directly in
the base as `<base>/<uuid>`, or in
`<system temporary directory>/starlings-workspaces/<uuid>`. A kernel keeps
using such a workspace while its store lists the agent as running or paused,
and removes it at boot or on stop once the agent has stopped or failed.
Anything else there is left in place, because it may belong to another store.
To reclaim that space, stop every Starlings runtime that uses the base, then
delete the UUID-named directories directly in it; leave the
`<installation_id>-<digest>` directories alone. An `instance-<uuid>` directory
left by a killed process, and the directory of a store whose database was
deleted, can be deleted once no runtime uses them. Do not run an older build
on the same base as a newer one: older builds still sweep UUID-named
directories in the base (never the per-store directories, whose names are not
UUIDs).

Workspace files are plain files: they are not covered by SQLCipher storage
encryption. Put `workspace_root` on an encrypted volume if that matters.

## What a command sees (Linux process sandbox)

- **Namespaces:** new user, PID, IPC, UTS, cgroup, mount, and network
  namespaces; `--die-with-parent`; `--new-session`; all capabilities dropped;
  `no_new_privs` set. When Starlings itself runs as root the command runs as
  uid/gid 65534 inside the sandbox.
- **Filesystem:** `/usr` (and `/bin`, `/sbin`, `/lib*`) read-only; from `/etc`
  only the dynamic-linker cache, `alternatives`, CA certificates, and
  `localtime`. There is no `/etc/passwd`, `/etc/shadow`, `/home`, `/root`,
  `/var`, or any other host path. `/proc` shows only the sandbox's processes,
  `/dev` is the minimal bubblewrap device set, `/tmp` is a private tmpfs, and
  the sandbox root is read-only. `readonly_paths` adds operator-chosen
  read-only directories.
- **Workspace:** the agent workspace is mounted read-write at `/workspace`,
  which is also the working directory.
- **Protected paths:** these top-level workspace entries are mounted
  read-only (`PROTECTED_WORKSPACE_PATHS` in `process_sandbox.rs`): `.git`,
  `.starlings`, `.ai-agent-os`, `.env`, `.starlings-managed`,
  `.aiagentos-managed`. An entry is protected when it exists as a real
  directory or file at launch; a symbolic link with one of those names is not
  followed. A command can create a protected name that does not exist yet; it
  is protected from the next command on. Nested repositories
  (`sub/.git`) are not protected.
- **Environment:** cleared. Only `PATH`, `HOME=/tmp`, `TMPDIR=/tmp`, `LANG`,
  and (with a network allow list) the proxy variables are set.
- **seccomp:** a default-allow filter (`seccomp.rs`) that returns `EPERM` for
  `ptrace`, `process_vm_readv/writev`, `mount`, `umount2`, `pivot_root`,
  `chroot`, the new mount API (`open_tree`, `move_mount`, `fsopen`,
  `fsconfig`, `fsmount`, `fspick`, `mount_setattr`), `open_by_handle_at`,
  `name_to_handle_at`, `unshare`, `setns`, `clone` with any namespace flag,
  `kexec_load`, `kexec_file_load`, `init_module`, `finit_module`,
  `delete_module`, `reboot`, `swapon`, `swapoff`, `acct`, `syslog`,
  `quotactl`, clock-setting calls, `bpf`, `perf_event_open`, `userfaultfd`,
  `keyctl`, `add_key`, and `request_key`. `clone3` and x32-ABI calls return
  `ENOSYS`; a foreign-architecture syscall kills the process. Supported
  architectures: x86-64, aarch64, riscv64.

## Running the process sandbox in a container

The default container image has no command sandbox backend: agents get the
workspace file tools, and `run_command` and the git tools are refused. The
`runtime-sandbox` build target adds bubblewrap, git and the egress forwarder,
and turns process isolation on (`STARLINGS_SANDBOX_ISOLATION=process`):

```bash
docker build --target runtime-sandbox -t starlings:sandbox .
```

Release tags publish it as `ghcr.io/<owner>/<repo>:<version>-sandbox`.

bwrap creates user, mount, PID and network namespaces as an unprivileged
user. A container runtime's defaults forbid that, so the image needs extra
options, and each weakens the outer container:

| Layer | What blocks bwrap | Option |
|---|---|---|
| seccomp | Docker's default profile refuses `unshare`, `clone` with namespace flags, and `mount` | `--security-opt seccomp=<profile>` that allows them, or `seccomp=unconfined` |
| AppArmor | The `docker-default` profile denies `mount` | `--security-opt apparmor=unconfined`, or a profile that allows the mounts bwrap makes |
| Masked `/proc` | bwrap mounts a new `/proc`, which fails over masked paths | `--security-opt systempaths=unconfined` |
| Host kernel | Unprivileged user namespaces switched off (`kernel.unprivileged_userns_clone=0`, `user.max_user_namespaces=0`, or Ubuntu's `kernel.apparmor_restrict_unprivileged_userns=1`) | A host setting; nothing in the container can change it |

```bash
docker run -d \
  --security-opt seccomp=unconfined \
  --security-opt apparmor=unconfined \
  --security-opt systempaths=unconfined \
  -v starlings-data:/data -p 127.0.0.1:7777:7777 \
  starlings:sandbox starlings-server 0.0.0.0:7777
```

Do not use `--privileged` or add `CAP_SYS_ADMIN`; bwrap does not need either.

On Kubernetes the equivalents are `securityContext.seccompProfile`
(`Unconfined` or a `Localhost` profile), an AppArmor profile of `Unconfined`
or your own, and `procMount: Unmasked`, which requires `hostUsers: false`
(a pod in its own user namespace). Managed platforms that do not offer user
namespaces in a container, such as AWS Fargate, cannot run this variant;
use the default image there.

Because these options open the kernel's namespace and mount interfaces to the
container, run the sandbox variant inside a stronger boundary where you can:
a gVisor runtime (`runsc`), Kata Containers or a Firecracker microVM per
tenant. bwrap then runs inside that boundary. This combination has not been
tested by the project; check `run_command` works (for example `git
--version` through an agent) before relying on it.

## Limits compared with the Docker backend

| Control | Docker backend | Linux process sandbox |
|---|---|---|
| No shell, literal argv | yes | yes |
| Wall-clock timeout (30 s) | container removed | launcher process group killed; the PID namespace dies with it, including children that left the session |
| Output cap (1 MiB per stream, strict UTF-8) | yes | yes; overflow kills the sandbox immediately |
| Memory | cgroup limit (resident memory, whole container) | `RLIMIT_AS` = 4 × the sandbox memory budget, **per process, address space**. Not an aggregate resident-memory limit. |
| Process count | `--pids-limit 64` | **Not enforced.** `RLIMIT_NPROC` is per user, not per sandbox, and is ignored for root. A fork bomb is bounded only by the timeout. |
| CPU | 1 CPU | **Not enforced.** |
| Open files | 1024 | 1024 (`RLIMIT_NOFILE`) |
| Core dumps | n/a | disabled (`RLIMIT_CORE` = 0) |
| Disk | image is read-only, tmpfs 64 MiB | `RLIMIT_FSIZE` = the sandbox disk budget, **per file**. `/tmp` is a tmpfs without a size cap of its own. No aggregate quota. |
| Root filesystem | pinned image | the host's `/usr` (read-only) |
| Network | none | none, or the policy proxy below |

Aggregate memory, CPU, and process-count limits need a delegated cgroup, which
an unprivileged process does not have by default. Use the Docker backend when
those limits matter.

## Network

A command has its own network namespace containing only a loopback interface,
so by default it can reach nothing — not the host's loopback either.

When the sandbox's allow list (plus any granted escalation) is non-empty, the
kernel starts a forward proxy (`netfilter.rs`) for the duration of that one
command, listening on a Unix socket in a private `0700` directory. The socket
directory is bound read-only into the sandbox, and the command is started under
`starlings-sandbox-forwarder`, a small helper that listens on
`127.0.0.1:3128` inside the sandbox and relays bytes to that socket.
`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (and lower-case forms) point at it.
Programs that ignore proxy variables have no network.

The proxy accepts `CONNECT host:port` and absolute-form HTTP/1.x requests and
enforces, in order:

1. the deny list (exact names or `*.domain`); **deny wins**, including over
   an approved escalation;
2. the port (80 and 443 unless `allowed_ports` says otherwise);
3. no IP-literal target unless that exact address is on the allow list
   (decimal/hex/short IPv4 spellings count as literals);
4. the allow list (exact names or `*.domain`);
5. after resolution, every address must be public: one loopback, link-local,
   private, CGNAT, or other special-use address in the answer refuses the
   request. The proxy connects only to the addresses it checked, so a changed
   DNS answer cannot redirect the connection. An explicitly allow-listed IP
   literal is exempt, because the operator named that exact address.

Every decision, allowed or denied, is sent to the kernel audit sink (the same
sink the syscall gate writes to) as a `net` event for `run_command`, with the
target as an opaque digest.

The helper is built with the kernel (`cargo build -p starlings-kernel --bin
starlings-sandbox-forwarder`) and is looked up at `sandbox.forwarder_path`,
then `STARLINGS_SANDBOX_FORWARDER`, then next to the running executable. If it
cannot be found the command still runs, **without** network, and its result
reports `"network": "none"`. The proxy does not inspect TLS and is not wired
to the Docker backend, which stays network-less.

## Per-call escalation

A `run_command` call may carry a typed request for more than the defaults:

```json
{
  "command": "cargo",
  "args": ["fetch"],
  "escalation": {
    "justification": "download the locked dependencies",
    "wants": [{"network_host": "static.crates.io"}, {"writable_path": "/srv/cargo-cache"}]
  }
}
```

It is evaluated in this order:

1. **Hard denials** that no approval can override: an empty justification; a
   writable path that is relative, not canonical, a symbolic link, missing,
   `/`, a system directory, a protected name, or that contains or lies inside
   the Starlings data directory; a network host that is an IP literal, a
   pattern, or on the deny list.
2. **Policy:** wants covered by `[sandbox.escalation]` are granted.
3. **Approval:** anything else needs one exact, single-use grant from a
   trusted in-process operator: `AgentKernelImpl::approve_command_escalation`.
   The grant is stored in the syscall gate's existing approval table, bound to
   the agent, the command, its arguments, and the request, and consumed when
   the command runs. Without it the call fails with
   `sandbox escalation requires User approval (EACCES)`.
   `command_escalation_verdict` reports which case applies without running
   anything.

The escalation grant is additional to the tool's own approval. The gate
consumes the tool approval before the sandbox evaluates the escalation, so a
client should check `command_escalation_verdict` and grant both before the
call. A granted writable path is bound read-write at its own path for that one
command; a granted host is added to the proxy allow list for that one command.
The Docker backend refuses calls that carry an escalation. No client (CLI,
TUI, desktop) offers an escalation approval prompt yet.
