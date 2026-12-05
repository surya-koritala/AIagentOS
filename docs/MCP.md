# MCP servers as tools

Starlings can use tools from Model Context Protocol (MCP) servers. Each
server is declared in the configuration file; its tools appear to agents as
`mcp__<server>__<tool>` and every call goes through the syscall gate like any
other tool. (Starlings is also an MCP *server*, `kernel::mcp_server`; that is
described in [PROTOCOL.md](PROTOCOL.md) and is unrelated to this page.)

Linux analogue: FUSE. A user-space server supplies entries that the kernel
mounts into its namespace; the server runs with its own, smaller authority,
and each access is still checked by the kernel.

## Configuration

```toml
[mcp]
max_restarts = 3          # restarts after a crash before the server stays down
call_timeout_secs = 60    # one tools/call

# A local server over stdio, started in the Linux process sandbox.
[[mcp.servers]]
name = "notes"                              # [a-z0-9_-], no "__", at most 32
command = "/opt/mcp-notes/bin/notes-server" # absolute path, or a name on the sandbox PATH
args = ["--quiet"]
env = ["NOTES_LOG_LEVEL"]                   # names copied from the kernel's environment
readonly_paths = ["/opt/mcp-notes"]         # extra host paths, read-only, same path
memory_mb = 1024
allowed_hosts = []                          # empty: no network at all
approval = "user"                           # for every non-read-only tool (default)
trust_read_only_hints = false               # default
# group = "research"                        # only agents in this namespace group see the tools

# A remote server over Streamable HTTP.
[[mcp.servers]]
name = "docs"
transport = "http"
url = "https://mcp.example.com/mcp"
bearer_token_env = "DOCS_MCP_TOKEN"          # the token is read from this variable
allowed_hosts = ["mcp.example.com"]
```

`starlings` and `starlings-server` start the servers after the kernel is up
(`AgentKernelImpl::connect_mcp_servers`). A server that cannot start is
reported on standard error and its tools are absent; nothing else fails.
Embedders call `configure_mcp` (done by `from_config`) and then
`connect_mcp_servers` themselves.

`network` in other harnesses corresponds to `allowed_hosts` here: an empty
list is `network = "none"`, a list is the egress allow-list for that server.
`[sandbox] denied_network_hosts` applies to every MCP server as well and wins
over `allowed_hosts`.

## Isolation

- **stdio servers run only in the Linux process sandbox** (bubblewrap
  namespaces, the seccomp filter, no capabilities, `--die-with-parent`; see
  [SANDBOX.md](SANDBOX.md)), whatever `[sandbox] isolation` is set to. The
  server sees the read-only system directories, its executable (when
  `command` is an absolute path, only that file is bound), `readonly_paths`,
  and a private state directory at `/workspace`
  (`<data_dir>/mcp/<server>`, mode 0700, kept across restarts). It does not
  see agent workspaces, the Starlings database, `/home` or `/etc/passwd`.
- Its environment is the sandbox's (`PATH`, `HOME=/tmp`, `LANG`) plus the
  variables named in `env`. `PATH`, `HOME`, `TMPDIR`, proxy variables and
  `LD_*` cannot be passed.
- Network: none unless `allowed_hosts` is set. Then the server's traffic
  goes through a per-server egress proxy (the same one `run_command` uses:
  deny list first, then the allow list, ports 80/443 unless
  `allowed_ports` is set, public addresses only unless an IP literal is
  listed). This needs `starlings-sandbox-forwarder`; without it the server
  is not started.
- **Fail closed.** Where bubblewrap is missing or cannot create namespaces,
  and on macOS and Windows, a stdio server is not started and the reason is
  reported. There is no unconfined fallback and no option to run an MCP
  server as a plain host process. The container backend is not used for MCP
  servers.
- **HTTP servers** are contacted only when the URL's host and port pass the
  server's egress policy. The resolved addresses must be public (unless an
  IP literal is listed) and are pinned for the connection; redirects and
  ambient proxies are disabled. `https` is required except for a loopback IP
  literal. The bearer token is read from `bearer_token_env` when the
  connection opens and kept in memory only: it is not in the configuration
  file, the database, receipts, tool results or status reports.

## Declarations

Server metadata is untrusted, so the kernel derives each tool's security
declaration itself:

| Server | Tool | Operation | Action | Capabilities | Approval |
|---|---|---|---|---|---|
| stdio | default | `call` | `exec` | `CAP_EXEC` (+ `CAP_NET_ACCESS` with `allowed_hosts`) | `approval` (default `user`) |
| stdio | `readOnlyHint: true` and `trust_read_only_hints = true` | `call_read_only` | `read` | none (+ `CAP_NET_ACCESS` with `allowed_hosts`) | none |
| http | default | `remote_call` | `net` | `CAP_NET_ACCESS` | `approval` (default `user`) |
| http | `readOnlyHint: true` and `trust_read_only_hints = true` | `remote_read_only` | `net` | `CAP_NET_ACCESS` | none |

The MAC resource of every MCP tool is `mcp:<server>/<tool>`, so MAC rules
can name a server or a tool. `syscall_gate::classify_tool` labels any
`mcp__` name `exec`. Only read-only tools are allowed in research mode and
dry runs. Tools whose names are not `[A-Za-z0-9_-]`, whose full name would
exceed 64 bytes, or whose input schema is not an object (or is over 16 KiB)
are not offered; they are listed under `skipped` in the server's status.
With `group` set, the tools are tagged with that group's tool namespace and
agents outside it get `NotInNamespace`.

Every result is
`{"server", "tool", "is_error", "content", "structured_content"?, "trust": "untrusted_mcp_content"}`.
The `trust` label taints the turn for memory writes, as web content does.
Text content is kept (truncated at 64 KiB); images, audio and other content
types are replaced by a placeholder.

## Lifecycle

- Servers start when `connect_mcp_servers` runs: `initialize`,
  `notifications/initialized`, then `tools/list` (with `nextCursor` pages,
  at most 512 tools).
- When a server exits or its pipe breaks, the call in flight fails with a
  message saying it may not have completed; it is not retried. The next call
  restarts the server, at most `max_restarts` times per kernel lifetime;
  after that its tools report the limit until the kernel restarts.
- `notifications/tools/list_changed` marks the list stale; the next call
  to that server re-reads `tools/list` and replaces the server's tools.
- `AgentKernelImpl::shutdown` stops every server and removes its tools.
- `kernel.mcp().status()` reports, per server: running, restarts, tools,
  skipped tools and the last error.

## Limits

- Requests from the server are refused except `ping`: no sampling, roots or
  elicitation. Resources and prompts are not used.
- HTTP: no standalone GET event stream, so a list change on an HTTP server
  is seen only when it arrives in a response stream; no OAuth flow (bearer
  token from an environment variable only).
- Calls to one server are not serialized by the kernel; the server must
  handle concurrent requests or answer them in order.
- The stdio sandbox has the process sandbox's limits (address-space limit of
  4 × `memory_mb`, no aggregate CPU or process-count limit) and is not part
  of the qualified sandbox contract.
- No container (Docker) backend for MCP servers; macOS and Windows cannot
  run stdio servers.

## Testing

`starlings-mcp-fake-server` (built with the kernel) is a small stdio server
with `echo` (read-only hint), `write_note`, `probe` (reports what the process
can see), `add_tool` (announces a list change) and `crash`. The tests in
`crates/kernel/tests/mcp_client.rs` run it in the sandbox (they print `SKIP`
where bubblewrap cannot run) and use wiremock for HTTP. To check a setup by
hand, configure it as a server and call `mcp__fake__probe`.
