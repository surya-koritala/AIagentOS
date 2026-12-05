# Server Quickstart

`starlings-server` is the primary entry surface: a long-lived kernel that exposes
the JSON syscall protocol (see `kernel::syscall_server`) over TCP. The container
image ships it as `/usr/local/bin/starlings-server`, and `docker-compose.yml`
defines an `starlings-server` service that brings it up reachable and persistent.

## One command

```bash
./scripts/quickstart.sh
```

This builds the image, starts the `starlings-server` service, waits until the
container's healthcheck confirms the server **answers a real syscall** (not just
that the port is open), then sends one `NodeInfo` round-trip and prints the
reply. It finishes with:

```
server is up on tcp://localhost:7777 — connect with the SDK/CLI
```

Equivalent raw commands:

```bash
docker compose up -d --build starlings-server   # build + start, mapped 7777:7777
docker compose ps                              # wait for STATUS = healthy
```

## Keyless by default

The service boots with `STARLINGS_LLM_PROVIDER=local`, so it comes up with **no
API keys** and **without depending on Ollama**. The enforcement / non-LLM
syscalls — `NodeInfo`, `CreateAgent`, `GateStats`, `AgentInfo`, the storage and
snapshot calls, tool calls subject to the syscall gate — all work immediately.

Only the LLM-backed `SendMessage` needs a reachable provider. Point
`OLLAMA_BASE_URL` at the `ollama` service and pull a model if you want that path
(see `docker-compose.yml`). The server itself never blocks on the provider, so
it is **not** hard-wired to `ollama` becoming healthy.

## First operator bootstrap

After installing the runtime binaries on a supported host, the operator creates
tenant identities through `starlingsctl`. These commands use the shipped server and
public wire API. No application needs to embed the Rust kernel.

Start a loopback server with a secret held only by the server operator:

```bash
umask 077
read -r -s -p 'Server operator secret: ' STARLINGS_SERVER_TOKEN; printf '\n'
export STARLINGS_SERVER_TOKEN
starlings-server 127.0.0.1:7777 >starlings-server.log 2>&1 &

TENANT_ID="$(starlingsctl tenant-create research | jq -er .id)"
ADMIN_ID="$(starlingsctl --tenant "$TENANT_ID" \
  user-create research-admin admin@example.test admin | jq -er .id)"
starlingsctl --tenant "$TENANT_ID" api-key-issue "$ADMIN_ID" first-operator \
  >research-admin.key
```

`api-key-issue` writes the bearer key once as a single stdout line. Its warning
and non-secret key ID go to stderr. Keys are stored hashed and cannot be
recovered from `api-keys`. Keep the file owner-only, transfer it to the tenant
admin through a trusted channel, and keep the server operator secret private.
Use TLS and a verified client connection profile when connecting off-host.

In the tenant admin's shell, use their key instead of the shared operator secret:

```bash
export STARLINGS_SERVER_TOKEN="$(cat research-admin.key)"
starlingsctl user-create researcher researcher@example.test user
starlingsctl users
starlingsctl api-keys
starlingsctl create researcher 'Read project evidence' stub read-only 3
starlingsctl create reviewer 'Review project evidence' stub standard 3
starlingsctl list
```

These keyless control-plane examples admit agents and inspect their state.
`stub` does not execute a model. Configure an actual model endpoint and model
name before requesting a turn. For an existing Ollama endpoint, the server's
explicit `STARLINGS_SERVER_CONFIG` TOML selects `llm_provider = "local"`, the
chosen `default_model`, and `[api_keys] local = "http://HOST:11434"`. Inspect
`starlingsctl providers`, then create agents with the returned provider ID before
using `starlingsctl message AGENT_ID MESSAGE`. Provider selection, secrets, and
budgets belong to server configuration; tenant keys do not contain provider
credentials. Live paid qualification still requires an explicit model/budget
and the protected secret-backed workflow.

The tenant admin can provision only their own tenant. `--tenant` selects a
separate System-only bootstrap/inventory syscall and fails for every tenant
credential, including an admin. Repeat the first three operator commands with
a new tenant name to onboard another isolated team. Their `list`, storage,
memory, and tool requests cannot reach the first team's agents.

Revocation uses the non-secret full `key_id` returned by `api-keys`:

```bash
starlingsctl api-key-revoke KEY_ID --confirm KEY_ID
starlingsctl user-revoke USER_ID --confirm USER_ID
# Server operator only:
starlingsctl tenant-revoke TENANT_ID --confirm TENANT_ID
```

Confirmations must match the exact target. Revocation invalidates fresh and
already-open connections after admitted work drains; it retains agent data.
The separate `erase-*` commands perform confirmed data deletion. Every identity
mutation emits a structured `starlings::auth_audit` log event with actor
tenant/user/role and target ID, without bearer secrets. Authentication frames
necessarily carry the presented credential, and the issuance reply contains
the new key once; inventory/revocation frames and debug output never expose it.

The CI `Operator onboarding evidence` workflow executes this command sequence
against actual `starlings-server`/`starlingsctl` processes with disposable fixture
credentials. It proves two tenant boundaries, multiple-agent visibility,
permission and quota denials, durable state after process restart, key inventory
and revocation, exact confirmations, role parsing, and log redaction. Its
source-bound logs are regression evidence; a hosted runner does not prove
installation or capacity on every hardware configuration.

## The wire protocol

Requests and replies are newline-delimited JSON. The request enum is internally
tagged with `"op"` (snake_case); the reply enum is tagged with `"status"`.
SDK clients send `{"op":"hello","protocol_version":2}` automatically. A raw
client that skips `hello` stays on the compatible v1 reply shape; v2 errors are
`typed_error` replies with `code`, `message`, and `retryable` fields. `hello`
also returns stable feature identifiers. Send `{"op":"describe_protocol"}` to
retrieve the live JSON Schemas and transport bounds before authentication. See
[`PROTOCOL.md`](PROTOCOL.md) and
[`ADR-0001-PUBLIC-ABI.md`](ADR-0001-PUBLIC-ABI.md).
`NodeInfo` is a unit variant, so the request is:

```json
{"op":"node_info"}
```

and a healthy server replies:

```json
{"status":"node_info","agent_count":0,"running_agents":0}
```

Round-trip from the host with bash:

```bash
exec 3<>/dev/tcp/127.0.0.1/7777
printf '{"op":"node_info"}\n' >&3
head -1 <&3
```

## Healthcheck

The compose healthcheck does the same round-trip inside the container using
`nc` (netcat-openbsd, installed in the runtime stage) and requires the reply to
contain `"status":"node_info"`. A port-open probe alone is not sufficient — the
check proves the kernel is actually serving.

## Persistence

The service mounts the named `starlings-data` volume at `/data`, where the
rendered `config.toml` and the SQLite `starlings.db` live. State survives:

```bash
docker compose restart starlings-server   # comes back healthy on the same volume
```

Tear down without deleting state:

```bash
docker compose down        # keeps named volumes
```

The server profile also mounts `starlings-backups` at `/backups` and enables a
verified startup backup plus hourly maintenance. It always keeps 24 backups and
expires additional backups after seven days. Inspect the scheduler through the
system-only client:

```bash
cargo run -p starlings-cli --bin starlingsctl --locked -- \
  --addr 127.0.0.1:7777 --token "$STARLINGS_SERVER_TOKEN" backup-status
```

The backup volume is separate from live state but remains on the same Docker
host. Replicate verified backups to another failure domain before treating them
as node-loss disaster recovery.

The running server creates backups only in its configured `/backups` managed
root. A confirmed agent, user, or tenant erasure locks that root, verifies and
removes every current-installation backup, and only then commits live deletion.
An unknown, corrupt, foreign, augmented, symlinked, or unavailable-key entry
causes erasure to fail closed before the database changes. The next startup or
scheduled cycle publishes a clean post-erasure recovery point. Any replica
copied outside this root must implement the same deletion request through its
independent object-store lifecycle; Starlings cannot erase an unconfigured
external copy.

The profile also mounts `starlings-keys` at `/keys`. On first boot the entrypoint
creates `/keys/storage.json` without overwrite; subsequent boots require that
exact key and SQLCipher-authenticate the database before schema access. Export
the key volume to an independently protected recovery location. It is
deliberately absent from `starlings-backups`; losing it makes every backup from
that key generation unrecoverable.

After an offline key rotation, point `STARLINGS_STORAGE_KEY_PATH` at the new key
and set `STARLINGS_STORAGE_RETIRED_KEY_PATHS` to colon-separated old key files
still referenced by retained backups. Retired keys are not accepted by the
live database; they only let verified retention process older generations.

The development Compose profile does not ship a signing secret. For production,
generate one with `starlingsctl backup-key-generate`, retain the public trust JSON
outside the backup host, mount the private PKCS#8 file read-only, and set
`STARLINGS_BACKUP_SIGNING_KEY_PATH` plus `STARLINGS_BACKUP_SIGNING_KEY_ID`
together. The entrypoint rejects unpaired, relative, missing, or symlinked key
paths. Use `backup-verify --storage-key STORAGE.json --require-signature
TRUST.json` and `backup-restore ... --storage-key STORAGE.json
--require-signature TRUST.json --confirm-offline` for recovery qualification.

## Optional hardening

`starlings-server` honors these environment variables (see
`crates/cli/src/bin/starlings-server.rs`):

- `STARLINGS_SERVER_TOKEN` — require token auth as the first syscall on each
  connection.
- `STARLINGS_SERVER_TLS_CERT` / `STARLINGS_SERVER_TLS_KEY` — terminate TLS (rustls) on
  the TCP bind.
- `STARLINGS_SERVER_TLS_CLIENT_CA` — require a client certificate chaining to this
  PEM CA bundle. This requires the TLS cert/key variables and rejects peers
  before the syscall protocol handshake.
- `STARLINGS_SERVER_TLS_CLIENT_CRL` — optional PEM CRL bundle for individual mTLS
  client-certificate revocation. It requires `STARLINGS_SERVER_TLS_CLIENT_CA`;
  unknown revocation status fails closed and CRL expiry is enforced.
- `STARLINGS_SERVER_TLS_RELOAD_TRIGGER` — enable restart-free replacement of the
  configured certificate, key, optional client CA, and optional CRL. The trigger
  file must exist at startup. Install every new PEM with an atomic rename, then
  atomically replace this small trigger file with different content. The server
  validates the complete candidate before one atomic generation change; a bad
  or partial update leaves the old generation active. Existing sessions finish
  their current request and close before another request is accepted.
- `STARLINGS_SERVER_TLS_RELOAD_INTERVAL_SECONDS` — trigger polling interval,
  `1..=3600` seconds (default `5`). It is accepted only when
  `STARLINGS_SERVER_TLS_RELOAD_TRIGGER` is set.
- `STARLINGS_SERVER_UNIX` — bind a Unix-domain socket instead of TCP.

## Run it in the cloud

The same image runs on any container platform. The shape that is supported
today is **one container per tenant**: one `starlings-server`, one data
volume, one set of keys. The kernel is a single SQLite writer, so a tenant is
never spread over several replicas; run one replica and let the platform
restart it.

Images are published on release tags as `ghcr.io/<owner>/<repo>:<version>`
and `:<version>-sandbox`. Each release's notes list both by digest; deploy by
digest.

**Volumes.** Mount a persistent volume at `/data`. It holds `config.toml`,
`starlings.db` and the agents' managed workspaces (`/data/workspaces`, or
`STARLINGS_WORKSPACE_ROOT`), so an agent finds its files again after a
restart or a reschedule onto another node. Mount `/backups` on a separate
volume and replicate it elsewhere. `/keys` holds the storage key the
entrypoint generates on first boot; prefer a platform secret instead (below).

**Secrets.** Inject each as a read-only file from the platform's secret store
(Kubernetes Secret, ECS secrets, Fly secrets written to a file) rather than
as a plain variable:

- the storage key, `STARLINGS_STORAGE_KEY_PATH` (keep a copy outside the
  platform: without it backups cannot be restored);
- the receipt signing key, `STARLINGS_RECEIPT_SIGNING_KEY_PATH`, created with
  `starlingsctl receipt keygen` and mounted with mode `0400` or `0440`
  (docs/OBSERVABILITY.md); a key others can read is refused at start-up;
- `STARLINGS_SERVER_TOKEN` and the TLS certificate and key, unless TLS ends
  at the platform's load balancer;
- the model provider's API key (docs/PROVIDERS.md).

**Health.** Probe with the `node_info` syscall, as the Compose healthcheck
does; an open port is not proof the kernel is up.

**Restarts.** Conversation turns survive a restart on the same volume: a
turn waiting for a question or a tool approval asks again with the same
request id, and a plan approval is always asked again (docs/PROTOCOL.md,
"After a server restart"). A turn that was mid-generation ends
`interrupted`; the client starts a new one.

**Commands and git.** The default image has no command sandbox, so
`run_command` and the git tools are refused. Use the `-sandbox` variant
(bubblewrap, git, process isolation on) only where the platform allows user
namespaces in the container, and preferably inside a gVisor, Kata or
Firecracker boundary: docs/SANDBOX.md, "Running the process sandbox in a
container", lists the options it needs. AWS Fargate cannot run it.

**Still missing.** These are not in the repository yet:

- a session router or control plane that creates, starts and stops one
  instance per tenant or session and maps thread ids to instances;
- deployment templates (Helm chart, Fly, ECS) with volumes, secrets, network
  policy and the health probe;
- a remote sandbox backend that runs commands in a separate microVM per
  session, so the server and the agent's code do not share a machine;
- workspace snapshot and restore to object storage;
- scheduled remote backups (today replication is up to the operator);
- a scoped credential for a router to act for a user without the operator
  token;
- a platform egress allow-list: the in-kernel proxy filters only programs
  that honour proxy variables. This is the platform's job.

## Observability

`starlings-server` (and the `starlings` CLI) install a `tracing` subscriber at startup,
so the kernel's structured logs actually emit:

- `RUST_LOG` — env-filter directive; defaults to `info` when unset (e.g.
  `RUST_LOG=kernel=debug,info`).
- `LOG_FORMAT=json` (or `STARLINGS_LOG_FORMAT=json`) — emit machine-readable JSON
  log lines for ingestion, including the current correlation span and its
  wire→kernel→component parent path. Any other value keeps the human-readable
  format. Request IDs, credentials, prompts, contents, arguments, paths, and
  URLs are not metric labels.

### Metrics

The kernel renders a Prometheus text exposition (format version `0.0.4`) from
the syscall-gate enforcement counters, agent counts, backup maintenance
health, system token/api totals, and process uptime. There are two ways to read
it:

The complete compatibility and privacy contract, SLO targets, alert rules, and
runbooks are in [`OBSERVABILITY.md`](OBSERVABILITY.md).

- **Over the wire** — the `metrics` syscall (`{"op":"metrics"}`) returns the
  exposition in a `metrics` reply; the SDK exposes it as
  `KernelClient::metrics()`.
- **HTTP scrape endpoint** — set `STARLINGS_SERVER_METRICS_ADDR` (e.g.
  `0.0.0.0:9090`) to start a tiny built-in HTTP listener. `GET /metrics`
  returns `200` with the exposition; any other path returns `404`. The endpoint
  is only opened when the variable is set, so it costs nothing by default. In
  `docker-compose.yml` the `starlings-server` service sets it and publishes
  `9090`, so a scraper can hit `http://localhost:9090/metrics`.

Sample exposition:

```
# HELP starlings_syscall_gate_total Tool-call decisions made by the syscall gate, by result.
# TYPE starlings_syscall_gate_total counter
starlings_syscall_gate_total{result="allowed"} 5
starlings_syscall_gate_total{result="denied_capability"} 2
starlings_syscall_gate_total{result="denied_mac"} 0
starlings_syscall_gate_total{result="denied_cgroup"} 0
starlings_syscall_gate_total{result="denied_namespace"} 1
starlings_syscall_gate_total{result="denied_unknown"} 0
starlings_syscall_gate_total{result="denied_approval"} 0
# HELP starlings_syscall_gate_audited_total Allowed tool calls that also matched a MAC audit rule.
# TYPE starlings_syscall_gate_audited_total counter
starlings_syscall_gate_audited_total 0
# HELP starlings_agents Total agents the kernel hosts.
# TYPE starlings_agents gauge
starlings_agents 3
# HELP starlings_running_agents Agents currently executing a turn.
# TYPE starlings_running_agents gauge
starlings_running_agents 1
# TYPE starlings_backup_successes_total counter
starlings_backup_successes_total 4
# TYPE starlings_backup_signing_enabled gauge
starlings_backup_signing_enabled 1
# TYPE starlings_backup_consecutive_failures gauge
starlings_backup_consecutive_failures 0
# HELP starlings_tokens_consumed_total Tokens consumed across all agents.
# TYPE starlings_tokens_consumed_total counter
starlings_tokens_consumed_total 1280
# HELP starlings_api_calls_total LLM API calls made across all agents.
# TYPE starlings_api_calls_total counter
starlings_api_calls_total 7
# HELP starlings_process_uptime_seconds Seconds since this server process rendered its first metrics.
# TYPE starlings_process_uptime_seconds gauge
starlings_process_uptime_seconds 42
```
