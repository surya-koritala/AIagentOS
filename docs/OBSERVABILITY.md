# Production observability contract

Starlings telemetry contract v1 defines the names, types, units, and complete
bounded label sets of every Prometheus family exported by the kernel. The
machine-readable source of truth is
[`observability/telemetry-contract-v1.toml`](../observability/telemetry-contract-v1.toml);
regression tests compare every rendered `# TYPE` family with that catalog and
reject forbidden high-cardinality label classes.

The contract is compatibility-sensitive. A patch may add a family only by
updating the catalog, tests, documentation, and alerting. Renaming a family,
changing its type or unit, removing a label value, or changing a label's meaning
requires a new contract version. Counters reset on process restart.

## Request accounting and traces

Every dispatched syscall is assigned a server-generated UUID correlation ID.
It is written only to structured trace spans; it never enters Prometheus labels
or durable user data. Streaming keeps its caller-visible request ID for
cancellation but uses a separate server correlation ID for logs.

The structured span path is:

```text
starlings.request
└── kernel.dispatch
    └── kernel.component (kernel | provider | tool | persistence)
```

`LOG_FORMAT=json` includes the current span and complete span list. The request
event contains the static authorization action, fixed subsystem, outcome, and
duration. It does not record credentials, tenant/user/agent IDs, prompts,
memory contents, tool arguments/results, paths, or URLs.

`starlings_requests_total` classifies each completed dispatch as `success`,
`rejected`, `failed`, `timed_out`, or `cancelled`. Rejections include expected
client, authentication, authorization, policy, quota, lifecycle, and not-found
responses; they are not availability failures. Dropping an in-flight dispatch
records `cancelled`, so transport cancellation cannot leak the in-flight gauge.
The fixed request-latency histogram supports p95/p99 calculations without
request, tenant, agent, tool, or provider labels.

Protocol negotiation, malformed framing rejected before dispatch, the raw HTTP
scrape handler, and external provider-side spans are not yet separate metric
series. The request spans above are exported as JSON logs only. Agent turns
additionally produce OpenTelemetry GenAI spans, described in
[OpenTelemetry GenAI spans](#opentelemetry-genai-spans); those are a separate,
opt-in export and are not part of telemetry contract v1.

## Export, disable, and privacy

Metric HTTP export is opt-in: leave `STARLINGS_SERVER_METRICS_ADDR` unset to keep
the listener disabled. The system-authorized wire `metrics` operation remains
available to trusted operators and cannot be disabled independently in v1.
Set `LOG_FORMAT=json` to export structured traces on stdout, or set
`RUST_LOG=off` to disable log emission. These settings disable export, not the
small process-local counters used by the operator snapshot.

Metrics intentionally contain only the enumerated bounded labels in the
contract. Correlation UUIDs exist only for the lifetime of a structured log
span. JSON trace export still reveals timing, static operation names, bounded
component names, and whether the caller was tenant-scoped; operators must apply
their normal log access, transport, retention, and deletion controls. Agent,
tenant, user, credential, provider, tool, path, URL, prompt, content, argument,
and result values are neither request metric labels nor request-span fields.

## OpenTelemetry GenAI spans

Each agent turn can be exported as OpenTelemetry spans that follow the GenAI
semantic conventions. The kernel pins the convention version it emits in
`kernel::tracepoints::GENAI_SEMCONV_VERSION` (`1.37.0`, schema URL
`https://opentelemetry.io/schemas/1.37.0`). **The GenAI conventions are in
Development status upstream**: attribute names may still change, and a change
means bumping that constant and the names in `kernel::tracepoints::attr`
together. Every name in the table below is a constant in that module and the
tests assert against the constants, not against string literals.

Spans are compiled in behind the kernel cargo feature `otel`. The `starlings`,
`starlingsctl` and `starlings-server` binaries enable it by default
(`starlings-cli` feature `otel`); the desktop app and library embedders do not
unless they opt in. Compiled in is not the same as exporting: export is off
until configured.

### Span tree

```text
invoke_agent {agent name}                     one per turn (send_message / resume)
├── chat {model}                              one per provider call, retries included
├── execute_tool {tool}                       one per tool call the gate decided on
├── chat {model}
└── ...

invoke_agent {parent}                         a parent turn that is still running
└── invoke_agent {cloned child}               child turn started while it runs
```

A cloned child agent's turn is a child of the parent agent's `invoke_agent`
span only when the parent's turn is in flight when the child's turn starts.
Otherwise the child turn is a root span that carries
`starlings.parent.agent.id`. Delegation over IPC is asynchronous and does not
currently carry span context, so those turns are separate traces.

### Attributes

| Attribute | Span | Meaning |
|---|---|---|
| `gen_ai.operation.name` | all | `invoke_agent`, `chat` or `execute_tool` |
| `gen_ai.agent.id`, `gen_ai.agent.name` | `invoke_agent` | Agent id and name |
| `gen_ai.provider.name` | `invoke_agent`, `chat` | Provider id as registered with the kernel |
| `gen_ai.request.model` | `invoke_agent`, `chat` | Model the session was created for |
| `gen_ai.response.model` | `chat` | Model that answered, when reported |
| `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens` | `invoke_agent`, `chat` | Token usage |
| `gen_ai.conversation.id` | `invoke_agent` | Conversation id |
| `gen_ai.tool.name`, `gen_ai.tool.call.id` | `execute_tool` | Tool and call id |
| `error.type` | any failed span | Bounded error class; span status is `Error` |
| `starlings.gate.decision` | `execute_tool` | `allowed`, `denied`, `approval_required`, ... |
| `starlings.gate.reason` | `execute_tool` | Reason for a call that was not allowed; resources are hashed |
| `starlings.policy.version` | `invoke_agent` | Digest of the MAC policy and capability set in force |
| `starlings.tool.required_capabilities` | `execute_tool` | Capabilities the tool declaration requires |
| `starlings.tool.approval_used` | `execute_tool` | Approval policy that applied to an allowed call |
| `starlings.tool_call.tier` | `invoke_agent` | Tool-call tier of the model |
| `starlings.tool_call.malformed` | `invoke_agent` | Malformed tool calls in the turn |
| `starlings.budget.steps`, `.tool_calls`, `.tokens`, `.cost_micro_usd` | `invoke_agent` | Budget consumed by the turn |
| `starlings.stop.reason` | `invoke_agent` | Why the turn ended (same value as the receipt) |
| `starlings.request.id` | `invoke_agent` | Request id of the turn |
| `starlings.receipt.id`, `starlings.receipt.stored` | `invoke_agent` | Signed run receipt for the turn and whether it was stored |
| `starlings.parent.agent.id` | `invoke_agent` | Clone parent, when there is one |
| `gen_ai.input.messages`, `gen_ai.output.messages`, `gen_ai.tool.call.arguments`, `gen_ai.tool.call.result` | `chat`, `execute_tool` | Content. **Only with `capture_content = true`** |

### Privacy defaults

No prompt, completion, tool argument or tool result is put on a span unless
`[otel] capture_content = true`. Resource identifiers in gate reasons (paths,
URLs) are replaced by an opaque hash. Agent ids, agent names, tool names, model
and provider ids are exported: treat the collector as a system that holds
agent metadata. Turning `capture_content` on sends conversation content to the
collector and everything downstream of it.

### Sending spans to a collector

```toml
[otel]
enabled = true
endpoint = "http://localhost:4318"   # OTLP/HTTP base; spans go to <endpoint>/v1/traces
service_name = "starlings"
capture_content = false
max_queue_size = 2048                # spans buffered; more are dropped while full
export_timeout_seconds = 10
```

The standard environment variables override the file:
`OTEL_EXPORTER_OTLP_ENDPOINT` (setting it also enables export),
`OTEL_EXPORTER_OTLP_HEADERS` (`key=value,key2=value2`; use this for collector
credentials so they stay out of the config file) and `OTEL_SERVICE_NAME`.

Any OpenTelemetry Collector with an `otlp` receiver that has the `http`
protocol enabled (port 4318 by default) accepts the export:

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
exporters:
  debug: {}
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [debug]
```

The exporter speaks OTLP/HTTP with protobuf bodies only (no gRPC, no JSON
encoding). Spans are queued in a bounded buffer and exported from a dedicated
thread, so a slow or unreachable collector never delays or fails a turn; spans
are dropped when the queue is full and the queue is flushed on kernel
shutdown. The Prometheus metrics endpoint is unchanged by any of this.

Verified only against in-process and local mock collectors. Export to a real
collector, TLS collector endpoints and vendor backends have not been
exercised.

## Signed run receipts

Every agent turn (`send_message`, streaming or not, and a resumed checkpoint)
produces one signed receipt: a tamper-evident record of what ran, under which
policy, and what the gate decided. Turns that fail, are cancelled or stop on a
budget get a receipt too. Receipts are stored in the kernel database
(`run_receipts`) and erased with the agent or tenant they belong to.

The installation signs with an Ed25519 key held in
`<data_dir>/receipt-signing-key.pk8` (owner-only) unless another key is
configured (below). An in-memory kernel uses an ephemeral key that is lost on
exit. The key id is the lowercase hex SHA-256 of the public key.

### Keeping the signing key out of the data directory

A key in the data directory sits on the same volume as the receipts it signs,
so whoever can copy the volume can also sign. In a deployment, mount the key
from a secret store instead:

```bash
starlingsctl receipt keygen receipt-signing-key.pk8 receipt-key.json
# store receipt-signing-key.pk8 in the secret store; publish receipt-key.json
```

```toml
[receipts]
signing_key_path = "/run/secrets/receipt-signing-key.pk8"
```

The container image reads `STARLINGS_RECEIPT_SIGNING_KEY_PATH`. The file must
be an Ed25519 PKCS#8 document, a regular file and not a symbolic link. On Unix
it must not be readable or writable by other users and not writable by its
group: `0400`, `0440`, `0600` and `0640` are accepted, so a secret mounted for
the service's group works. Anything else, or a missing file, stops the kernel
at start-up; the file is never created or changed, and no key is written into
the data directory. On Kubernetes mount the secret with `defaultMode: 0440`
and `subPath` (the default secret volume presents each key as a symbolic
link, which is refused).

An external key-management service can sign instead, so the private key never
enters the process: implement `kernel::receipt::ReceiptKeyBackend` (public key,
raw Ed25519 signature of the given bytes, a description), wrap it with
`ReceiptSigner::from_backend` (which checks one probe signature against the
public key) and install it with `AgentKernelImpl::set_receipt_signer` before
the first turn. No such backend ships with Starlings; the trait is tested with
an in-process stand-in only.

The public key is published by the read-only `receipt_public_key` operation
(`starlingsctl receipt public-key`). Publish it, and its key id, somewhere
outside the deployment as well.

**Rotation.** Restart with a new key. Each key the kernel signs with is
recorded in the database (`receipt_signing_keys`: key id, public key, where it
was held, first and last activation), the chain continues across the change,
and `verify_stored_receipt_chain` accepts receipts signed by any recorded key.
That list lives beside the receipts, so it is a consistency check only: keep
the public key file published for every key you retire, and verify receipts
from before a rotation with that file.

### What a receipt contains

| Field | Content |
|---|---|
| `schema_version` | `1` |
| `receipt_id`, `request_id` | Receipt id; the caller's request id for streamed turns, otherwise generated |
| `tenant_id` | Owning tenant |
| `principal` | **Always `null` today**: the kernel does not know the delegating principal |
| `agent` | `id`, `name`, `permission_profile`, `capabilities`, `parent_agent_id` (clone parent) |
| `parent_receipt_id` | The clone parent's in-flight or latest receipt |
| `provider_id`, `model_id`, `tool_call_tier` | Provider, model and tool-call tier used |
| `started_at`, `ended_at` | RFC 3339 times |
| `tool_calls[]` | In order: `name`, `call_id`, `arguments_digest`, `result_digest`, `decision`, `reason`, `duration_ms`, `required_capabilities`, `approval_used`, `executed` (`false` for a dry-run call that was evaluated but not run; absent in older receipts means `true`), and `approval_source` when the approval was not asked of a person for this call (`plan:v<version>:<digest>:<step>` for a call an approved plan listed; absent otherwise) |
| `policy_version` | Digest of the MAC policy and capability set in force |
| `stop` | `reason` (`final_answer`, `step_budget`, `tool_call_budget`, `wall_time_budget`, `cost_budget`, `paused`, `error`, `cancelled`), `summary_produced`, `detail` |
| `usage` | Input/output/cached/total tokens, LLM requests, retries, tool calls, malformed tool calls, `estimated_cost_micro_usd` |
| `files_changed[]` | One entry per workspace path the turn changed, sorted by path: `path`, `before_digest` (before the turn's first change, `null` if absent), `after_digest` (after its last change, `null` if deleted). Taken from the file checkpoint journal ([CHECKPOINTS.md](CHECKPOINTS.md)); paths that could not be hashed are omitted |
| `mode` | `normal` or `dry_run`; absent in older receipts means `normal` |
| `sequence`, `previous_receipt_hash` | Per-agent chain: position (from 1) and `sha256:<hex>` of the previous signed receipt |
| `content` | Absent unless `[receipts] include_content = true`; then redacted, truncated previews |

Receipts hold digests, not content. `approval_used` names the approval policy
the tool declares; it is not a digest of the individual grant. A resumed
checkpoint's receipt reports cumulative usage, and a failed or cancelled
turn's usage carries tool-call counts only.

The signed form is canonical JSON (sorted keys, no insignificant whitespace,
integers only): `{algorithm, format, key_id, public_key_hex, receipt,
signature_hex}`. The signature covers the domain
`Starlings run receipt v1\0`, the key id and the canonical receipt bytes.
Verification rejects any non-canonical encoding, an unknown key, and any other
signing domain; there is no fallback.

### Listing, exporting and verifying

```bash
starlingsctl receipt list AGENT_ID [--since RFC3339] [--until RFC3339] [--limit N]
starlingsctl receipt show AGENT_ID RECEIPT_ID            # verified summary
starlingsctl receipt export AGENT_ID RECEIPT_ID receipt.json
starlingsctl receipt public-key receipt-key.json
```

Verification is offline. It needs the receipt file and the installation's
public key file, and no server:

```bash
starlingsctl receipt verify receipt.json --public-key receipt-key.json
```

It prints a summary and exits non-zero if the receipt was altered, was signed
by another key, or is not in canonical form. Without `--public-key` the
command asks the connected server for its key instead. Obtain the public key
over a channel you trust: a receipt verified against a key taken from the same
untrusted place as the receipt proves nothing. From Rust, use
`kernel::receipt::verify_receipt` and `verify_receipt_chain`; the latter also
detects a removed or reordered receipt in an agent's chain.

A receipt that could not be signed or stored never fails the turn: the failure
is logged and counted in `starlings_receipt_write_failures_total`.

## Release-candidate SLO targets

These are qualification targets, not a claim that the current release has
already met them:

| Required SLI | Measurement | Target | Window |
| --- | --- | --- | --- |
| Availability | `success / (success + failed + timed_out + cancelled)` | at least 99.5% | rolling 30 days |
| Syscall latency | request histogram, split by bounded subsystem | non-agent/tool p95 below 1 second; agent p95 below 30 seconds with provider profile | rolling 24 hours |
| Queue wait | turn/LLM wait-time deltas divided by admissions, plus waiting/capacity and starvation totals | mean below 250 ms and zero starvation increments under the qualified profile | rolling 24 hours |
| LLM success | eligible `starlings` request outcomes, provider health/circuit state, and exact live-provider qualification | at least 99% excluding policy/quota rejection | rolling 24 hours |
| Tool success | eligible `tool` request outcomes and gate decisions | at least 99.5% after allowed admission | rolling 24 hours |
| Auth and sandbox denial | rejected auth requests and bounded gate denial reasons | zero unexpected allows; denial volume has no success target | per release and incident |
| Data durability | quota-ledger health, storage encryption state, signed-backup success/freshness, and restore drill | ledger healthy continuously; verified backup within 25 hours; restore drill passes | continuous/per release |
| Checkpoint recovery | exact release checkpoint pause/restart/resume qualification report | 100% recovered or documented safe rejection; zero cross-tenant recovery | per release |
| Tenant isolation | authorization/gate evidence plus adversarial cross-tenant suite and game day | zero confirmed isolation violations | per release |

Eligible availability requests are `success + failed + timed_out + cancelled`.
`rejected` is excluded because policy enforcement and invalid input are expected
behavior. Release evidence must state request volume, subsystem mix, hardware,
provider/model, configuration, dataset, start/end timestamps, code SHA, and all
alert firings. Low-volume windows are not proof.

The fail-closed
[`release_slo_qualification.py`](../scripts/release_slo_qualification.py)
evaluator and protected
[`Release candidate SLO qualification`](../.github/workflows/release-slo-qualification.yml)
workflow implement this calculation. The minimum proof volumes, strict input
schema, exact-tag binding, evidence handoff, and retained report fields are
documented in
[`RELEASE_SLO_QUALIFICATION.md`](RELEASE_SLO_QUALIFICATION.md). Checked-in unit
fixtures prove the evaluator's rejection behavior; they are not release SLO
results. No exact release candidate has an eligible retained report yet.

The checked-in rules at
[`observability/prometheus-rules.yml`](../observability/prometheus-rules.yml)
implement fast operational signals. They do not replace the 30-day SLO report,
24-hour soak, fault injection, or release game day required by issue #125.
The checksum-pinned Prometheus 3.13.1 regression suite at
[`observability/prometheus-rule-tests.yml`](../observability/prometheus-rule-tests.yml)
parses the production rules and proves that every alert remains inactive before
its configured `for` interval, fires at the threshold, and clears when the
underlying signal recovers. This qualifies PromQL evaluation and rule state
transitions, not delivery through a deployment's Alertmanager receiver.
The importable
[`observability/grafana-dashboard.json`](../observability/grafana-dashboard.json)
uses only contract-v1 families and includes request success/rate/p95, queues,
gate decisions, durability, backup, and lifecycle panels.

Credential compromise, tenant leak, malicious package, node/process loss,
corrupt database, and provider outage have containment and recovery procedures
in [`INCIDENT_RESPONSE.md`](INCIDENT_RESPONSE.md). Its scheduled automated drill
retains exact-commit technical-control evidence while explicitly remaining
ineligible as proof of a human game day.

## Alert runbooks

### Availability budget burn

Confirm the contract version and deployment SHA, split
`starlings_requests_total` by subsystem/outcome, inspect correlated JSON spans for
the first failing subsystem, and check quota, queues, backup/storage health, and
provider availability. Stop new admission or drain the node if failures are
storage-integrity or isolation related. Do not retry non-retryable rejections.

### Request timeouts

Compare control-plane and agent histograms, then inspect turn and LLM waiting
gauges. Verify the configured wire/provider deadlines and correlated component
span. Drain only after preserving evidence; a timeout does not prove a provider
side effect stopped.

### Control-plane latency

Check storage locking, quota-ledger health, service supervisor state, and host
CPU/memory/I/O. Compare p95 by bounded subsystem. If persistence is implicated,
stop writes before filesystem or database repair.

### Agent-turn latency

Check turn admission, LLM core waiting, provider health/circuit state, retry
counts, context pressure, and model/provider profile. Avoid raising global
timeouts until bounded-memory and cancellation behavior are requalified.

### Quota ledger unhealthy

Stop new provider admission. Preserve the database, WAL, logs, code SHA, and
configuration. Follow the authenticated backup/corruption procedures in
[`DURABILITY.md`](DURABILITY.md); never bypass the fail-closed ledger check.

### Backup failures

Inspect the bounded backup status and storage logs, verify free space and
permissions, then run signed verification against independently retained trust
and the exact recovery anchor. Never delete the last verified recovery point.

### Backup stale

Confirm scheduling is enabled and the process clock is correct. Run a manual
signed backup, independently retain its exact anchor, and verify it before
clearing the alert. A local success is not immutable remote custody.

### Turn queue saturation

Inspect active/waiting/capacity, lifecycle state, starvation totals, and host
resources. Drain or add qualified capacity; do not increase concurrency past
the tested memory and provider bounds.

### Provider queue saturation

Inspect LLM in-flight/waiting/capacity, provider health, circuit breakers,
retry/failover, and quota receipts. Reduce admission or add a provider only when
its routing, residency, cancellation, and credential policies are qualified.

## Evidence still required

Production qualification remains open until an exact release candidate passes
the 24-hour sustained-load and resource/leak profile, real slow-client/provider
tests through the target TLS/proxy path, privacy disable/export verification,
target Alertmanager routing/receiver delivery tests, a human incident game day,
and independent review. The controlled four-wave backpressure fixture already
proves bounded admission plus its reviewed RSS ceiling; it does not replace the
long-duration target result. The Prometheus unit suite proves rule evaluation
but cannot prove an external page or ticket arrived. The deterministic
six-scenario incident drill is regression evidence, not operator/game-day
proof. Results must be attached to issue #125 with the exact commit and
workflow run. Missing infrastructure or credentials are `not_run`, never pass.
