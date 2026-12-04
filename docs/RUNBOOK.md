# Starlings — Docker Runbook

For credential compromise, tenant leak, malicious package, node/process loss,
corrupt database, and provider outage, use the separate
[incident-response runbook](INCIDENT_RESPONSE.md). Preserve evidence and follow
its containment steps before ordinary troubleshooting.

Two ways to run Starlings in a container, ordered by how much they need:

| Tier | What runs | LLM needed? | Keys needed? | Proves |
|------|-----------|-------------|--------------|--------|
| **1 — Keyless OS demo** | `os-demo` binary | No | No | The load-bearing OS layer: syscall-gate capability / cgroup / namespace / scheduler enforcement |
| **2 — Full interactive CLI** | `starlings` binary against Ollama | Yes (local Ollama) | No (keyless via Ollama) | The end-to-end think→act→observe agent loop through the kernel |

The image builds only `starlings-cli` (binary `starlings`) and `os-benchmark` (binaries
`os-demo`, `os-benchmark`, `stress-test`). `crates/tauri-app` is **never** built
(it needs GTK/WebKit), so the image stays slim.

---

## Prerequisites

- Docker Engine + the Compose v2 plugin (`docker compose`, not the legacy `docker-compose`).
- No API keys for Tier 1 or for the Ollama path of Tier 2.
- A few GB of disk for the Ollama model in Tier 2.
- GPU optional (CPU inference works; it is just slower — see Troubleshooting).

---

## Tier 1 — Keyless OS enforcement demo (no LLM, no keys)

This is the fastest proof that the OS layer is real. It runs `os-demo`, which
boots the in-memory kernel and exercises the syscall gate directly.

### 1. Build the image

```bash
docker build -t starlings:latest .
```

The first build is slow (it compiles the kernel, adapters, CLI and benchmark
crates from scratch — see Troubleshooting → "slow first build"). Subsequent
builds reuse Docker layer cache.

### 2. Run the demo

```bash
docker run --rm starlings:latest
# (os-demo is the default CMD; this is equivalent to:)
docker run --rm starlings:latest os-demo
```

Expected output (exit code 0, `10 passed, 0 failed`):

```
════════════════════════════════════════════════════════════
  Starlings — load-bearing enforcement demo (keyless, no LLM)
════════════════════════════════════════════════════════════

[1] BOOT: kernel::boot_in_memory() (spawns scheduler observer)
    booted; full-access agent uuid=... pid=1
    booted; read-only  agent uuid=... pid=2
  [PASS] boot — two agents registered with distinct PIDs on the syscall gate

[2] CAPABILITY: caps are derived from permission_profile at agent creation
  [PASS] capability/full-access write_file allowed ...
  [PASS] capability/read-only write_file denied — Err(MissingCapability(16))
  [PASS] capability/read-only run_command denied — Err(MissingCapability(64))
  [PASS] capability/read-only read_file allowed ...

[3] CGROUP CONCURRENCY: tight cgroup (one active tool call)
  [PASS] cgroup/second concurrent call denied — Err(CgroupToolLimit)
  [PASS] cgroup/after-release allowed — Ok(...)

[4] NAMESPACE: tool registered in a namespace the agent is NOT a member of
  [PASS] namespace/foreign tool denied — Err(NotInNamespace{...})
  [PASS] namespace/after-join tool resolves — Ok(1)

[5] SCHEDULER/PROCFS: sleep 150ms, read /system/current_agent
    /system/current_agent = Some("1")  (live pids: ["1", "2"])
  [PASS] scheduler/current_agent published by observer

════════════════════════════════════════════════════════════
  RESULT: 10 passed, 0 failed
════════════════════════════════════════════════════════════
```

**What it proves:** capability checks (read-only agents can't write or run
commands), cgroup concurrent-tool enforcement, namespace isolation of tools, and
the scheduler observer publishing live PIDs into procfs — all without any LLM.
Durable provider/cgroup token accounting is exercised by the provider-backed
restart regressions rather than this keyless demo.

### Optional: the kernel benchmarks (also keyless)

```bash
docker run --rm starlings:latest os-benchmark
docker run --rm starlings:latest stress-test
```

---

## Tier 2 — Full interactive CLI against Ollama (keyless LLM)

The `starlings` CLI's default provider is `azure-openai`, which needs a cloud key.
The **keyless** route is the `local` (Ollama) provider. The container's
entrypoint wires this up for you from environment variables (set in
`docker-compose.yml`): it writes a `config.toml` with `llm_provider = "local"`
and points the Ollama URL at `http://ollama:11434`.

> The CLI **panics at startup** if its provider is unreachable. So for Tier 2,
> Ollama must be running *and* have a model pulled before you launch `starlings`.

### 1. Start the stack

```bash
docker compose up -d --build
```

This builds the `starlings` image (if needed) and starts the `ollama` service.
`starlings` waits for `ollama` to become healthy (its healthcheck calls
`ollama list`, which is what the CLI's adapter probes via `/api/tags`).

### 2. Pull a model into Ollama (one time)

```bash
docker compose exec ollama ollama pull llama3.2
```

The model name must match `STARLINGS_MODEL` in `docker-compose.yml` (default
`llama3.2`). If you pull a different model, update that env var to match.

### 3a. Run the interactive REPL

```bash
docker compose run --rm starlings starlings
```

You get the interactive `starlings` prompt. Type a request; the CLI runs the
think→act→observe loop through the kernel against your local Ollama model.
Slash commands like `/history`, `/id`, `/quit` are available.

### 3b. Or run a one-shot command

```bash
docker compose run --rm starlings starlings -c "list three facts about Linux cgroups"
```

### 3c. Or pipe input

```bash
echo "summarize this" | docker compose run --rm -T starlings agent "be terse"
```

**What it proves:** the full agent runtime — config load, provider
registration, kernel orchestration, and the execution loop — works end to end
against a real (local) model, with conversation state persisted to
`starlings.db` under the `/data` volume.

### Stop the stack

```bash
docker compose down            # keep volumes (models + db persist)
docker compose down -v         # also delete volumes (fresh start)
```

---

## Where state lives

Inside the `starlings` container everything is under `/data` (a named volume
`starlings-data`):

- `/data/config/starlings/config.toml` — rendered by the entrypoint from env vars.
- `/data/share/starlings/starlings.db` — the SQLite kernel/conversation store.
- `/backups` — verified automatic snapshots when scheduled backups are enabled.
- `/keys/storage.json` — owner-only SQLCipher key in the separate
  `starlings-keys` volume.

`HOME`, `XDG_CONFIG_HOME` and `XDG_DATA_HOME` are pinned in the Dockerfile /
compose so the `dirs` crate resolves these paths deterministically. There is no
dedicated data-dir env var in the app — it follows XDG.

Ollama models live in the `ollama-models` volume at `/root/.ollama`.

---

## Environment variables

Consumed by `docker/entrypoint.sh` to render `config.toml`:

| Var | Default | Maps to |
|-----|---------|---------|
| `STARLINGS_LLM_PROVIDER` | `local` | `config.llm_provider` |
| `STARLINGS_MODEL` | `llama3.2` | `config.default_model` |
| `OLLAMA_BASE_URL` | `http://ollama:11434` (compose) / `http://localhost:11434` (image default) | `api_keys.local` (the Ollama URL field) |
| `STARLINGS_BACKUP_ENABLED` | `false` (image) / `true` (server Compose profile) | `backup.enabled` |
| `STARLINGS_BACKUP_ROOT` | `/backups` | `backup.root` |
| `STARLINGS_BACKUP_INTERVAL_SECONDS` | `3600` | `backup.interval_seconds` |
| `STARLINGS_BACKUP_RUN_ON_START` | `true` | `backup.run_on_start` |
| `STARLINGS_BACKUP_KEEP_LATEST` | `24` | `backup.keep_latest` |
| `STARLINGS_BACKUP_MAX_AGE_SECONDS` | `604800` | `backup.max_age_seconds` |
| `STARLINGS_STORAGE_ENCRYPTION_REQUIRED` | `false` (image) / `true` (Compose) | `storage_encryption.required` |
| `STARLINGS_STORAGE_KEY_PATH` | unset (image) / `/keys/storage.json` (Compose) | `storage_encryption.key_path` |
| `STARLINGS_STORAGE_KEY_ID` | `container-storage-1` | initial generated key ID |
| `STARLINGS_STORAGE_KEY_AUTO_GENERATE` | `false` (image) / `true` (Compose) | generate once when the mounted key path is absent |
| `STARLINGS_STORAGE_RETIRED_KEY_PATHS` | unset | colon-separated absolute key files used only for historical backup retention |

Backup roots must be absolute. Boolean, path, and numeric environment values
are validated before the entrypoint writes configuration. The application also
validates that the interval, age, and minimum retained count form a safe policy
before creating its data directory.

The Compose key volume is a separate recovery dependency. Copy it to an
independently protected location before relying on backups. `docker compose
down -v` deletes data, backups, and the only local key copy. Existing plaintext
volumes are not silently migrated; stop the stack and run `starlingsctl
storage-encrypt ... --confirm-offline` as documented in
[`DURABILITY.md`](DURABILITY.md).

Cloud-provider keys are read directly from the process environment by the CLI
(no TOML needed) — set these and switch `STARLINGS_LLM_PROVIDER` accordingly:

| Provider (`STARLINGS_LLM_PROVIDER`) | Required env vars |
|-----------------------------------|-------------------|
| `azure-openai` (app default) | `AZURE_OPENAI_API_KEY`, `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_DEPLOYMENT`, `AZURE_OPENAI_API_VERSION` |
| `openai` | `OPENAI_API_KEY` |
| `anthropic` | `ANTHROPIC_API_KEY` |
| `local` (keyless, default here) | none — uses `OLLAMA_BASE_URL` + `STARLINGS_MODEL` |

---

## Troubleshooting

**CLI panics at startup: "Failed to connect to LLM..."**
The selected provider is unreachable. For the `local` path this means Ollama is
down or has no model. Fix: ensure `docker compose up -d` shows `ollama` healthy,
then `docker compose exec ollama ollama pull <model>` with the model matching
`STARLINGS_MODEL`. For cloud providers it means no/invalid key — set the right
key env var (table above). Tier 1 (`os-demo`) never connects to an LLM and so
never hits this.

**Model not pulled / "model not found".**
Run `docker compose exec ollama ollama pull llama3.2` (or your chosen model).
Verify it landed with `docker compose exec ollama ollama list`. The name must
exactly match `STARLINGS_MODEL` in `docker-compose.yml`.

**No GPU.**
CPU inference works out of the box — the GPU `deploy:` block in
`docker-compose.yml` is commented out. Expect slower responses and pick a small
model (e.g. `llama3.2`, `qwen2.5:3b`). To enable GPU, install the
nvidia-container-toolkit on the host and uncomment the `deploy:` block under the
`ollama` service.

**Slow first build.**
The first `docker build` compiles the entire Rust dependency graph (tokio,
reqwest, wasmtime, rusqlite-bundled, etc.) and can take many minutes. This is
expected. Docker layer cache makes rebuilds fast as long as `Cargo.lock` and the
sources copied before the `cargo build` step don't change. Do **not** switch to
`cargo build --workspace` to "fix" anything — that pulls in `tauri-app` and its
GTK/WebKit system deps, which are not installed in this image and will fail.

**`config.toml` not taking effect.**
The entrypoint regenerates `/data/config/starlings/config.toml` on every
start from the env vars. If you hand-edit it, your edits are overwritten next
run — change the env vars in `docker-compose.yml` instead (or override the
entrypoint).

**Interactive prompt exits immediately / no TTY.**
Use `docker compose run --rm starlings starlings` (compose `run` allocates a TTY since
`tty: true` / `stdin_open: true` are set). For raw `docker run`, add `-it`:
`docker run -it --rm starlings:latest agent`.

**Permission denied writing to /data.**
The container runs as the non-root `starlings` user (uid 10001) and `/data` is
chowned to it in the image. If you bind-mount a host directory over `/data`,
ensure it is writable by uid 10001 (or use the named volume, the default).

---

## Quick reference

```bash
# Tier 1 — keyless OS enforcement demo
docker build -t starlings:latest .
docker run --rm starlings:latest                       # os-demo (default)

# Tier 2 — full CLI against local Ollama
docker compose up -d --build
docker compose exec ollama ollama pull llama3.2
docker compose run --rm starlings starlings                # interactive
docker compose run --rm starlings starlings -c "..."       # one-shot
docker compose down -v                               # tear down + wipe volumes
```
