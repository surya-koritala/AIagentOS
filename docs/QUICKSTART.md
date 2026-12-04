# Quickstart: a working agent in three commands

For Linux on x86_64. You need a model endpoint that speaks the OpenAI
chat-completions API: one you run yourself (llama.cpp, Ollama, vLLM, Glyd) or
a hosted one (OpenRouter, or any other compatible URL). No particular vendor is
required.

1. [Install](#1-install) the binaries.
2. [Point Starlings at a model](#2-point-starlings-at-a-model) and check it with `starlings models`.
3. [Run](#3-run): `starlings -c "..."`.

> **What has and has not been exercised.** The installer, the archive layout,
> `starlings --version`, `starlings --help` and the unconfigured first-run
> message were run for real from an installed archive during development.
> **No model endpoint was reachable in development, so none of the provider
> recipes in step 2 has been exercised against a live endpoint**; they follow
> the adapters' fixture tests and each server's documentation. See
> [PROVIDERS.md](PROVIDERS.md) for the exact evidence per provider.

## 1. Install

### Prebuilt archive

```bash
curl --proto '=https' --tlsv1.2 -fsSLO \
  https://raw.githubusercontent.com/surya-koritala/AIagentOS/main/scripts/install.sh
bash install.sh
```

Read `install.sh` before running it; it is deliberately not piped into a
shell. It needs `curl`, `sha256sum` and `unzip` (or `python3`), no root, and:

- detects the CPU architecture and C library, and stops with a reason on
  anything it has no archive for (non-Linux, musl, glibc older than 2.35);
- downloads `starlings-<tag>-<target>.zip` and `SHA256SUMS` from the GitHub
  release and **refuses to install unless the SHA-256 matches**;
- when [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/)
  is installed, also requires a valid Sigstore signature of `SHA256SUMS` from
  the release workflow (`--signature require` makes a missing `cosign` an
  error; without `cosign` it says that only the checksum was checked);
- installs `starlings`, `starlings-server`, `starlingsctl`, `starlings-tui`
  and `starlings-code` into `~/.local/bin`.

| Option | Effect |
|---|---|
| `--version <TAG>` | Install that release instead of the latest one |
| `--prefix <DIR>` | Install under `<DIR>/bin` instead of `~/.local/bin` |
| `--dry-run` | Print the URLs and destination; download and write nothing |
| `--signature auto\|require\|skip` | Sigstore policy described above |
| `--uninstall` | Remove the installed binaries (configuration and data are kept) |
| `--from-source` | Build from the checkout the script is in (see below) |

The repository is being renamed to `starlings`. Until the installer's default
changes, `STARLINGS_REPO=<owner>/<name> bash install.sh` selects another
repository.

**Release status.** Published releases up to v0.3.0 carry no binary archives,
and the stable release workflow does not yet publish (it is held on desktop
installer qualification). Until a release with CLI archives exists the
installer stops with "no published release" or "could not download", and the
source build below is the way in. The restricted release-candidate profile and
its full verification are described in [LINUX_CLI_RC.md](LINUX_CLI_RC.md).

### Build from source

Needs the Rust toolchain (1.97 or newer), a C compiler, `make` and `perl`
(SQLCipher and its OpenSSL are compiled in).

```bash
git clone https://github.com/surya-koritala/AIagentOS.git starlings && cd starlings
cargo install --locked --path crates/cli        # into ~/.cargo/bin
```

`scripts/install.sh --from-source` does the same into `~/.local/bin` and
records it for `--uninstall`. Either way you get `starlings`,
`starlings-server` and `starlingsctl`.

### What the binaries need at run time

The release binaries are dynamically linked against glibc (2.35 or newer:
`libc`, `libm`, `libgcc_s`) and no other shared library; SQLCipher and OpenSSL
are compiled in. HTTPS endpoints are verified against the system certificate
store, so the `ca-certificates` package must be installed. A fully static
(musl) build is not produced; see
[SUPPORTED_PLATFORMS.md](SUPPORTED_PLATFORMS.md).

**Running commands needs bubblewrap.** Out of the box
(`[sandbox] isolation = "filesystem"`) an agent can read and edit files in its
workspace and make allow-listed HTTP requests, but `run_command` runs nothing.
To let agents run commands, install bubblewrap (`sudo apt install bubblewrap`,
`sudo dnf install bubblewrap`) and set `isolation = "process"` as described in
[SANDBOX.md](SANDBOX.md). Without `bwrap`, or where unprivileged user
namespaces are disabled, every command is refused with
`process sandbox unavailable: …`; nothing ever runs unconfined. The archive
does not include the `starlings-sandbox-forwarder` helper, so sandboxed
commands started from a prebuilt install have no network even when hosts are
allow-listed; build the helper from source if you need that
(`cargo build --release -p starlings-kernel --bin starlings-sandbox-forwarder`).

## 2. Point Starlings at a model

Configuration is one file, `~/.config/starlings/config.toml`
(`$XDG_CONFIG_HOME/starlings/config.toml` if that is set; set
`STARLINGS_CONFIG` to an absolute path to use another file). Four keys are
required: `llm_provider`, `default_model`, `data_dir` and an `[api_keys]`
table, which may be empty. Create it once:

```bash
mkdir -p ~/.config/starlings ~/.local/share/starlings
cat > ~/.config/starlings/config.toml <<EOF
llm_provider = "llamacpp"
default_model = "default"
data_dir = "$HOME/.local/share/starlings"

[api_keys]
EOF
```

then replace the first two lines with the recipe for your endpoint, and check
it:

```bash
starlings models
```

`starlings models` asks the endpoint for its model list and prints each
model's context window and capabilities. It starts no agent and writes
nothing. Use an id it prints as `default_model`. When the endpoint does not
answer it prints `Discovery failed (...)` with the reason and shows only the
configured model; it still exits with status 0, so read the output.

If you start `starlings` before doing this, it prints these instructions and
exits instead of starting.

### Keep API keys out of your shell history

Do not type `export SOMETHING_API_KEY=...` at the prompt. Keep keys in a file
only you can read and load it into the shell that runs Starlings:

```bash
install -m 600 /dev/null ~/.config/starlings/env
${EDITOR:-nano} ~/.config/starlings/env        # one NAME=value per line
set -a; . ~/.config/starlings/env; set +a
```

A key can instead go under `[api_keys]` in `config.toml`
(`chmod 600 ~/.config/starlings/config.toml`), where it is stored in clear
text. `[provider] api_key_env = "NAME"` names the variable to read without
storing the key. The command-line binaries do not use the system keyring;
only the desktop application does.

### Recipes

Each recipe is the part of `config.toml` that changes. None was exercised
against a live endpoint in development.

**llama.cpp server** (`llama-server -m model.gguf --port 8080`). Not exercised
against a live endpoint in development.

```toml
llm_provider = "llamacpp"          # http://127.0.0.1:8080/v1
default_model = "default"          # llama-server serves the one model it loaded

# [provider]
# base_url = "http://127.0.0.1:8081/v1"   # another port or host
```

**Ollama, through its OpenAI-compatible endpoint** (`ollama serve`, then
`ollama pull <model>`). Not exercised against a live endpoint in development.

```toml
llm_provider = "openai-compatible"
default_model = "qwen2.5-coder:7b"         # a model you pulled

[provider]
base_url = "http://127.0.0.1:11434/v1"
```

(`llm_provider = "local"` uses Ollama's native API instead; see
[PROVIDERS.md](PROVIDERS.md).)

**OpenRouter.** Exercised once against the live endpoint; see
[LIVE_ACCEPTANCE.md](LIVE_ACCEPTANCE.md).

```toml
llm_provider = "openrouter"                # https://openrouter.ai/api/v1
default_model = "<an id from starlings models>"
```

with `OPENROUTER_API_KEY=...` in `~/.config/starlings/env`. The key is
required; without it Starlings reports that no provider is configured.

**Any other OpenAI-compatible URL** (vLLM, LM Studio, a gateway, a hosted
API). Not exercised against a live endpoint in development.

```toml
llm_provider = "openai-compatible"
default_model = "<the model id the server expects>"

[provider]
base_url = "https://llm.example.com/v1"    # include the /v1 suffix
# api_key_env = "MY_GATEWAY_KEY"           # variable holding the key, if any
```

The key, when the server wants one, is read from the variable named by
`api_key_env`, else `OPENAI_COMPATIBLE_API_KEY`. vLLM also has its own preset
(`llm_provider = "vllm"`, default `http://localhost:8000/v1`).

**Glyd** (local `glyd serve <MODEL>`). One option among the above, not a
requirement. Not exercised against a live endpoint in development.

```toml
llm_provider = "glyd"                      # http://127.0.0.1:8000/v1
default_model = "Qwen/Qwen3.5-9B:linnet"   # the model you served
```

Small local models often cannot call tools natively. Starlings then falls
back to constrained JSON output or prompt-described tools and says so at
start-up; `[provider] tool_mode` and `[provider.capabilities]` in
[PROVIDERS.md](PROVIDERS.md) control this.

## 3. Run

```bash
cd ~/some/project
starlings -c "summarize what this project does"
```

| Command | What it does |
|---|---|
| `starlings` | Interactive session (`/help` lists its commands) |
| `starlings -c "..."` | One prompt, then exit |
| `starlings --orchestrate` | Plan first: research runs, changes wait for your approval ([HARNESS.md](HARNESS.md)) |
| `starlings --dry-run -c "..."` | Read-only tools run; changing tool calls are judged, not executed |
| `some-command \| starlings "explain this"` | Use piped input |

The agent works in the directory you start it in. State (conversations,
checkpoints, audit records) is kept under `data_dir`.

## Troubleshooting

| You see | Meaning |
|---|---|
| `no model provider is configured` | Step 2 is not done, the provider name is misspelled, or a required key or `base_url` is missing |
| `failed to connect to LLM provider` | The provider is configured but the endpoint did not answer; check the server is running and `base_url` |
| `starlings: command not found` | `~/.local/bin` is not on `PATH`: `export PATH="$HOME/.local/bin:$PATH"` |
| `process sandbox unavailable` | bubblewrap is missing or user namespaces are disabled; see above |
| `GLIBC_2.xx not found` | The system is older than the release build host; build from source |

## Uninstall

```bash
bash install.sh --uninstall        # add --prefix <DIR> if you used one
rm -r ~/.config/starlings ~/.local/share/starlings   # optional: configuration and data
```
