<h1 align="center">Starlings</h1>

<p align="center"><strong>An agent runtime that governs AI agents the way an operating system governs processes.</strong></p>

<p align="center">
  <a href="https://github.com/surya-koritala/Starlings/actions"><img alt="CI" src="https://github.com/surya-koritala/Starlings/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/surya-koritala/Starlings/releases"><img alt="Release" src="https://img.shields.io/github/v/release/surya-koritala/Starlings?display_name=tag"></a>
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/License-Apache_2.0-green.svg"></a>
</p>

<p align="center">
  <a href="docs/QUICKSTART.md">Quickstart</a> ·
  <a href="docs/README.md">Docs</a> ·
  <a href="docs/PROVIDERS.md">Providers</a> ·
  <a href="https://github.com/surya-koritala/Starlings/issues/105">Roadmap</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

Starlings is an open-source agent runtime written in Rust. It runs coding and task agents against any model endpoint
and keeps control outside the model. Every tool call passes one gate that checks permissions, policy, approvals and
budgets. Every turn leaves a signed receipt. Changes wait for your approval when you ask them to.

Starlings does not run models. Point it at an inference server such as [Glyd](https://github.com/surya-koritala/Glyd),
llama.cpp, Ollama or vLLM, or at a hosted API.

## Get started

Build from source (Rust 1.97 or newer, a C compiler, `make` and `perl`):

```bash
git clone https://github.com/surya-koritala/Starlings.git starlings && cd starlings
cargo install --locked --path crates/cli
```

Point it at a model in `~/.config/starlings/config.toml`, for example a local llama.cpp server:

```toml
llm_provider = "llamacpp"
default_model = "default"
data_dir = "/home/you/.local/share/starlings"

[api_keys]
```

Then:

```bash
starlings models                         # what the endpoint serves, with context size and tool support
starlings -c "summarize this project"    # one task, then exit
starlings                                # interactive session
starlings --orchestrate                  # research first, then a plan for you to approve before any change
```

[docs/QUICKSTART.md](docs/QUICKSTART.md) has a recipe for each endpoint and the sandbox prerequisite (bubblewrap).
Prebuilt archives are not published yet; [docs/SUPPORTED_PLATFORMS.md](docs/SUPPORTED_PLATFORMS.md) lists the targets.

## Model endpoints

| Endpoint | `llm_provider` |
| :--- | :--- |
| Any OpenAI-compatible server | `openai-compatible` |
| Glyd, llama.cpp, vLLM, Ollama | `glyd`, `llamacpp`, `vllm`, `local` |
| OpenRouter | `openrouter` |
| OpenAI, Azure OpenAI, Anthropic, Gemini, Groq, DeepSeek | `openai`, `azure-openai`, `anthropic`, `gemini`, `groq`, `deepseek` |

Models without native tool calling fall back to JSON-schema or prompt-based tool calls. [docs/PROVIDERS.md](docs/PROVIDERS.md) says
which providers have been run live and which are fixture-tested only.

## What it does

| Area | What Starlings has |
| :--- | :--- |
| Surfaces | CLI, terminal UI (`starlings-tui`), desktop app, editors over ACP (`starlings acp`), server and Rust SDK |
| Tools | files, edits, shell in a sandbox, web search and fetch, skills, checkpoints with rewind |
| Control | one syscall gate for every tool call: declarations, namespaces, capabilities, MAC policy, approvals, quotas |
| Orchestration | research, plan, approval, execute, then an independent verifier checks the result |
| Records | signed receipts per turn, audit log, durable conversations you can resume |
| Multi-agent | supervised sub-agents with reduced permissions, fair scheduling, per-agent budgets |

Agents are processes, context is memory, tools are files: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) maps each module to its
Linux counterpart. The maturity of each feature is recorded in [docs/capabilities.toml](docs/capabilities.toml).

## Development

```bash
cargo test --workspace --exclude tauri-app                  # the suite CI runs
cargo run --package os-benchmark --bin os-benchmark         # enforcement and scheduler benchmarks, no model needed
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Commits follow Conventional Commits. Report security issues as described in
[SECURITY.md](SECURITY.md).

## License

Apache-2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)). Releases up to v0.3.0 were published as AI Agent OS under AGPL-3.0-only.
