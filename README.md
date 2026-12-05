<h1 align="center">Starlings</h1>

<p align="center"><strong>Run AI agents on any model, with every action checked before it happens.</strong></p>

<p align="center">
  <a href="https://github.com/surya-koritala/Starlings/actions"><img alt="CI" src="https://github.com/surya-koritala/Starlings/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/License-Apache_2.0-green.svg"></a>
</p>

Starlings is an open-source agent runtime written in Rust. You give it a task; an agent reads, edits files, runs commands
and searches the web to do it. Starlings decides what the agent is allowed to do, not the model: every tool call goes
through one permission check, risky steps wait for your approval, and each turn leaves a signed record.

It works with any model endpoint: [Glyd](https://github.com/surya-koritala/Glyd), llama.cpp, Ollama, vLLM, OpenRouter,
OpenAI, Anthropic and others. It does not run models itself.

## Get started

```bash
git clone https://github.com/surya-koritala/Starlings.git && cd Starlings
cargo install --locked --path crates/cli           # Rust 1.97+
starlings models                                   # check the model endpoint
starlings -c "summarize this project"              # one task
starlings --orchestrate                            # research, plan, then wait for your approval
```

[docs/QUICKSTART.md](docs/QUICKSTART.md) shows how to point it at each model endpoint.
[docs/PROVIDERS.md](docs/PROVIDERS.md) and [docs/SUPPORTED_PLATFORMS.md](docs/SUPPORTED_PLATFORMS.md) list what is
supported and tested; [docs/capabilities.toml](docs/capabilities.toml) records how mature each feature is.

## Development

```bash
cargo test --workspace --exclude tauri-app
cargo run --package os-benchmark --bin os-benchmark
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## License

Apache-2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)). Releases up to v0.3.0 were published as AI Agent OS under AGPL-3.0-only.
