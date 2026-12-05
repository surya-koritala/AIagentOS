# syntax=docker/dockerfile:1
#
# Starlings — minimal runtime image.
#
# Targets:
#   * (default, last stage) the runtime image: no command sandbox backend, so
#     agents get workspace file tools but `run_command` is refused.
#   * runtime-sandbox: the same image plus bubblewrap, git and the egress
#     forwarder, with process isolation on by default. Needs container
#     security options that allow user namespaces; see docs/SANDBOX.md
#     "Running the process sandbox in a container".
#       docker build --target runtime-sandbox -t starlings:sandbox .
#
# Builds ONLY the two packages that matter for a headless container:
#   * starlings-cli   -> binaries `starlings` (the interactive/one-shot CLI) and
#                    `starlings-server` (the long-lived JSON syscall wire service)
#   * os-benchmark -> binaries `os-demo`, `os-benchmark`, `stress-test`
#
# `starlings-server` lives at crates/cli/src/bin/starlings-server.rs, so `-p starlings-cli`
# already compiles it — the runtime stage just has to COPY it in.
#
# crates/tauri-app is deliberately NOT built — it needs GTK/WebKit/libsoup
# system libraries that have no place in a slim runtime image. Targeting
# `-p starlings-cli -p os-benchmark` means Cargo never compiles tauri-app even
# though it is a workspace member.
#
# Linkage facts that drive the apt deps:
#   * reqwest 0.12 uses default (native-tls) features -> openssl-sys, so the
#     BUILD stage needs libssl-dev + pkg-config + a C toolchain, and the
#     RUNTIME stage needs libssl3 + ca-certificates (for HTTPS to LLM APIs).
#   * rusqlite bundles SQLCipher plus vendored OpenSSL -> encrypted SQLite is
#     statically linked, so NO system libsqlite3/sqlcipher is required at runtime.

############################
# Stage 1 — builder
############################
# The builder supplies Rust; rust-toolchain.toml selects the workspace's pinned
# compiler. Bookworm supplies OpenSSL 3, matching the runtime image.
FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS builder

# Build-time system deps:
#   build-essential -> C toolchain (cc) for openssl-sys / wasmtime / ring etc.
#   pkg-config + libssl-dev -> for reqwest's native-tls (openssl-sys)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        pkg-config \
        libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy the whole workspace. The .dockerignore keeps target/, .git/,
# node_modules, *.db and friends out of the build context so this stays small.
COPY . .

# Build exactly the binaries we ship — never `--workspace` (that would drag in
# tauri-app and its GTK/WebKit deps). Cargo.lock is committed, so --locked is
# safe and reproducible.
RUN cargo build --release --locked \
        -p starlings-cli \
        -p os-benchmark \
    && cargo build --release --locked \
        -p starlings-kernel --bin starlings-sandbox-forwarder

############################
# Stage 2 — runtime
############################
FROM debian:bookworm-20260918-slim@sha256:3783cc01769c7b2b1b83a5c5ad96c815348e28ed7da68e2e3687004faa906251 AS runtime

# Runtime system deps:
#   libssl3         -> libssl.so.3 / libcrypto.so.3 (reqwest native-tls)
#   ca-certificates -> trust store for HTTPS calls to LLM providers
#   netcat-openbsd  -> tiny `nc` used by the starlings-server container's
#                      healthcheck to send a real newline-JSON syscall and read
#                      the reply (a port-open probe is not enough).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libssl3 \
        ca-certificates \
        netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

# Non-root user. HOME=/data so the `dirs` crate resolves XDG paths under the
# mounted volume; we also pin XDG_* explicitly so config + db live in /data.
RUN useradd --create-home --home-dir /data --uid 10001 --shell /usr/sbin/nologin starlings \
    && mkdir -p /data/config/starlings /data/share/starlings /backups /keys \
    && chown -R starlings:starlings /data /backups /keys

# Copy the produced binaries from the builder. `starlings-server` is the primary
# wire-service entry surface (long-lived JSON syscall protocol over TCP).
COPY --from=builder /build/target/release/starlings         /usr/local/bin/starlings
COPY --from=builder /build/target/release/starlings-server  /usr/local/bin/starlings-server
COPY --from=builder /build/target/release/starlingsctl       /usr/local/bin/starlingsctl
COPY --from=builder /build/target/release/os-demo       /usr/local/bin/os-demo
COPY --from=builder /build/target/release/os-benchmark  /usr/local/bin/os-benchmark
COPY --from=builder /build/target/release/stress-test   /usr/local/bin/stress-test

# Entrypoint generates the config.toml that the CLI needs. The provider URL and
# model can ONLY come from config.toml (no env var selects them), so the
# entrypoint translates env vars -> config.toml before exec'ing the command.
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

USER starlings
ENV HOME=/data \
    XDG_CONFIG_HOME=/data/config \
    XDG_DATA_HOME=/data/share \
    # Defaults the entrypoint uses to render config.toml. Override in compose.
    STARLINGS_LLM_PROVIDER=local \
    STARLINGS_MODEL=llama3.2 \
    OLLAMA_BASE_URL=http://localhost:11434

# /data holds config.toml + encrypted starlings.db. Backups and the operator-
# custodied storage key use separate mount/lifecycle boundaries.
VOLUME ["/data", "/backups", "/keys"]
WORKDIR /data

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

# Default command proves the OS layer with ZERO LLM / ZERO keys: the
# syscall-gate enforcement demo (capability / cgroup / namespace / scheduler).
CMD ["os-demo"]

############################
# Stage 3 — sandbox-capable runtime (opt-in target)
############################
# `run_command` and the git tools need a command sandbox. This variant adds
# bubblewrap (the Linux process sandbox backend), git, and the in-sandbox
# egress forwarder, found next to the server binary. Process isolation is the
# default here (STARLINGS_SANDBOX_ISOLATION, rendered by the entrypoint).
# bwrap creates user, mount, PID and network namespaces without privileges,
# which Docker's default seccomp and AppArmor profiles forbid: run this image
# only with the options in docs/SANDBOX.md, and preferably inside a microVM or
# gVisor boundary, because those options weaken the outer container.
FROM runtime AS runtime-sandbox

USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bubblewrap \
        git \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/starlings-sandbox-forwarder /usr/local/bin/starlings-sandbox-forwarder

USER starlings
ENV STARLINGS_SANDBOX_ISOLATION=process

############################
# Default target: the runtime image above, unchanged.
############################
FROM runtime AS runtime-default
