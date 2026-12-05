//! Structured-logging initialization for the CLI binaries.
//!
//! Installs a `tracing_subscriber` fmt subscriber so the kernel's existing
//! `tracing::info!/warn!` lines (persistence, auth, …) actually emit. Driven by
//! `RUST_LOG` (env-filter), defaulting to `info`. Set `LOG_FORMAT=json` (or
//! `STARLINGS_LOG_FORMAT=json`) to emit machine-readable JSON for log ingestion;
//! any other value (or unset) keeps the human-readable format.
//!
//! Shared by both `main.rs` (the `starlings` CLI) and `bin/starlings-server.rs` via a
//! `#[path]` include, so the two entry points initialize logging identically.

use tracing_subscriber::EnvFilter;

/// Install the global tracing subscriber. Idempotent-safe to call once at
/// startup; a second call is ignored (so it never panics if something already
/// set a global subscriber).
#[allow(dead_code)] // `starlings` includes this file and logs to standard error.
pub fn init_logging() {
    init(false)
}

/// Like [`init_logging`], but every line goes to standard error. Used by
/// `starlings`, whose standard output carries the answer (`-c`, pipe mode) or
/// a protocol (`starlings acp`).
#[allow(dead_code)] // `starlings-server` includes this file and does not use it.
pub fn init_logging_to_stderr() {
    init(true)
}

fn init(stderr: bool) {
    // Default to `info` when RUST_LOG is unset or unparseable.
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    let json = matches!(log_format().as_deref(), Some("json") | Some("JSON"));

    if stderr && json {
        let _ = tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_current_span(true)
            .with_span_list(true)
            .with_writer(std::io::stderr)
            .try_init();
    } else if stderr {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .with_ansi(false)
            .with_writer(std::io::stderr)
            .try_init();
    } else if json {
        let _ = tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            // Correlation IDs and the bounded component path live on spans.
            // Include both the leaf and its parents in machine-readable logs
            // so an operator can follow wire → kernel → provider/tool/storage.
            .with_current_span(true)
            .with_span_list(true)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .try_init();
    }
}

/// Read the requested log format from `LOG_FORMAT`, falling back to
/// `STARLINGS_LOG_FORMAT`. Returns the lowercased value, or `None` if unset/empty.
fn log_format() -> Option<String> {
    let raw = std::env::var("LOG_FORMAT")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            kernel::config::legacy_env::var("STARLINGS_LOG_FORMAT")
                .ok()
                .filter(|s| !s.is_empty())
        });
    raw.map(|s| s.to_ascii_lowercase())
}
