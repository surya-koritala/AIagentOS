//! User-space host of the Starlings conversation protocol.
//!
//! The kernel defines the wire types of the conversation layer (threads,
//! turns, items, server requests — `kernel::conversation`), authorizes every
//! operation, and routes it to a registered
//! [`ConversationHost`](kernel::conversation::ConversationHost). This crate
//! is that host. It is the one runtime every surface drives:
//!
//! - `starlings-server` installs a [`ConversationHub`] so wire clients (SDK,
//!   TUI, desktop, ACP) reach it through `thread_*` / `turn_*` operations;
//! - the `starlings` CLI calls the same hub in process.
//!
//! A direct turn is the kernel's ordinary `send_message` path, so budgets,
//! receipts, memory, the syscall gate and telemetry apply unchanged. An
//! orchestrated turn runs `harness::Orchestrator` for the thread; that is why
//! the hub lives here and not in the kernel crate, which must not depend on
//! the harness.
//!
//! A turn runs detached from the connection that started it. Its items are
//! kept in a bounded log so a client that lost its connection can re-attach,
//! and a server request stays pending until it is answered, times out or the
//! turn is interrupted.

mod hub;
mod journal;
mod local;
mod turn;

pub use hub::{ConversationHub, HubConfig};
pub use local::{LocalEvent, LocalOutcome, LocalTurn};

/// KV key of a thread's metadata in its agent's durable data.
pub const THREAD_META_KEY: &str = "thread:meta";
