//! Starlings harness — the user-space orchestrator above the kernel.
//!
//! The kernel enforces; this crate decides what to do next. For a non-trivial
//! request the [`Orchestrator`] does not execute the request as typed. It
//! works out what is being asked, defines "done" as checks, writes a plan,
//! runs the read-only steps (through sub-agents in full mode), reports what it
//! found and what it proposes, and waits for approval before anything that
//! changes state. The waiting is not a convention: while a plan is unapproved
//! the kernel's syscall gate refuses every tool that is not read-only.
//!
//! - [`approval`] — passing a sub-agent's tool approval to the surface.
//! - [`port`] — the small kernel surface the orchestrator runs against.
//! - [`docs`], [`workspace`] — the session workspace documents.
//! - [`state`] — the state machine, commands and events.
//! - [`orchestrator`] — the driver.
//! - [`verify`] — the independent verifier of the done-contract.
//! - [`wait`] — waiting out rate limits.
//! - [`render`] — plain-text rendering for terminals.
//! - [`instructions`] — project instruction files (`AGENTS.md`, `CLAUDE.md`).
//!
//! See `docs/HARNESS.md`.

pub mod approval;
pub mod config;
pub mod docs;
pub mod instructions;
pub mod orchestrator;
pub mod port;
pub mod prompts;
pub mod render;
pub mod state;
pub mod structured;
mod subagent;
pub mod triage;
pub mod verify;
pub mod wait;
pub mod workspace;

pub use approval::{ToolApprovalRequest, ToolApprover};
pub use config::{AutoApprove, ChildBudget, HarnessConfig};
pub use orchestrator::{Orchestrator, OrchestratorError};
pub use port::{AgentId, ApprovalDecision, InProcessKernel, KernelPort};
pub use state::{
    ApprovalRequest, CheckResult, EvidenceKind, EvidenceRef, FinalReport, Mode,
    OrchestratorCommand, OrchestratorEvent, Outcome, Phase, Report, RunResult, SubagentResult,
    SubagentStatus, Verdict, VerificationSummary,
};
pub use verify::{IndependentVerifier, VerificationRun, Verifier, VerifyRequest};
pub use wait::{CancelHandle, RateLimitWaiter};
pub use workspace::SessionWorkspace;

/// `sha256:<hex>` of `bytes`.
pub fn digest(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut text = String::with_capacity(7 + digest.as_ref().len() * 2);
    text.push_str("sha256:");
    for byte in digest.as_ref() {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The current time, RFC 3339, UTC.
pub(crate) fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}
