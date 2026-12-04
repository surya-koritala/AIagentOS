//! Live-model harness rig: one fixed task set, any OpenAI-compatible endpoint.
//!
//! The rig drives every task through the real kernel (`kernel::boot_in_memory`
//! plus `AgentKernelImpl::send_message_stream`, the same path
//! `starlings-server` uses), so the syscall gate, the sandbox and the approval
//! checks are all part of what is measured. Each task gets a fresh in-memory
//! kernel and a fresh temporary workspace.
//!
//! - [`task`] — task files (`benchmarks/harness/tasks/*.toml`) and validation.
//! - [`runner`] — runs one task and records what really happened. A task
//!   with an `[orchestrator]` table goes through `harness::Orchestrator`
//!   (request, scripted answers, approve or reject) on the same kernel.
//! - [`checks`] — evaluates checks against real state.
//! - [`report`] — per-task results, run summaries and `compare`.
//! - [`browser_site`] — the local fixture site of the `browser-*` tasks.
//! - [`cli`] — argument parsing for the `harness-rig` binary.

pub mod browser_site;
pub mod checks;
pub mod cli;
mod orchestrated;
pub mod report;
pub mod runner;
pub mod task;
