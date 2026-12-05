//! Bounded repository maintenance through the public kernel client.

pub mod fixture;
pub mod io;
pub mod provider;
pub mod types;
pub mod workflow;

pub use types::*;
pub use workflow::{run_job, ProcessRunner, TestRunner};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("task contract: {0}")]
    Contract(String),
    #[error("task budget exhausted: {0}")]
    Budget(String),
    #[error("task cancelled")]
    Cancelled,
    #[error("task paused at a durable boundary")]
    Paused,
    #[error("uncertain {0}; explicit retry approval is required")]
    Uncertain(String),
    #[error(transparent)]
    Sdk(#[from] starlings_sdk::SdkError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Kernel(#[from] kernel::KernelError),
}

pub fn hash(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Shared finite admission settings for the application and its comparisons.
pub fn task_budgets(
    spec: &TaskSpec,
    pricing: kernel::config::TokenPricing,
) -> Result<kernel::config::BudgetConfig, Error> {
    spec.validate()?;
    let mut budgets = kernel::config::BudgetConfig {
        max_usd: spec.max_usd,
        max_output_tokens_per_request: spec.max_output_tokens,
        agent_tokens_per_min: 200_000,
        tpm: 200_000,
        max_context_tokens: 65_536,
        max_concurrent: 1,
        ..Default::default()
    };
    budgets
        .provider_token_pricing
        .insert("coding".into(), pricing);
    Ok(budgets)
}

/// What `starlings-code` can do, for the parity matrix (`docs/PARITY.md`).
///
/// It is a bounded batch job runner, not a conversation client, and it has
/// not been moved onto the conversation protocol; the reasons below say what
/// that leaves out.
pub fn surface_capabilities() -> starlings_sdk::parity::SurfaceCapabilities {
    use starlings_sdk::parity::{Feature, Support, SurfaceCapabilities, UnbuiltReasons};
    SurfaceCapabilities::new(
        "starlings-code",
        "coding-agent",
        "the `starlings-code` batch job runner; it uses the message stream of the kernel client, not threads and turns",
    )
    .with(
        Feature::Streaming,
        Support::Partial("consumes the kernel message stream for its own journal; it does not show typed turn items"),
    )
    .with(
        Feature::Interrupt,
        Support::Partial("Ctrl-C cancels the job, and a job can pause at a durable boundary; there is no turn interrupt"),
    )
    .with(
        Feature::Steering,
        Support::Unsupported("a job runs from a fixed task contract and takes no input while it runs"),
    )
    .with(
        Feature::UserQuestions,
        Support::Unsupported("a batch job has nobody to ask; the task contract is the only input"),
    )
    .with(
        Feature::ToolApprovals,
        Support::Partial("it grants the approval for its own registered test tool as the operator of the job; other calls that need approval are refused"),
    )
    .with(
        Feature::PlanMode,
        Support::Unsupported("it follows its own prepare, candidate and test workflow rather than the orchestrator"),
    )
    .with(
        Feature::SubagentVisibility,
        Support::Unsupported("it creates no sub-agents"),
    )
    .with(
        Feature::MemoryCommands,
        Support::Unsupported("memory is managed with `starlingsctl memory`"),
    )
    .with(
        Feature::Receipts,
        Support::Unsupported("receipts are listed and verified with `starlingsctl receipts`"),
    )
    .with_unbuilt(UnbuiltReasons::NOT_CALLED_YET)
    .with(
        Feature::Compaction,
        Support::Partial("automatic compaction applies to its kernel turns; a batch job has no command to compact by hand"),
    )
    .with(
        Feature::Rewind,
        Support::Unsupported("a job has no conversation thread to rewind; each candidate is its own branch, kept or discarded by the job's tests"),
    )
    .with(
        Feature::DryRun,
        Support::Unsupported("a job's edits are JSON proposals the job applies itself, not tool calls the gate could judge without running"),
    )
    .with(
        Feature::Skills,
        Support::Unsupported("the job refuses any model tool call, so a model cannot load a skill; skills are managed with `starlingsctl skill`"),
    )
}
