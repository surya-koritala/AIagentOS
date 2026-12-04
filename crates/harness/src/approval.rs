//! Tool approvals for agents the orchestrator runs.
//!
//! A sub-agent's call to a tool whose declaration needs an approval pauses
//! that sub-agent's turn in the kernel, exactly as a direct turn pauses. The
//! orchestrator does not decide: it passes the request to the
//! [`ToolApprover`] its surface attached, and hands the answer back to the
//! kernel, which turns an approval into its exact, single-use grant for that
//! one call of that one agent. With no approver attached the turn does not
//! pause and the kernel refuses the call, which is the headless behaviour.
//!
//! Nothing here is reachable by a model: no tool resolves an approval, so an
//! agent can approve neither its own call nor a sibling's.

use crate::port::{AgentId, ApprovalDecision};

/// One tool call of an orchestrated agent that is waiting for a decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolApprovalRequest {
    /// The agent whose call is waiting.
    pub agent: AgentId,
    /// The plan step the agent is working on.
    pub step_id: String,
    /// The agent's role (`implementer`, `verifier`, ...); `orchestrator` for
    /// the main agent.
    pub role: String,
    /// The kernel's id for the paused call.
    pub call_id: String,
    /// The tool.
    pub tool: String,
    /// The arguments as observers may see them (JSON text; the kernel has
    /// replaced the values it masks with digests).
    pub arguments: String,
    /// The approval level the tool's declaration requires.
    pub policy: kernel::tools::ApprovalPolicy,
}

/// Whoever can decide a tool call for the user: the surface the run is
/// attached to.
#[async_trait::async_trait]
pub trait ToolApprover: Send + Sync {
    /// Decide `request`. The call stays paused until this returns.
    async fn decide(&self, request: &ToolApprovalRequest) -> ApprovalDecision;
}

/// What the model is told when its call needed an approval and no approver
/// was attached by the time the request arrived.
pub(crate) const NO_APPROVER: &str = "nobody is attached to this run who can approve the call";
