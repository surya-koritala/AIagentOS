//! Run mode and plan approval — the gate's "lockdown" stage.
//!
//! Linux analogue: the lockdown LSM. While an agent is locked down
//! ([`RunMode::Research`]) every state-changing tool call is refused
//! *regardless of the agent's capabilities*, exactly as kernel lockdown refuses
//! integrity-affecting operations even to a fully privileged process. Lifting
//! the lockdown takes a **plan approval**: a grant bound to one conversation,
//! one plan version and one plan digest. Recording a different plan revokes
//! the grant and returns the agent to `Research`.
//!
//! An agent with no run-mode record is unrestricted by this stage (the
//! behaviour of every agent that is not driven by an orchestrator). The stage
//! never widens access: capabilities, MAC, per-tool approvals and cgroup
//! admission still apply after it.

use super::SyscallGate;

/// Whether an agent may currently make state-changing tool calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    /// Only read-only tools are admitted.
    Research,
    /// The approved plan is being carried out; changing tools are admitted
    /// (subject to every later gate check).
    Execute,
}

/// The exact plan a plan approval is bound to.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PlanIdentity {
    /// Conversation (session) the plan belongs to.
    pub conversation: String,
    /// Monotonic plan version within the conversation.
    pub plan_version: u64,
    /// Content digest of the plan (`sha256:<hex>`).
    pub digest: String,
}

/// Read-only view of an agent's run-mode record.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RunModeStatus {
    /// The mode the gate currently enforces for the agent.
    pub mode: RunMode,
    /// Conversation the record is bound to.
    pub conversation: String,
    /// The plan most recently recorded for the conversation, if any.
    pub plan: Option<PlanIdentity>,
    /// Whether `plan` is approved (for a delegated agent: whether the
    /// delegating agent's approval of `plan` is still in force).
    pub approved: bool,
    /// For a sub-agent executing one plan step: the delegating agent and the
    /// step id.
    pub delegated_from: Option<(uuid::Uuid, String)>,
}

/// Why a run-mode operation was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanApprovalError {
    /// The agent is not registered with the gate.
    #[error("agent {0} is not registered with the syscall gate")]
    UnknownAgent(uuid::Uuid),
    /// The agent has no run-mode record (it was never placed in `Research`).
    #[error("agent {0} has no run mode; enter research mode first")]
    NoRunMode(uuid::Uuid),
    /// The conversation does not match the agent's run-mode record.
    #[error("run mode is bound to a different conversation")]
    ConversationMismatch,
    /// The plan being approved is not the plan currently recorded.
    #[error("plan approval does not match the recorded plan (version or digest differs)")]
    PlanMismatch,
    /// No plan has been recorded yet.
    #[error("no plan is recorded for this conversation")]
    NoPlan,
    /// The delegating agent holds no approved plan.
    #[error("the delegating agent has no approved plan")]
    NotApproved,
    /// A plan identity field was empty or oversized.
    #[error("invalid plan identity")]
    InvalidIdentity,
}

/// Per-agent run-mode record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RunModeRecord {
    conversation: String,
    plan: Option<PlanIdentity>,
    approved: bool,
    /// Set for a sub-agent executing one step of another agent's approved
    /// plan. Its right to change state is derived, at every check, from the
    /// delegating agent's current approval of the same plan.
    delegated: Option<Delegation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Delegation {
    parent: uuid::Uuid,
    step_id: String,
    plan: PlanIdentity,
    /// A verification delegation never lifts the lockdown; it only admits
    /// [`VERIFICATION_COMMAND_TOOL`] (still subject to capability, MAC and
    /// the exact single-use approval of each command).
    verification: bool,
}

/// The only non-read-only tool a verifier may be admitted to call.
pub const VERIFICATION_COMMAND_TOOL: &str = "run_command";
/// Step id recorded for a verification delegation.
pub const VERIFICATION_STEP_ID: &str = "verify";

/// What the lockdown stage decided for one agent at snapshot time. Part of
/// the authorization snapshot, so a revocation between policy evaluation and
/// tool-slot admission fails the call closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PlanGate {
    /// No run-mode record: this stage does not apply.
    Unrestricted,
    /// Locked down: read-only tools only.
    Research,
    /// Changing tools are admitted under this exact plan approval.
    Approved(PlanIdentity),
    /// Locked down, except that the done-contract's commands of this exact
    /// approved plan may be run (a verifier).
    VerifyCommands(PlanIdentity),
}

impl PlanGate {
    /// Whether the lockdown stage admits a call to `tool`.
    pub(super) fn admits(&self, tool: &str, read_only: bool) -> bool {
        match self {
            PlanGate::Unrestricted | PlanGate::Approved(_) => true,
            PlanGate::Research => read_only,
            PlanGate::VerifyCommands(_) => read_only || tool == VERIFICATION_COMMAND_TOOL,
        }
    }
}

const MAX_CONVERSATION_BYTES: usize = 256;
const MAX_DIGEST_BYTES: usize = 128;
const MAX_STEP_ID_BYTES: usize = 128;
/// Delegation chains are followed at most this far; anything deeper is
/// treated as locked down.
const MAX_DELEGATION_DEPTH: usize = 8;

fn valid_identity(conversation: &str, digest: &str) -> bool {
    !conversation.is_empty()
        && conversation.len() <= MAX_CONVERSATION_BYTES
        && !digest.is_empty()
        && digest.len() <= MAX_DIGEST_BYTES
}

impl SyscallGate {
    /// The lockdown verdict for `agent`, resolving step delegations against
    /// the delegating agent's live approval.
    pub(super) fn plan_gate(&self, agent: uuid::Uuid) -> PlanGate {
        let Some(record) = self.run_modes.get(&agent).map(|record| record.clone()) else {
            return PlanGate::Unrestricted;
        };
        match &record.delegated {
            None => match (&record.plan, record.approved) {
                (Some(plan), true) => PlanGate::Approved(plan.clone()),
                _ => PlanGate::Research,
            },
            Some(delegation) => {
                let mut parent = delegation.parent;
                for _ in 0..MAX_DELEGATION_DEPTH {
                    let Some(upstream) = self.run_modes.get(&parent).map(|record| record.clone())
                    else {
                        return PlanGate::Research;
                    };
                    match &upstream.delegated {
                        Some(next) if next.plan == delegation.plan && !next.verification => {
                            parent = next.parent
                        }
                        Some(_) => return PlanGate::Research,
                        None => {
                            return if upstream.approved
                                && upstream.plan.as_ref() == Some(&delegation.plan)
                            {
                                if delegation.verification {
                                    PlanGate::VerifyCommands(delegation.plan.clone())
                                } else {
                                    PlanGate::Approved(delegation.plan.clone())
                                }
                            } else {
                                PlanGate::Research
                            };
                        }
                    }
                }
                PlanGate::Research
            }
        }
    }

    /// Place `agent` in [`RunMode::Research`] for `conversation`. Any recorded
    /// plan, approval or step delegation is discarded.
    pub fn enter_research_mode(
        &self,
        agent: uuid::Uuid,
        conversation: &str,
    ) -> Result<(), PlanApprovalError> {
        if conversation.is_empty() || conversation.len() > MAX_CONVERSATION_BYTES {
            return Err(PlanApprovalError::InvalidIdentity);
        }
        let _mutation = self.mutation_lock.lock().unwrap();
        if !self.records.contains_key(&agent) {
            return Err(PlanApprovalError::UnknownAgent(agent));
        }
        self.run_modes.insert(
            agent,
            RunModeRecord {
                conversation: conversation.to_string(),
                plan: None,
                approved: false,
                delegated: None,
            },
        );
        Ok(())
    }

    /// Record the current plan of `agent`'s conversation. Recording a plan
    /// whose version or digest differs from the approved one revokes the
    /// approval; re-recording the identical plan keeps it.
    pub fn record_plan(
        &self,
        agent: uuid::Uuid,
        conversation: &str,
        plan_version: u64,
        digest: &str,
    ) -> Result<(), PlanApprovalError> {
        if !valid_identity(conversation, digest) {
            return Err(PlanApprovalError::InvalidIdentity);
        }
        let _mutation = self.mutation_lock.lock().unwrap();
        let mut record = self
            .run_modes
            .get_mut(&agent)
            .ok_or(PlanApprovalError::NoRunMode(agent))?;
        if record.conversation != conversation {
            return Err(PlanApprovalError::ConversationMismatch);
        }
        let identity = PlanIdentity {
            conversation: conversation.to_string(),
            plan_version,
            digest: digest.to_string(),
        };
        if record.plan.as_ref() != Some(&identity) {
            record.approved = false;
            record.plan = Some(identity);
        }
        Ok(())
    }

    /// Approve exactly the recorded plan, switching `agent` to
    /// [`RunMode::Execute`] for that plan only.
    pub fn approve_plan(
        &self,
        agent: uuid::Uuid,
        conversation: &str,
        plan_version: u64,
        digest: &str,
    ) -> Result<(), PlanApprovalError> {
        if !valid_identity(conversation, digest) {
            return Err(PlanApprovalError::InvalidIdentity);
        }
        let _mutation = self.mutation_lock.lock().unwrap();
        let mut record = self
            .run_modes
            .get_mut(&agent)
            .ok_or(PlanApprovalError::NoRunMode(agent))?;
        if record.conversation != conversation {
            return Err(PlanApprovalError::ConversationMismatch);
        }
        if record.delegated.is_some() {
            return Err(PlanApprovalError::NotApproved);
        }
        let plan = record.plan.as_ref().ok_or(PlanApprovalError::NoPlan)?;
        if plan.plan_version != plan_version || plan.digest != digest {
            return Err(PlanApprovalError::PlanMismatch);
        }
        record.approved = true;
        Ok(())
    }

    /// Revoke `agent`'s plan approval, returning it to [`RunMode::Research`].
    /// Returns whether an approval was in force.
    pub fn revoke_plan_approval(&self, agent: uuid::Uuid) -> bool {
        let _mutation = self.mutation_lock.lock().unwrap();
        match self.run_modes.get_mut(&agent) {
            Some(mut record) => std::mem::replace(&mut record.approved, false),
            None => false,
        }
    }

    /// Let `child` change state while it executes step `step_id` of `parent`'s
    /// approved plan. The child's right is derived from the parent's approval
    /// at every call: revoking or replacing the parent's plan locks the child
    /// down too.
    pub fn delegate_plan_step(
        &self,
        parent: uuid::Uuid,
        child: uuid::Uuid,
        step_id: &str,
    ) -> Result<(), PlanApprovalError> {
        self.delegate(parent, child, step_id, false)
    }

    /// Let verifier `child` run the done-contract's commands of `parent`'s
    /// approved plan. The child stays locked down for every other
    /// state-changing tool; each command still needs its own exact,
    /// single-use approval. Like a step delegation, the right is derived from
    /// the parent's live approval at every call.
    pub fn delegate_verification(
        &self,
        parent: uuid::Uuid,
        child: uuid::Uuid,
    ) -> Result<(), PlanApprovalError> {
        self.delegate(parent, child, VERIFICATION_STEP_ID, true)
    }

    fn delegate(
        &self,
        parent: uuid::Uuid,
        child: uuid::Uuid,
        step_id: &str,
        verification: bool,
    ) -> Result<(), PlanApprovalError> {
        if step_id.is_empty() || step_id.len() > MAX_STEP_ID_BYTES || parent == child {
            return Err(PlanApprovalError::InvalidIdentity);
        }
        let _mutation = self.mutation_lock.lock().unwrap();
        if !self.records.contains_key(&child) {
            return Err(PlanApprovalError::UnknownAgent(child));
        }
        // Only an agent that may itself change state can delegate; a
        // verifier (or any locked-down agent) cannot pass anything on.
        let plan = match self.plan_gate(parent) {
            PlanGate::Approved(plan) => plan,
            _ => return Err(PlanApprovalError::NotApproved),
        };
        self.run_modes.insert(
            child,
            RunModeRecord {
                conversation: plan.conversation.clone(),
                plan: Some(plan.clone()),
                approved: false,
                delegated: Some(Delegation {
                    parent,
                    step_id: step_id.to_string(),
                    plan,
                    verification,
                }),
            },
        );
        Ok(())
    }

    /// End a step delegation: `child` returns to [`RunMode::Research`].
    pub fn end_plan_step_delegation(&self, child: uuid::Uuid) {
        let _mutation = self.mutation_lock.lock().unwrap();
        if let Some(mut record) = self.run_modes.get_mut(&child) {
            record.delegated = None;
            record.approved = false;
            record.plan = None;
        }
    }

    /// Remove `agent`'s run-mode record, so this stage no longer applies to
    /// it. Trusted host code only; no tool or wire path reaches this.
    pub fn leave_run_mode(&self, agent: uuid::Uuid) -> bool {
        let _mutation = self.mutation_lock.lock().unwrap();
        self.run_modes.remove(&agent).is_some()
    }

    /// The run mode currently enforced for `agent`, or `None` when the agent
    /// has no run-mode record.
    pub fn run_mode(&self, agent: uuid::Uuid) -> Option<RunModeStatus> {
        let record = self.run_modes.get(&agent).map(|record| record.clone())?;
        let approved = matches!(self.plan_gate(agent), PlanGate::Approved(_));
        Some(RunModeStatus {
            mode: if approved {
                RunMode::Execute
            } else {
                RunMode::Research
            },
            conversation: record.conversation,
            plan: record.plan,
            approved,
            delegated_from: record
                .delegated
                .map(|delegation| (delegation.parent, delegation.step_id)),
        })
    }
}
