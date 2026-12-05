//! Conversation layer of the wire protocol: threads, turns, items and
//! server-initiated requests.
//!
//! Linux analogue: the **tty/session layer**. A thread is a session with a
//! controlling terminal, a turn is its foreground job, `turn_interrupt` is
//! `SIGINT`, steering is input typed while the job runs, and a
//! server-initiated request is the job blocking on a read from its terminal.
//! Like a FUSE daemon, the process that *serves* the layer lives in user
//! space: the kernel defines the wire types, authorizes every operation
//! against the same role/tenant table as the rest of the wire, and routes it
//! to a registered [`ConversationHost`]. The host (crate
//! `starlings-harness-server`) owns the orchestrator, which must stay out of
//! this crate.
//!
//! This module also holds the kernel half of the tool-approval pause: the
//! per-agent declaration that a surface can answer approvals
//! ([`AgentKernelImpl::set_agent_interaction`]) and the single entry point
//! that turns an approver's decision into the exact, single-use gate grant
//! ([`AgentKernelImpl::answer_tool_approval`]).

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::agent::AgentKernel as _;
use crate::auth::{Principal, Role};
use crate::execution::{AgentOutput, StreamEvent, ToolApprovalDecision, TOOL_APPROVAL_PAUSE};
use crate::tools::ApprovalPolicy;
use crate::{AgentError, AgentId, AgentKernelImpl, AgentState, KernelError};

/// Longest user input, steering message, answer or feedback accepted by a
/// conversation operation, in bytes.
pub const MAX_CONVERSATION_TEXT_BYTES: usize = 256 * 1024;
/// Longest thread title, in bytes.
pub const MAX_THREAD_TITLE_BYTES: usize = 256;
/// Longest turn id or server-request id, in bytes.
pub const MAX_CONVERSATION_ID_BYTES: usize = 128;
/// Interval at which a waiting turn stream sends a keepalive frame.
pub const TURN_KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(20);

/// How a turn is driven.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnMode {
    /// The input goes straight to the agent loop.
    #[default]
    Direct,
    /// The input goes through the orchestrator: understand, plan, research,
    /// report, wait for approval, execute, verify.
    Orchestrate,
    /// The orchestrator's triage decides between a direct answer and a plan.
    Auto,
}

/// What the client driving a turn is able to answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClientCapabilities {
    /// The client shows `user_question` requests to a person.
    #[serde(default)]
    pub user_questions: bool,
    /// The client shows `tool_approval` requests to a person. Without this a
    /// call that needs approval is reported to the model as denied, exactly
    /// as on a headless turn.
    #[serde(default)]
    pub tool_approvals: bool,
    /// The client shows `plan_approval` requests to a person. Without this an
    /// orchestrated turn ends at the report with nothing changed.
    #[serde(default)]
    pub plan_approvals: bool,
}

impl ClientCapabilities {
    /// A client that can answer every kind of request.
    pub const fn interactive() -> Self {
        Self {
            user_questions: true,
            tool_approvals: true,
            plan_approvals: true,
        }
    }
}

/// Lifecycle of a turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnState {
    /// The model or a tool is working.
    Running,
    /// The turn is waiting for a server request to be answered.
    WaitingForClient,
    /// The turn is over.
    Completed,
}

/// Why a turn ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// The agent finished its answer.
    Completed,
    /// `turn_interrupt` (or a cancelled stream) stopped it.
    Interrupted,
    /// The turn failed; an `error` item precedes this.
    Failed,
    /// A plan is waiting for a decision nobody was attached to give, or the
    /// decision timed out. Nothing was changed.
    AwaitingApproval,
    /// The plan was rejected. Nothing was changed.
    Rejected,
}

/// Token accounting of a finished turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TurnUsage {
    /// Prompt tokens.
    pub input_tokens: u32,
    /// Completion tokens.
    pub output_tokens: u32,
    /// Total tokens charged to the turn.
    pub total_tokens: u32,
    /// Model requests made.
    pub llm_requests: u32,
    /// Tool calls made.
    pub tool_calls: u32,
}

impl TurnUsage {
    /// Usage of one kernel turn output.
    pub fn from_output(output: &AgentOutput) -> Self {
        Self {
            input_tokens: output.usage.input_tokens,
            output_tokens: output.usage.output_tokens,
            total_tokens: output.tokens_used,
            llm_requests: output.usage.llm_requests,
            tool_calls: u32::try_from(output.tool_calls_made).unwrap_or(u32::MAX),
        }
    }
}

/// One thing that happened during a turn. Items are delivered in order with
/// strictly increasing sequence numbers; `turn_completed` is always last.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "item", rename_all = "snake_case")]
pub enum TurnItem {
    /// The turn was admitted.
    TurnStarted {
        /// The mode the turn runs in.
        mode: TurnMode,
    },
    /// A piece of the agent's answer.
    AgentMessageDelta {
        /// The text.
        delta: String,
    },
    /// The agent's complete message for this turn (or turn segment).
    AgentMessage {
        /// The text.
        content: String,
    },
    /// Model reasoning, when the provider exposes it.
    Reasoning {
        /// The text.
        text: String,
    },
    /// A tool call is starting.
    ToolCallStarted {
        /// The provider's tool call id.
        call_id: String,
        /// Tool name.
        name: String,
        /// Bounded, secret-masked preview of the arguments (see
        /// [`crate::receipt::redacted_preview`]).
        arguments: String,
        /// The registry's side-effect classification; `None` if unknown.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        read_only: Option<bool>,
    },
    /// A tool call finished or was refused.
    ToolCallCompleted {
        /// The provider's tool call id.
        call_id: String,
        /// Tool name.
        name: String,
        /// `allowed`, `denied` or `not_evaluated`.
        decision: String,
        /// Why the gate refused or never saw the call.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        /// Wall-clock time of the call.
        duration_ms: u64,
        /// Bounded, secret-masked preview of the result.
        result_preview: String,
        /// Opaque digest of the full arguments, as in the run receipt.
        arguments_digest: String,
        /// Opaque digest of the full result, as in the run receipt.
        result_digest: String,
        /// Set when the gate allowed the call (`decision` is `allowed`) but
        /// the tool, or the sandbox or resource policy behind it, refused or
        /// failed it: the error, secret-masked and bounded.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// The prompt was compacted; omitted messages were spilled durably.
    ContextPressure {
        /// Tokens in the active prompt.
        active_tokens: u32,
        /// The budget.
        budget_tokens: u32,
        /// Messages moved out of the prompt.
        evicted_messages: usize,
        /// Where they were written.
        spill_key: String,
    },
    /// A spilled span was summarised by the model, or the summary was not
    /// used and the lossless spill reference was kept.
    ContextCompacted {
        /// `summarized` or `fallback`.
        outcome: String,
        /// The spill the summary stands for.
        spill_key: Option<String>,
        /// Messages the summary stands for.
        messages: usize,
        /// Whether the span held untrusted content.
        untrusted: bool,
        /// Why the summary was not used.
        fallback_reason: Option<String>,
    },
    /// A steering message was appended to the running turn.
    SteeringApplied {
        /// The message.
        message: String,
    },
    /// The server needs the client to answer before the turn can go on.
    ServerRequest {
        /// The request.
        request: ServerRequest,
    },
    /// A server request was answered, timed out or was cancelled.
    ServerRequestResolved {
        /// The request.
        request_id: String,
        /// `answered`, `approved`, `denied`, `changes_requested`, `rejected`,
        /// `timed_out` or `cancelled`.
        resolution: String,
    },
    /// Orchestrator: triage chose a mode.
    ModeChosen {
        /// `direct`, `light` or `full`.
        mode: String,
        /// Why.
        reason: String,
    },
    /// Orchestrator: the state machine moved.
    PhaseChanged {
        /// State left.
        from: String,
        /// State entered.
        to: String,
    },
    /// Orchestrator: `brief.md` or `done.md` was written.
    BriefUpdated {
        /// File name.
        file: String,
        /// New version.
        version: u64,
        /// Content digest.
        digest: String,
    },
    /// Orchestrator: `plan.md` was written.
    PlanUpdated {
        /// New version.
        version: u64,
        /// Content digest.
        digest: String,
    },
    /// Orchestrator: another session document was written.
    FileUpdated {
        /// File name.
        file: String,
        /// New version.
        version: u64,
        /// Content digest.
        digest: String,
    },
    /// Orchestrator: a sub-agent started.
    SubagentStarted {
        /// Plan step.
        step_id: String,
        /// Role.
        role: String,
        /// The sub-agent.
        agent_id: String,
        /// Whether it is read-only.
        read_only: bool,
    },
    /// Orchestrator: a sub-agent finished.
    SubagentFinished {
        /// Plan step.
        step_id: String,
        /// Role.
        role: String,
        /// `completed`, `failed`, … as the orchestrator reports it.
        status: String,
        /// Its summary.
        summary: String,
        /// Tool calls it made.
        tool_calls: u64,
        /// Tokens it used.
        tokens: u64,
    },
    /// Orchestrator: the kernel refused a tool call.
    ToolDenied {
        /// The agent.
        agent_id: String,
        /// The tool.
        tool: String,
        /// Why.
        reason: String,
    },
    /// Orchestrator: findings and the proposal (`harness::Report` as JSON).
    Report {
        /// The report.
        report: serde_json::Value,
    },
    /// Orchestrator: a plan was approved.
    PlanApproved {
        /// Plan version.
        plan_version: u64,
        /// True when configuration approved it.
        automatic: bool,
    },
    /// Orchestrator: a model request hit a rate limit; the run waits and
    /// retries.
    Waiting {
        /// Why (the kernel's message).
        reason: String,
        /// When the request is retried (RFC 3339).
        until: String,
    },
    /// Orchestrator: an independent verifier agent was started.
    VerifierStarted {
        /// The verifier agent.
        agent_id: String,
        /// 0 for the first verification, then the repair round it follows.
        round: u32,
    },
    /// Orchestrator: one verification of the done-contract ended.
    Verified {
        /// `verified`, `failed` or `partially_verified`.
        verdict: String,
        /// One result per check (`harness::CheckResult` as JSON).
        checks: serde_json::Value,
    },
    /// Orchestrator: failing checks were sent back for repair.
    RepairStarted {
        /// The repair round, starting at 1.
        round: u32,
        /// The failing checks (`harness::CheckResult` as JSON).
        failing: serde_json::Value,
    },
    /// Orchestrator: the done-contract checks of the final report.
    Verification {
        /// `answered`, `completed`, `completed_with_failures`, `failed` or
        /// `rejected`.
        result: String,
        /// Checks that passed (`harness::CheckResult` as JSON).
        verified: serde_json::Value,
        /// Checks that failed.
        #[serde(default)]
        failed: serde_json::Value,
        /// Checks that could not be verified, each with the reason.
        not_verified: serde_json::Value,
        /// Checks left to the user; never passed automatically.
        #[serde(default)]
        manual_checks: serde_json::Value,
        /// The verification summary (`harness::VerificationSummary` as
        /// JSON), when the done-contract was checked.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verification: Option<serde_json::Value>,
    },
    /// Something went wrong. A fatal error is followed by `turn_completed`
    /// with stop reason `failed`.
    Error {
        /// Stable code, as in `typed_error`.
        code: String,
        /// Bounded diagnostic.
        message: String,
        /// Whether retrying may help.
        retryable: bool,
    },
    /// The turn is over. Always the last item.
    TurnCompleted {
        /// Why it ended.
        stop_reason: StopReason,
        /// The final answer (empty when the turn failed).
        content: String,
        /// Token accounting.
        usage: TurnUsage,
        /// The signed run receipt of the turn's last segment, when one was
        /// written.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        receipt_id: Option<String>,
    },
}

impl TurnItem {
    /// Whether this item ends the stream.
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::TurnCompleted { .. })
    }
}

/// A sequenced [`TurnItem`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TurnFrame {
    /// Position in the turn, starting at 0.
    pub sequence: u64,
    /// The item.
    pub item: TurnItem,
}

/// What happens when nobody answers a server request in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeoutPolicy {
    /// The question goes unanswered; the agent is told so and proceeds on
    /// stated assumptions.
    ProceedUnanswered,
    /// The call is denied.
    Deny,
    /// The turn ends with the plan still waiting; nothing is changed.
    LeavePending,
}

/// A request from the server that the client must answer. The turn waits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerRequest {
    /// Identifier to answer with. Unique within the thread.
    pub request_id: String,
    /// The thread.
    pub thread_id: String,
    /// The turn that is waiting.
    pub turn_id: String,
    /// When it was raised (RFC 3339).
    pub created_at: String,
    /// How long the server waits.
    pub timeout_ms: u64,
    /// What happens after that.
    pub on_timeout: TimeoutPolicy,
    /// What is being asked.
    pub body: ServerRequestBody,
}

/// The kinds of server request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServerRequestBody {
    /// The agent (or orchestrator) asks the user a question.
    UserQuestion {
        /// The question.
        question: String,
        /// Suggested answers, possibly empty.
        #[serde(default)]
        choices: Vec<String>,
    },
    /// The gate needs an exact approval for one tool call.
    ToolApproval {
        /// The tool call.
        call_id: String,
        /// The tool.
        tool: String,
        /// Bounded, secret-masked preview of the arguments.
        arguments_summary: String,
        /// Digest of the full arguments.
        arguments_digest: String,
        /// The gate's action class for the tool, when it has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action: Option<String>,
        /// Approval level the tool's declaration requires: `user` or
        /// `administrator`.
        policy: String,
        /// Set when the call was made by a sub-agent of an orchestrated run
        /// rather than by the thread's own agent: who is asking.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<ApprovalOrigin>,
        /// Present when the call may be approved for the rest of the session
        /// with an `approve_session` answer: what such a rule could cover.
        /// Absent for tools that always need a person (see
        /// [`crate::syscall_gate::ApprovalRule`]) and for sub-agents' calls.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_rule: Option<crate::syscall_gate::SessionRuleOffer>,
    },
    /// The orchestrator's plan needs a decision.
    PlanApproval {
        /// Findings and the proposal (`harness::Report` as JSON).
        report: serde_json::Value,
        /// Plan version the decision is bound to.
        plan_version: u64,
        /// Plan digest the decision is bound to.
        digest: String,
        /// The question as the orchestrator words it.
        prompt: String,
    },
}

impl ServerRequestBody {
    /// The wire tag of this body.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::UserQuestion { .. } => "user_question",
            Self::ToolApproval { .. } => "tool_approval",
            Self::PlanApproval { .. } => "plan_approval",
        }
    }
}

/// The agent of an orchestrated run whose tool call a `tool_approval`
/// request is about: a sub-agent, or the run's main agent working a step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalOrigin {
    /// The sub-agent. An approval is granted to this agent's call only.
    pub agent_id: String,
    /// The plan step it is working on.
    pub step_id: String,
    /// Its role in the run (`implementer`, `verifier`, ...).
    pub role: String,
}

impl ApprovalOrigin {
    /// Who is asking, in words: `the verifier sub-agent on step s4`, or `the
    /// orchestrator on step s4` when the run's main agent works the step.
    pub fn label(&self) -> String {
        let clean = |text: &str| {
            text.chars()
                .filter(|character| !character.is_control())
                .take(64)
                .collect::<String>()
        };
        let role = clean(&self.role);
        let step = clean(&self.step_id);
        if role == "orchestrator" {
            // The run's main agent working a step itself.
            format!("the orchestrator on step {step}")
        } else {
            format!("the {role} sub-agent on step {step}")
        }
    }
}

/// The client's answer to a [`ServerRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ServerRequestAnswer {
    /// Answer a `user_question`.
    Answer {
        /// The answer.
        text: String,
    },
    /// Approve a `tool_approval` or `plan_approval`.
    Approve,
    /// Approve a `tool_approval` and install a session rule so that later
    /// calls of the same tool on this thread that the rule covers are
    /// approved without asking. Valid only when the request carries a
    /// `session_rule` offer. With neither prefix the rule covers exactly the
    /// paused call's arguments.
    ApproveSession {
        /// The rule asked for.
        #[serde(default)]
        rule: crate::syscall_gate::SessionRuleRequest,
        /// Who answered, filled in by the server after authorization (never
        /// read from the wire): `system` or `<tenant>/<user>`.
        #[serde(skip)]
        approved_by: String,
    },
    /// Deny a `tool_approval`.
    Deny {
        /// Why; shown to the model.
        #[serde(default)]
        reason: Option<String>,
    },
    /// Send a `plan_approval` back for another plan.
    RequestChanges {
        /// What to change.
        feedback: String,
    },
    /// Reject a `plan_approval`.
    Reject,
}

impl ServerRequestAnswer {
    /// Whether this answer is a valid reply to `body`.
    pub fn applies_to(&self, body: &ServerRequestBody) -> bool {
        matches!(
            (self, body),
            (Self::Answer { .. }, ServerRequestBody::UserQuestion { .. })
                | (
                    Self::Approve | Self::Deny { .. },
                    ServerRequestBody::ToolApproval { .. }
                )
                | (
                    Self::ApproveSession { .. },
                    ServerRequestBody::ToolApproval {
                        origin: None,
                        session_rule: Some(_),
                        ..
                    }
                )
                | (
                    Self::Approve | Self::RequestChanges { .. } | Self::Reject,
                    ServerRequestBody::PlanApproval { .. }
                )
        )
    }

    /// The `resolution` text of the matching `server_request_resolved` item.
    pub fn resolution(&self) -> &'static str {
        match self {
            Self::Answer { .. } => "answered",
            Self::Approve => "approved",
            Self::ApproveSession { .. } => "approved_for_session",
            Self::Deny { .. } => "denied",
            Self::RequestChanges { .. } => "changes_requested",
            Self::Reject => "rejected",
        }
    }
}

/// Status of a thread's current or most recent turn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TurnStatus {
    /// The turn.
    pub turn_id: String,
    /// Its mode.
    pub mode: TurnMode,
    /// Where it is.
    pub state: TurnState,
    /// Sequence number of the last item produced.
    pub last_sequence: u64,
    /// Why it ended, once it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<StopReason>,
}

/// A conversation with an agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreadInfo {
    /// Thread id. In protocol 2 a thread is its agent's durable
    /// conversation, so this is the agent id.
    pub thread_id: String,
    /// The agent.
    pub agent_id: String,
    /// Display title.
    pub title: String,
    /// When the thread was started (RFC 3339).
    pub created_at: String,
    /// The thread this one was forked from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forked_from: Option<String>,
    /// Agent lifecycle state.
    pub agent_state: String,
    /// The current or most recent turn of this server process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<TurnStatus>,
    /// Requests waiting for an answer. Re-delivered here after a reconnect.
    #[serde(default)]
    pub pending_requests: Vec<ServerRequest>,
}

/// A session document of a thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadFile {
    /// File name, for example `plan.md`.
    pub name: String,
    /// Version counter.
    pub version: u64,
    /// Content digest.
    pub digest: String,
    /// Last write (RFC 3339).
    pub updated_at: String,
}

/// Who is calling a conversation operation. `None` is the trusted system
/// caller (an open loopback server or the shared-secret operator).
#[derive(Debug, Clone, Default)]
pub struct ConversationCaller {
    /// The authenticated tenant principal, if the connection has one.
    pub principal: Option<Principal>,
}

impl ConversationCaller {
    /// The trusted in-process or shared-secret caller.
    pub fn system() -> Self {
        Self { principal: None }
    }

    /// Who this caller is, for audit records: `system` or
    /// `<tenant>/<user>`.
    pub fn describe(&self) -> String {
        match &self.principal {
            None => "system".into(),
            Some(principal) => format!("{}/{}", principal.tenant_id, principal.user_id),
        }
    }

    /// The identity recorded as a turn's owner.
    pub fn owner(&self) -> TurnOwner {
        match &self.principal {
            None => TurnOwner::System,
            Some(principal) => TurnOwner::User {
                tenant_id: principal.tenant_id.clone(),
                user_id: principal.user_id.clone(),
            },
        }
    }
}

/// The identity that started a turn. Only it (or an administrator of its
/// tenant, or the trusted system operator) may answer the turn's requests.
/// The same identity is recorded as a thread's owner when the thread is
/// started (see [`authorize_thread_access`]).
/// Serialisable so a host can keep it with a turn that outlives a restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TurnOwner {
    /// The trusted system caller.
    System,
    /// A tenant user.
    User {
        /// Tenant.
        tenant_id: String,
        /// User.
        user_id: String,
    },
}

/// Why an answer was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnswerDenied {
    /// The caller's role cannot answer requests at all.
    #[error("role '{0}' may not answer server requests")]
    Role(&'static str),
    /// The caller is in another tenant than the turn.
    #[error("the request belongs to another tenant")]
    Tenant,
    /// The caller is neither the turn's owner nor an administrator.
    #[error("only the user who started the turn or a tenant administrator may answer it")]
    NotOwner,
    /// The tool's declaration requires an administrator's approval.
    #[error("this tool requires an administrator's approval")]
    AdministratorRequired,
}

/// The approval level `caller` can grant, or why it may not answer `body` on
/// a turn owned by `owner`.
///
/// This is the single rule for who may answer over the wire:
///
/// - the trusted system caller may answer anything, with administrator level;
/// - a tenant principal must hold at least the `user` role, must be in the
///   turn's tenant, and must be the user who started the turn unless it is a
///   tenant administrator;
/// - a tool whose declaration requires `administrator` approval is approved
///   only by an administrator (or the system caller); denying needs no more
///   than the right to answer.
///
/// A read-only credential, a credential of another tenant, and another
/// user's ordinary credential are therefore all refused. Agents hold no wire
/// credential and the operation is not a tool, so an agent cannot reach it.
pub fn authorize_answer(
    owner: &TurnOwner,
    caller: &ConversationCaller,
    body: &ServerRequestBody,
    answer: &ServerRequestAnswer,
) -> Result<ApprovalPolicy, AnswerDenied> {
    let Some(principal) = caller.principal.as_ref() else {
        return Ok(ApprovalPolicy::Administrator);
    };
    if principal.role == Role::ReadOnly {
        return Err(AnswerDenied::Role(principal.role.as_str()));
    }
    let admin = principal.role == Role::Admin;
    match owner {
        // A turn started by the system operator is answered by the system
        // operator; a tenant credential never reaches into it.
        TurnOwner::System => return Err(AnswerDenied::NotOwner),
        TurnOwner::User { tenant_id, user_id } => {
            if *tenant_id != principal.tenant_id {
                return Err(AnswerDenied::Tenant);
            }
            if *user_id != principal.user_id && !admin {
                return Err(AnswerDenied::NotOwner);
            }
        }
    }
    let level = if admin {
        ApprovalPolicy::Administrator
    } else {
        ApprovalPolicy::User
    };
    if let (
        ServerRequestBody::ToolApproval { policy, .. },
        ServerRequestAnswer::Approve | ServerRequestAnswer::ApproveSession { .. },
    ) = (body, answer)
    {
        if policy == "administrator" && !admin {
            return Err(AnswerDenied::AdministratorRequired);
        }
    }
    Ok(level)
}

/// What a thread operation does to the thread, for
/// [`authorize_thread_access`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadAccess {
    /// Reads the thread's history or workspace state (checkpoints, skills,
    /// a gate dry run).
    Read,
    /// Changes the thread's own state (a rewind, or a skill scoped to the
    /// thread's agent).
    Change,
    /// Changes state every agent of the tenant shares (a global or project
    /// skill): tenant administrators only.
    TenantAdmin,
}

/// Whether `caller` may perform an operation of kind `access` on a thread
/// owned by `owner` (`None` for a thread started before owners were
/// recorded).
///
/// The rule follows [`authorize_answer`]:
///
/// - the trusted system caller may do anything;
/// - a read-only credential may do none of these;
/// - a tenant principal must be in the thread's tenant (the wire checks
///   that against the thread's agent before the host runs), and must be the
///   user who started the thread unless it is a tenant administrator;
/// - a thread the system operator started, or one with no recorded owner,
///   is reached by the system operator or, for an unowned thread, a tenant
///   administrator;
/// - [`ThreadAccess::TenantAdmin`] needs a tenant administrator whatever
///   the owner.
pub fn authorize_thread_access(
    owner: Option<&TurnOwner>,
    caller: &ConversationCaller,
    access: ThreadAccess,
) -> Result<(), AnswerDenied> {
    let Some(principal) = caller.principal.as_ref() else {
        return Ok(());
    };
    if principal.role == Role::ReadOnly {
        return Err(AnswerDenied::Role(principal.role.as_str()));
    }
    let admin = principal.role == Role::Admin;
    match owner {
        Some(TurnOwner::System) => return Err(AnswerDenied::NotOwner),
        Some(TurnOwner::User { tenant_id, user_id }) => {
            if *tenant_id != principal.tenant_id {
                return Err(AnswerDenied::Tenant);
            }
            if *user_id != principal.user_id && !admin {
                return Err(AnswerDenied::NotOwner);
            }
        }
        None if !admin => return Err(AnswerDenied::NotOwner),
        None => {}
    }
    if access == ThreadAccess::TenantAdmin && !admin {
        return Err(AnswerDenied::AdministratorRequired);
    }
    Ok(())
}

/// What the conversation host has recorded about who owns an agent's
/// thread, for the kernel's ownership fence (see
/// [`ConversationHost::thread_owner`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreadOwnership {
    /// No thread has been started on the agent. Operations on the agent are
    /// fenced by its tenant only.
    NoThread,
    /// A thread whose owner was not recorded: one started before owners
    /// were recorded, or whose record cannot be read. Only the trusted
    /// system caller and a tenant administrator may reach it.
    Unrecorded,
    /// The identity that started (or forked) the thread.
    Owned(TurnOwner),
}

impl ThreadOwnership {
    /// Whether `caller` may perform an operation of kind `access` on the
    /// agent: always for an agent with no thread, otherwise
    /// [`authorize_thread_access`] against the recorded owner.
    pub fn authorize(
        &self,
        caller: &ConversationCaller,
        access: ThreadAccess,
    ) -> Result<(), AnswerDenied> {
        match self {
            Self::NoThread => Ok(()),
            Self::Unrecorded => authorize_thread_access(None, caller, access),
            Self::Owned(owner) => authorize_thread_access(Some(owner), caller, access),
        }
    }
}

/// One skill as a thread sees it (`thread_skills_list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadSkill {
    /// Skill name.
    pub name: String,
    /// Version.
    pub version: String,
    /// What it does.
    pub description: String,
    /// `global`, `project:KEY` or `agent:UUID`.
    pub scope: String,
    /// Whether it is enabled.
    pub enabled: bool,
    /// Whether the thread's agent sees it now: enabled, and not shadowed by
    /// a more specific skill of the same name.
    pub visible: bool,
    /// `trusted` or `untrusted`.
    pub trust: crate::skills::SkillTrust,
    /// `installed` or `agent_authored`.
    pub source: crate::skills::SkillSource,
    /// `unsigned`, or `KEY_ID (PUBLISHER)`.
    pub signer: String,
    /// Digest of the skill's files.
    pub digest: String,
}

/// The opaque digest of a tool call's full arguments, identical to the
/// `arguments_digest` of that call's receipt and `tool_call_completed` item.
pub fn arguments_digest(arguments: &str) -> String {
    crate::resources::opaque_identity(arguments.as_bytes())
}

/// One line telling a person that a turn is waiting out a rate limit, for a
/// `waiting` item: `waiting 42 s for the token budget (until …): reason`.
/// `until` is the RFC 3339 retry time; `now` is passed in so the line can be
/// tested.
pub fn describe_wait(reason: &str, until: &str, now: chrono::DateTime<chrono::Utc>) -> String {
    let what = if reason.contains("(tokens)") || reason.contains("TPM") {
        "the token budget"
    } else {
        "the rate limit"
    };
    match chrono::DateTime::parse_from_rfc3339(until) {
        Ok(at) => {
            let seconds = (at.with_timezone(&chrono::Utc) - now).num_seconds().max(0);
            format!("waiting {seconds} s for {what} (until {until}): {reason}")
        }
        Err(_) => format!("waiting for {what} (until {until}): {reason}"),
    }
}

/// [`describe_wait`] as of now.
pub fn describe_wait_now(reason: &str, until: &str) -> String {
    describe_wait(reason, until, chrono::Utc::now())
}

/// The wire name of an approval level.
pub fn approval_policy_name(policy: ApprovalPolicy) -> &'static str {
    match policy {
        ApprovalPolicy::None => "none",
        ApprovalPolicy::User => "user",
        ApprovalPolicy::Administrator => "administrator",
    }
}

/// Error of a conversation operation, already classified for the wire.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ConversationError {
    /// Stable code.
    pub code: crate::syscall_server::WireErrorCode,
    /// Bounded diagnostic.
    pub message: String,
    /// Whether retrying may help.
    pub retryable: bool,
}

impl ConversationError {
    /// A caller mistake.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self {
            code: crate::syscall_server::WireErrorCode::InvalidArgument,
            message: message.into(),
            retryable: false,
        }
    }

    /// The thread, turn or request does not exist (or is not visible).
    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            code: crate::syscall_server::WireErrorCode::NotFound,
            message: message.into(),
            retryable: false,
        }
    }

    /// The operation does not fit the current state.
    pub fn conflict(message: impl Into<String>) -> Self {
        Self {
            code: crate::syscall_server::WireErrorCode::Conflict,
            message: message.into(),
            retryable: false,
        }
    }

    /// The caller may not do this.
    pub fn denied(message: impl Into<String>) -> Self {
        Self {
            code: crate::syscall_server::WireErrorCode::AuthorizationDenied,
            message: message.into(),
            retryable: false,
        }
    }

    /// No host is registered, or it cannot serve the request now.
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            code: crate::syscall_server::WireErrorCode::Unavailable,
            message: message.into(),
            retryable: true,
        }
    }

    /// Classify a kernel error text with the wire's usual rules.
    pub fn from_message(message: impl Into<String>) -> Self {
        let message = message.into();
        let (code, retryable) = crate::syscall_server::WireErrorCode::classify(&message);
        Self {
            code,
            message,
            retryable,
        }
    }
}

/// A non-streaming conversation operation, after wire authorization.
#[derive(Debug, Clone, PartialEq)]
pub enum ConversationRequest {
    /// Start a thread on a new agent or attach one to an existing agent.
    ThreadStart {
        /// Existing agent to attach to; `None` creates one.
        agent_id: Option<AgentId>,
        /// Title; defaults to the agent's name.
        title: Option<String>,
        /// Provider for a new agent.
        provider: Option<String>,
        /// Permission profile for a new agent.
        profile: Option<String>,
    },
    /// Describe a thread, including its pending requests.
    ThreadResume {
        /// The thread.
        thread: AgentId,
    },
    /// Fork a thread: a new agent with a copy of the conversation.
    ThreadFork {
        /// The thread to fork.
        thread: AgentId,
        /// Title of the fork.
        title: Option<String>,
    },
    /// Compact a thread's conversation now (see
    /// [`AgentKernelImpl::compact_conversation`](crate::AgentKernelImpl::compact_conversation)).
    ThreadCompact {
        /// The thread.
        thread: AgentId,
        /// What the summary should focus on.
        focus: Option<String>,
    },
    /// List the caller's threads.
    ThreadList,
    /// Queue a user message for the running turn.
    TurnSteer {
        /// The thread.
        thread: AgentId,
        /// The turn.
        turn_id: String,
        /// The message.
        text: String,
    },
    /// Stop the running or waiting turn.
    TurnInterrupt {
        /// The thread.
        thread: AgentId,
        /// The turn.
        turn_id: String,
    },
    /// Status of the thread's current or most recent turn.
    TurnStatus {
        /// The thread.
        thread: AgentId,
    },
    /// Answer a server request.
    Answer {
        /// The thread.
        thread: AgentId,
        /// The request.
        request_id: String,
        /// The answer.
        answer: ServerRequestAnswer,
    },
    /// List a thread's session documents.
    FilesList {
        /// The thread.
        thread: AgentId,
    },
    /// Read one session document.
    FilesRead {
        /// The thread.
        thread: AgentId,
        /// File name.
        name: String,
    },
    /// List the file checkpoints of the thread's conversation.
    CheckpointsList {
        /// The thread.
        thread: AgentId,
    },
    /// Rewind files and/or the conversation to just before a checkpoint.
    Rewind {
        /// The thread.
        thread: AgentId,
        /// Checkpoint; `None` is the start of the latest turn.
        to: Option<crate::file_checkpoints::CheckpointId>,
        /// What to restore.
        scope: crate::file_checkpoints::RewindScope,
        /// Conflict handling and preview.
        options: crate::file_checkpoints::RewindOptions,
    },
    /// Undo the latest checkpointed step (files).
    Undo {
        /// The thread.
        thread: AgentId,
        /// Conflict handling and preview.
        options: crate::file_checkpoints::RewindOptions,
    },
    /// What the syscall gate would do with one tool call of the thread's
    /// agent, without doing it.
    DryRunTool {
        /// The thread.
        thread: AgentId,
        /// Tool name.
        tool: String,
        /// Tool arguments.
        arguments: serde_json::Value,
    },
    /// The skills that apply to the thread's agent.
    SkillsList {
        /// The thread.
        thread: AgentId,
    },
    /// Enable or disable a skill that applies to the thread's agent.
    SkillSetEnabled {
        /// The thread.
        thread: AgentId,
        /// Skill name.
        name: String,
        /// Scope label; `None` when the name is unique among the skills
        /// that apply.
        scope: Option<String>,
        /// Enable or disable.
        enabled: bool,
    },
}

/// Result of a [`ConversationRequest`].
#[derive(Debug, Clone, PartialEq)]
pub enum ConversationResponse {
    /// One thread.
    Thread(ThreadInfo),
    /// The caller's threads.
    Threads(Vec<ThreadInfo>),
    /// What a compaction did.
    Compacted(crate::execution::CompactionReport),
    /// A steering message was queued or an interrupt delivered.
    Accepted {
        /// Whether the turn took it.
        accepted: bool,
    },
    /// A turn's status; `None` when the thread has had no turn.
    Turn(Option<TurnStatus>),
    /// An answer was accepted.
    Answered {
        /// The request.
        request_id: String,
        /// How it was resolved.
        resolution: String,
    },
    /// Session documents.
    Files(Vec<ThreadFile>),
    /// One session document.
    File {
        /// Its index entry.
        file: ThreadFile,
        /// Its content.
        content: String,
    },
    /// File checkpoints, oldest first.
    Checkpoints(Vec<crate::file_checkpoints::CheckpointSummary>),
    /// What a rewind or undo did.
    Rewound(crate::file_checkpoints::RewindReport),
    /// The gate's verdict on a call that was not executed (see
    /// [`crate::tools::DryRunVerdict::to_json`]).
    DryRun(serde_json::Value),
    /// Skills that apply to a thread.
    Skills(Vec<ThreadSkill>),
    /// One skill after a change.
    Skill(ThreadSkill),
}

/// A request to open a turn stream.
#[derive(Debug, Clone, PartialEq)]
pub enum TurnOpen {
    /// Start a turn.
    Start {
        /// The thread.
        thread: AgentId,
        /// Client-chosen turn id (also the kernel request id).
        turn_id: String,
        /// User input.
        input: String,
        /// How to drive it.
        mode: TurnMode,
        /// What the client can answer.
        client: ClientCapabilities,
        /// Run the turn in dry-run mode: read-only tools execute, every
        /// other call is judged by the gate and not executed.
        dry_run: bool,
    },
    /// Re-attach to a turn after a lost connection. Items after
    /// `after_sequence` are delivered again, followed by live ones.
    Attach {
        /// The thread.
        thread: AgentId,
        /// The turn.
        turn_id: String,
        /// Last sequence number the client holds; `None` replays everything
        /// the server retained.
        after_sequence: Option<u64>,
    },
}

/// The user-space server of the conversation layer.
#[async_trait::async_trait]
pub trait ConversationHost: Send + Sync {
    /// Serve one non-streaming operation. The wire has already checked the
    /// caller's role, its tenant's ownership of the thread's agent and, for
    /// an existing thread, the caller's ownership of the thread (see
    /// [`thread_owner`](Self::thread_owner)). Answers are decided here by
    /// [`authorize_answer`].
    async fn request(
        &self,
        caller: &ConversationCaller,
        request: ConversationRequest,
    ) -> Result<ConversationResponse, ConversationError>;

    /// Start or re-attach to a turn. The receiver yields the turn's frames in
    /// order and closes after `turn_completed`. Dropping it detaches the
    /// client; the turn itself keeps running.
    async fn open_turn(
        &self,
        caller: &ConversationCaller,
        open: TurnOpen,
    ) -> Result<tokio::sync::mpsc::Receiver<TurnFrame>, ConversationError>;

    /// Who owns the thread of `agent`. The wire calls this before it routes
    /// any operation on an existing thread or turn (and any agent operation
    /// on a thread's agent) to the host, and refuses the call unless
    /// [`ThreadOwnership::authorize`] allows it, so every surface inherits
    /// the same ownership rule. A record that exists but cannot be read
    /// must be reported as [`ThreadOwnership::Unrecorded`], never as
    /// [`ThreadOwnership::NoThread`].
    fn thread_owner(&self, agent: AgentId) -> Result<ThreadOwnership, ConversationError>;
}

/// What a surface attached to an agent can answer. See
/// [`AgentKernelImpl::set_agent_interaction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AgentInteraction {
    /// `ask_user` pauses the turn for an answer.
    pub user_questions: bool,
    /// A call that needs approval pauses the turn for a decision.
    pub tool_approvals: bool,
    /// A model request refused because a quota window is exhausted waits for
    /// the window to reopen when that is at most this far away, and the
    /// surface is told (`StreamEvent::RateLimited`). `None` fails the turn.
    pub quota_wait: Option<std::time::Duration>,
}

impl AgentKernelImpl {
    /// Register the user-space server of the conversation wire operations.
    /// Returns false if one is already registered; the first stays.
    pub fn set_conversation_host(&self, host: Arc<dyn ConversationHost>) -> bool {
        self.conversation_host.set(host).is_ok()
    }

    /// The registered conversation host, if any.
    pub fn conversation_host(&self) -> Option<Arc<dyn ConversationHost>> {
        self.conversation_host.get().cloned()
    }

    /// Declare what the surface attached to `agent_id` can answer during the
    /// agent's next turns. Unlike [`set_user_interactive`](Self::set_user_interactive)
    /// this is per agent, so one server can host interactive and headless
    /// threads side by side. Nothing is attached by default: `ask_user`
    /// answers that nobody is available and a call that needs approval is
    /// reported to the model as denied.
    pub fn set_agent_interaction(&self, agent_id: AgentId, interaction: AgentInteraction) {
        if interaction == AgentInteraction::default() {
            self.agent_interaction.remove(&agent_id);
        } else {
            self.agent_interaction.insert(agent_id, interaction);
        }
    }

    /// What is attached to `agent_id` (see
    /// [`set_agent_interaction`](Self::set_agent_interaction)).
    pub fn agent_interaction(&self, agent_id: AgentId) -> AgentInteraction {
        self.agent_interaction
            .get(&agent_id)
            .map(|entry| *entry.value())
            .unwrap_or_default()
    }

    /// Decide the tool call `agent_id`'s paused turn is waiting on and resume
    /// that turn.
    ///
    /// On [`ToolApprovalDecision::Approved`] the kernel grants the exact,
    /// single-use approval for precisely the paused call (tool, resource and
    /// argument contract digest, see
    /// [`approve_tool_call`](Self::approve_tool_call)) at level `granted`,
    /// then resumes the turn, which makes that call once and consumes the
    /// grant. A later identical call needs a new approval. A `granted` level
    /// below what the tool's declaration requires is refused and the request
    /// stays pending. On `Denied` nothing is granted and the model is told
    /// the call was refused.
    ///
    /// The caller is responsible for having authorized the approver (the wire
    /// does so with [`authorize_answer`]). This method is not a tool, is not
    /// exposed through MCP, and is reachable over the wire only through
    /// `server_request_answer`.
    pub async fn answer_tool_approval(
        &self,
        agent_id: AgentId,
        call_id: &str,
        decision: ToolApprovalDecision,
        granted: ApprovalPolicy,
        events: Option<tokio::sync::mpsc::Sender<StreamEvent>>,
    ) -> Result<AgentOutput, KernelError> {
        self.answer_tool_approval_from(agent_id, call_id, decision, granted, None, events)
            .await
    }

    /// [`answer_tool_approval`](Self::answer_tool_approval), naming where an
    /// approval came from when it was not asked of a person at that moment
    /// (for example `plan:v2:sha256:…:s3`, an approved plan that listed the
    /// exact call). The grant is the same exact, single-use grant; `source`
    /// is recorded with the call in the turn's receipt
    /// ([`ReceiptToolCall::approval_source`](crate::receipt::ReceiptToolCall::approval_source)).
    /// The same restrictions apply: this is not a tool and not reachable by
    /// a model.
    pub async fn answer_tool_approval_from(
        &self,
        agent_id: AgentId,
        call_id: &str,
        decision: ToolApprovalDecision,
        granted: ApprovalPolicy,
        source: Option<String>,
        events: Option<tokio::sync::mpsc::Sender<StreamEvent>>,
    ) -> Result<AgentOutput, KernelError> {
        self.answer_tool_approval_inner(agent_id, call_id, decision, granted, source, true, events)
            .await
    }

    /// Resume a paused approval that was already resolved by policy (a
    /// session rule now covers the call), without an exact grant.
    async fn answer_tool_approval_resolved(
        &self,
        agent_id: AgentId,
        call_id: &str,
        decision: ToolApprovalDecision,
        source: Option<String>,
        exact_grant: bool,
        events: Option<tokio::sync::mpsc::Sender<StreamEvent>>,
    ) -> Result<AgentOutput, KernelError> {
        self.answer_tool_approval_inner(
            agent_id,
            call_id,
            decision,
            ApprovalPolicy::None,
            source,
            exact_grant,
            events,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn answer_tool_approval_inner(
        &self,
        agent_id: AgentId,
        call_id: &str,
        decision: ToolApprovalDecision,
        granted: ApprovalPolicy,
        source: Option<String>,
        exact_grant: bool,
        events: Option<tokio::sync::mpsc::Sender<StreamEvent>>,
    ) -> Result<AgentOutput, KernelError> {
        let Some((_, pending)) = self
            .pending_user_questions
            .remove_if(&agent_id, |_, pending| {
                pending.question.id == call_id && pending.question.tool == TOOL_APPROVAL_PAUSE
            })
        else {
            return Err(KernelError::Policy(format!(
                "agent {agent_id} has no pending tool approval '{call_id}'"
            )));
        };
        let prepared = async {
            let executor = self.ensure_executor(agent_id).await?;
            let mut executor = executor.lock().await;
            if exact_grant && decision == ToolApprovalDecision::Approved {
                // The pending question carries the arguments as observers
                // see them, with secret values replaced by digests. The
                // grant is for the call the model made, so it is taken from
                // the open call itself.
                let arguments = match executor.pending_call_arguments(call_id) {
                    Some(arguments) => arguments,
                    None => serde_json::from_str(&pending.question.arguments).map_err(|error| {
                        KernelError::Policy(format!(
                            "the paused call's arguments are not valid JSON: {error}"
                        ))
                    })?,
                };
                self.approve_tool_call(
                    agent_id,
                    &pending.question.target_tool,
                    &arguments,
                    granted,
                )?;
            }
            if let (ToolApprovalDecision::Approved, Some(source)) = (&decision, &source) {
                executor.supply_approval_source(call_id, source);
            }
            executor.supply_approval_decision(call_id, decision.clone());
            if let Some(events) = events.clone() {
                executor.set_event_channel(events);
            }
            Ok::<(), KernelError>(())
        }
        .await;
        let result = match prepared {
            Ok(()) => {
                self.resume_agent_from_checkpoint(agent_id, Some(pending.checkpoint_id))
                    .await
            }
            Err(error) => Err(error),
        };
        if events.is_some() {
            if let Some(executor) = self
                .executors
                .get(&agent_id)
                .map(|entry| Arc::clone(entry.value()))
            {
                executor.lock().await.clear_event_channel();
            }
        }
        let outcome = match result {
            Ok((_, Some(output), _)) => Ok(output),
            Ok((_, None, _)) => Err(KernelError::Policy(
                "the paused turn was no longer waiting for an approval".into(),
            )),
            Err(error) => {
                // The turn did not resume; keep the request answerable. A
                // grant that was issued stays single-use and bound to this
                // exact call.
                self.pending_user_questions
                    .entry(agent_id)
                    .or_insert(pending);
                Err(error)
            }
        };
        self.sync_pending_question_record(agent_id);
        outcome
    }

    /// Approve the tool call `agent_id`'s paused turn is waiting on *for the
    /// session*: the kernel installs a session-scoped approval rule (see
    /// [`crate::syscall_gate::ApprovalRule`]) built from `rule` and the
    /// paused call, then resumes the turn. The paused call and every later
    /// call of the same tool on this thread that the rule's matcher covers
    /// pass the gate's approval stage without asking, while every other
    /// stage (declaration, namespace, run mode, skill scope, capability, MAC,
    /// cgroup admission) still applies. Receipts record
    /// `approval_source = "session_rule:<id>"`.
    ///
    /// `granted` must be at least `user`. `created_by` names the person who
    /// answered (`system` or `<tenant>/<user>`). As with
    /// [`answer_tool_approval`](Self::answer_tool_approval) the caller is
    /// responsible for having authorized the approver; this method is not a
    /// tool, is not exposed through MCP, and is reachable over the wire only
    /// through `server_request_answer`. Nothing an agent can call creates a
    /// rule.
    pub async fn answer_tool_approval_with_rule(
        &self,
        agent_id: AgentId,
        call_id: &str,
        rule: &crate::syscall_gate::SessionRuleRequest,
        granted: ApprovalPolicy,
        created_by: &str,
        events: Option<tokio::sync::mpsc::Sender<StreamEvent>>,
    ) -> Result<AgentOutput, KernelError> {
        let created = self
            .create_approval_rule(agent_id, call_id, rule, granted, created_by)
            .await?;
        let source = format!(
            "{}{}",
            crate::syscall_gate::SESSION_RULE_SOURCE_PREFIX,
            created.id
        );
        let result = self
            .answer_tool_approval_resolved(
                agent_id,
                call_id,
                ToolApprovalDecision::Approved,
                Some(source),
                false,
                events,
            )
            .await;
        if result.is_err() && self.pending_user_question(agent_id).is_none() {
            // The turn neither resumed nor stays answerable: drop the rule.
            let _ = self.revoke_approval_rule(agent_id, &created.id);
        }
        result
    }

    /// Check, without changing anything, that `rule` could be installed for
    /// the tool call `agent_id`'s paused turn is waiting on. The wire uses
    /// this before it accepts an "allow for this session" answer.
    pub async fn validate_approval_rule(
        &self,
        agent_id: AgentId,
        call_id: &str,
        rule: &crate::syscall_gate::SessionRuleRequest,
    ) -> Result<(), KernelError> {
        let (_, subject, contract) = self.paused_call_rule_subject(agent_id, call_id).await?;
        crate::syscall_gate::approval_rules_matcher_for(rule, &subject, &contract)
            .map(|_| ())
            .map_err(KernelError::Policy)
    }

    /// What a session rule for the paused call `call_id` could look like, or
    /// `None` when the call cannot be approved by a rule. Shown with a
    /// `tool_approval` request so a client can offer "allow for this
    /// session".
    pub async fn approval_rule_offer(
        &self,
        agent_id: AgentId,
        call_id: &str,
    ) -> Option<crate::syscall_gate::SessionRuleOffer> {
        let (_, subject, _) = self
            .paused_call_rule_subject(agent_id, call_id)
            .await
            .ok()?;
        crate::syscall_gate::approval_rules_offer_for(&subject)
    }

    /// The live session approval rules of a thread.
    pub fn approval_rules(&self, agent_id: AgentId) -> Vec<crate::syscall_gate::ApprovalRule> {
        self.syscall_gate.approval_rules(agent_id)
    }

    /// Revoke one session approval rule of a thread. It stops approving at
    /// once: a call not yet past the gate's final admission needs a new
    /// approval. Returns whether the thread held the rule.
    pub fn revoke_approval_rule(
        &self,
        agent_id: AgentId,
        rule_id: &str,
    ) -> Result<bool, KernelError> {
        let removed = self.syscall_gate.revoke_approval_rule(agent_id, rule_id);
        if removed {
            self.context_manager
                .revoke_approval_rule_records(&[rule_id.to_string()], "revoked")
                .map_err(KernelError::Context)?;
        }
        Ok(removed)
    }

    async fn create_approval_rule(
        &self,
        agent_id: AgentId,
        call_id: &str,
        rule: &crate::syscall_gate::SessionRuleRequest,
        granted: ApprovalPolicy,
        created_by: &str,
    ) -> Result<crate::syscall_gate::ApprovalRule, KernelError> {
        let (tool, subject, contract) = self.paused_call_rule_subject(agent_id, call_id).await?;
        self.install_approval_rule(agent_id, tool, subject, contract, rule, granted, created_by)
    }

    /// Install a session approval rule for `agent_id` from a trusted
    /// in-process operator, built from a sample call (`tool_name` with
    /// `arguments`) that the rule must cover, exactly as an
    /// `approve_session` answer to that call would. Like
    /// [`approve_tool_call`](Self::approve_tool_call) this API is
    /// deliberately absent from the wire, package, SDK-data and MCP
    /// surfaces; over the wire a rule is created only by answering a paused
    /// call's `tool_approval` request.
    pub fn grant_session_approval_rule(
        &self,
        agent_id: AgentId,
        tool_name: &str,
        arguments: &serde_json::Value,
        rule: &crate::syscall_gate::SessionRuleRequest,
        created_by: &str,
    ) -> Result<crate::syscall_gate::ApprovalRule, KernelError> {
        let (subject, contract) = self.call_rule_subject(agent_id, tool_name, arguments)?;
        self.install_approval_rule(
            agent_id,
            tool_name.to_string(),
            subject,
            contract,
            rule,
            ApprovalPolicy::User,
            created_by,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn install_approval_rule(
        &self,
        agent_id: AgentId,
        tool: String,
        subject: crate::syscall_gate::RuleSubject,
        contract: String,
        rule: &crate::syscall_gate::SessionRuleRequest,
        granted: ApprovalPolicy,
        created_by: &str,
    ) -> Result<crate::syscall_gate::ApprovalRule, KernelError> {
        if !granted.satisfies(ApprovalPolicy::User) {
            return Err(KernelError::Policy(
                "a session rule needs at least a user's approval".into(),
            ));
        }
        let matcher = crate::syscall_gate::approval_rules_matcher_for(rule, &subject, &contract)
            .map_err(KernelError::Policy)?;
        let tenant_id = self
            .context_manager
            .agent_tenant(agent_id)
            .map_err(KernelError::Context)?
            .unwrap_or_else(|| crate::context::DEFAULT_TENANT.to_string());
        let created = self
            .syscall_gate
            .add_approval_rule(
                agent_id,
                crate::syscall_gate::NewApprovalRule {
                    tenant_id,
                    tool,
                    matcher,
                    binding: subject.binding.clone(),
                    level: ApprovalPolicy::User,
                    created_by: created_by.to_string(),
                    ttl_seconds: rule.ttl_seconds,
                },
            )
            .map_err(KernelError::Policy)?;
        if let Err(error) = self.context_manager.insert_approval_rule(&created) {
            self.syscall_gate
                .revoke_approval_rule(agent_id, &created.id);
            return Err(KernelError::Context(error));
        }
        Ok(created)
    }

    /// The tool, rule subject and approval contract digest of the call
    /// `agent_id`'s paused turn is waiting on.
    async fn paused_call_rule_subject(
        &self,
        agent_id: AgentId,
        call_id: &str,
    ) -> Result<(String, crate::syscall_gate::RuleSubject, String), KernelError> {
        let question = self
            .pending_user_questions
            .get(&agent_id)
            .filter(|pending| {
                pending.question.id == call_id && pending.question.tool == TOOL_APPROVAL_PAUSE
            })
            .map(|pending| pending.question.clone())
            .ok_or_else(|| {
                KernelError::Policy(format!(
                    "agent {agent_id} has no pending tool approval '{call_id}'"
                ))
            })?;
        let open = match self
            .executors
            .get(&agent_id)
            .map(|entry| Arc::clone(entry.value()))
        {
            Some(executor) => executor.lock().await.pending_call_arguments(call_id),
            None => None,
        };
        let arguments = match open {
            Some(arguments) => arguments,
            None => serde_json::from_str(&question.arguments).map_err(|error| {
                KernelError::Policy(format!(
                    "the paused call's arguments are not valid JSON: {error}"
                ))
            })?,
        };
        let (subject, contract) =
            self.call_rule_subject(agent_id, &question.target_tool, &arguments)?;
        Ok((question.target_tool, subject, contract))
    }

    /// The rule subject and approval contract digest of one call.
    fn call_rule_subject(
        &self,
        agent_id: AgentId,
        tool: &str,
        arguments: &serde_json::Value,
    ) -> Result<(crate::syscall_gate::RuleSubject, String), KernelError> {
        let prepared = self
            .tool_registry
            .prepare_execution(agent_id, tool, arguments)
            .map_err(KernelError::Policy)?;
        let subject = self
            .tool_registry
            .approval_rule_subject(tool, &prepared)
            .ok_or_else(|| {
                KernelError::Policy(format!("tool '{tool}' does not require approval"))
            })?;
        Ok((subject, prepared.approval_contract_digest))
    }

    /// The steering queue of `agent_id`'s executor. Messages pushed while a
    /// turn runs are applied at its next round boundary; see
    /// [`steer_request`](Self::steer_request). Unlike that method this handle
    /// also reaches turn segments resumed after a pause. The caller must have
    /// authorized the agent.
    pub async fn agent_steering_handle(
        &self,
        agent_id: AgentId,
    ) -> Result<crate::execution::SteeringHandle, KernelError> {
        let executor = self.ensure_executor(agent_id).await?;
        let executor = executor.lock().await;
        Ok(executor.steering_handle())
    }

    /// Cooperatively cancel whatever turn segment `agent_id` is running,
    /// including one resumed after a pause. Returns whether a segment was
    /// running. The caller must have authorized the agent.
    pub fn interrupt_agent_turn(&self, agent_id: AgentId) -> bool {
        match self.active_cancellations.get(&agent_id) {
            Some(cancellation) => {
                cancellation.cancel();
                true
            }
            None => false,
        }
    }

    /// Give up on the question or approval `agent_id`'s paused turn is
    /// waiting on, without resuming the turn: the open tool calls are closed
    /// with `reason`, the checkpoint is dropped, and the agent becomes
    /// runnable again. Used when a waiting turn is interrupted.
    pub async fn abandon_user_question(
        &self,
        agent_id: AgentId,
        question_id: &str,
        reason: &str,
    ) -> Result<(), KernelError> {
        let Some((_, pending)) = self
            .pending_user_questions
            .remove_if(&agent_id, |_, pending| pending.question.id == question_id)
        else {
            return Err(KernelError::Policy(format!(
                "agent {agent_id} has no pending request '{question_id}'"
            )));
        };
        self.sync_pending_question_record(agent_id);
        let lifecycle_lock = self.lifecycle_lock(agent_id);
        let _lifecycle = lifecycle_lock.lock().await;
        if let Some(executor) = self
            .executors
            .get(&agent_id)
            .map(|entry| Arc::clone(entry.value()))
        {
            executor.lock().await.abandon_pending_tool_calls(reason)?;
        }
        let tenant = self
            .context_manager
            .agent_tenant(agent_id)?
            .ok_or(AgentError::NotFound(agent_id))?;
        self.context_manager
            .delete_generation_checkpoint(pending.checkpoint_id, &tenant)?;
        if self.get_agent_status(agent_id)? == AgentState::Paused {
            self.agent_manager.resume_agent(agent_id).await?;
            self.scheduler.set_queued(agent_id);
            self.context_manager
                .update_agent_status(agent_id, &AgentState::Running)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(tenant: &str, user: &str, role: Role) -> ConversationCaller {
        ConversationCaller {
            principal: Some(Principal {
                user_id: user.into(),
                tenant_id: tenant.into(),
                role,
                credential: None,
            }),
        }
    }

    fn owner(tenant: &str, user: &str) -> TurnOwner {
        TurnOwner::User {
            tenant_id: tenant.into(),
            user_id: user.into(),
        }
    }

    #[test]
    fn thread_access_follows_the_owner_rule() {
        let alice = owner("acme", "alice");
        let read = ThreadAccess::Read;
        let change = ThreadAccess::Change;
        let shared = ThreadAccess::TenantAdmin;
        let ok = |owner: Option<&TurnOwner>, caller: &ConversationCaller, access| {
            authorize_thread_access(owner, caller, access).is_ok()
        };
        // The system caller reaches everything.
        for access in [read, change, shared] {
            assert!(ok(Some(&alice), &ConversationCaller::system(), access));
            assert!(ok(
                Some(&TurnOwner::System),
                &ConversationCaller::system(),
                access
            ));
            assert!(ok(None, &ConversationCaller::system(), access));
        }
        let me = principal("acme", "alice", Role::User);
        assert!(ok(Some(&alice), &me, read));
        assert!(ok(Some(&alice), &me, change));
        assert_eq!(
            authorize_thread_access(Some(&alice), &me, shared),
            Err(AnswerDenied::AdministratorRequired)
        );
        // Not the owner, read-only, another tenant, the operator's thread,
        // and an unowned thread for a non-administrator.
        let bob = principal("acme", "bob", Role::User);
        assert_eq!(
            authorize_thread_access(Some(&alice), &bob, read),
            Err(AnswerDenied::NotOwner)
        );
        assert!(!ok(
            Some(&alice),
            &principal("acme", "alice", Role::ReadOnly),
            read
        ));
        assert_eq!(
            authorize_thread_access(
                Some(&alice),
                &principal("globex", "alice", Role::Admin),
                read
            ),
            Err(AnswerDenied::Tenant)
        );
        assert!(!ok(
            Some(&TurnOwner::System),
            &principal("acme", "x", Role::Admin),
            read
        ));
        assert!(!ok(None, &bob, read));
        // A tenant administrator reaches its users' and unowned threads.
        let admin = principal("acme", "root", Role::Admin);
        for access in [read, change, shared] {
            assert!(ok(Some(&alice), &admin, access));
            assert!(ok(None, &admin, access));
        }
    }

    fn tool_approval(policy: &str) -> ServerRequestBody {
        ServerRequestBody::ToolApproval {
            call_id: "c1".into(),
            tool: "write_file".into(),
            arguments_summary: "{}".into(),
            arguments_digest: "d".into(),
            action: None,
            policy: policy.into(),
            origin: None,
            session_rule: None,
        }
    }

    #[test]
    fn an_approval_origin_names_who_asks() {
        let origin = |role: &str| ApprovalOrigin {
            agent_id: "a".into(),
            step_id: "s4\u{1b}[2J".into(),
            role: role.into(),
        };
        assert_eq!(
            origin("verifier").label(),
            "the verifier sub-agent on step s4[2J"
        );
        assert_eq!(
            origin("orchestrator").label(),
            "the orchestrator on step s4[2J"
        );
    }

    #[test]
    fn a_wait_line_says_how_long_and_for_what() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-04T19:54:18Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let line = describe_wait(
            "cgroup quota exhausted for scope \"a\" (tokens): used 1, limit 2",
            "2026-12-04T19:55:00Z",
            now,
        );
        assert!(
            line.starts_with(
                "waiting 42 s for the token budget (until 2026-12-04T19:55:00Z): cgroup"
            ),
            "{line}"
        );
        let line = describe_wait("HTTP 429", "2026-12-04T19:54:00Z", now);
        assert!(line.starts_with("waiting 0 s for the rate limit"), "{line}");
        let line = describe_wait("HTTP 429", "soon", now);
        assert_eq!(line, "waiting for the rate limit (until soon): HTTP 429");
    }

    #[test]
    fn the_owner_and_tenant_admins_may_answer_and_nobody_else() {
        let body = tool_approval("user");
        let approve = ServerRequestAnswer::Approve;
        let turn = owner("t1", "alice");
        assert_eq!(
            authorize_answer(
                &turn,
                &principal("t1", "alice", Role::User),
                &body,
                &approve
            ),
            Ok(ApprovalPolicy::User)
        );
        assert_eq!(
            authorize_answer(
                &turn,
                &principal("t1", "root", Role::Admin),
                &body,
                &approve
            ),
            Ok(ApprovalPolicy::Administrator)
        );
        assert_eq!(
            authorize_answer(&turn, &ConversationCaller::system(), &body, &approve),
            Ok(ApprovalPolicy::Administrator)
        );
        assert_eq!(
            authorize_answer(&turn, &principal("t1", "bob", Role::User), &body, &approve),
            Err(AnswerDenied::NotOwner)
        );
        assert_eq!(
            authorize_answer(
                &turn,
                &principal("t2", "alice", Role::Admin),
                &body,
                &approve
            ),
            Err(AnswerDenied::Tenant)
        );
        assert_eq!(
            authorize_answer(
                &turn,
                &principal("t1", "alice", Role::ReadOnly),
                &body,
                &approve
            ),
            Err(AnswerDenied::Role("read_only"))
        );
        // A turn the system operator started is not answerable by a tenant
        // credential, whatever its role.
        assert_eq!(
            authorize_answer(
                &TurnOwner::System,
                &principal("t1", "root", Role::Admin),
                &body,
                &approve
            ),
            Err(AnswerDenied::NotOwner)
        );
    }

    #[test]
    fn administrator_tools_need_an_administrator_to_approve_but_not_to_deny() {
        let body = tool_approval("administrator");
        let turn = owner("t1", "alice");
        let alice = principal("t1", "alice", Role::User);
        assert_eq!(
            authorize_answer(&turn, &alice, &body, &ServerRequestAnswer::Approve),
            Err(AnswerDenied::AdministratorRequired)
        );
        assert!(authorize_answer(
            &turn,
            &alice,
            &body,
            &ServerRequestAnswer::Deny { reason: None }
        )
        .is_ok());
        assert_eq!(
            authorize_answer(
                &turn,
                &principal("t1", "root", Role::Admin),
                &body,
                &ServerRequestAnswer::Approve
            ),
            Ok(ApprovalPolicy::Administrator)
        );
    }

    #[test]
    fn answers_apply_only_to_their_request_kind() {
        let question = ServerRequestBody::UserQuestion {
            question: "which?".into(),
            choices: vec![],
        };
        let plan = ServerRequestBody::PlanApproval {
            report: serde_json::json!({}),
            plan_version: 1,
            digest: "sha256:0".into(),
            prompt: String::new(),
        };
        let approval = tool_approval("user");
        let answer = ServerRequestAnswer::Answer { text: "a".into() };
        assert!(answer.applies_to(&question));
        assert!(!answer.applies_to(&approval));
        assert!(!answer.applies_to(&plan));
        assert!(ServerRequestAnswer::Approve.applies_to(&approval));
        assert!(ServerRequestAnswer::Approve.applies_to(&plan));
        assert!(!ServerRequestAnswer::Approve.applies_to(&question));
        assert!(ServerRequestAnswer::Reject.applies_to(&plan));
        assert!(!ServerRequestAnswer::Reject.applies_to(&approval));
        assert!(!ServerRequestAnswer::Deny { reason: None }.applies_to(&plan));
        // A session rule needs an offer, and never applies to a sub-agent's
        // call.
        let session = ServerRequestAnswer::ApproveSession {
            rule: Default::default(),
            approved_by: String::new(),
        };
        assert!(!session.applies_to(&approval));
        assert!(!session.applies_to(&plan));
        let offer = crate::syscall_gate::SessionRuleOffer {
            kind: "exact_arguments".into(),
            suggested: Vec::new(),
        };
        let mut offered = approval.clone();
        if let ServerRequestBody::ToolApproval { session_rule, .. } = &mut offered {
            *session_rule = Some(offer.clone());
        }
        assert!(session.applies_to(&offered));
        if let ServerRequestBody::ToolApproval { origin, .. } = &mut offered {
            *origin = Some(ApprovalOrigin {
                agent_id: "a".into(),
                step_id: "s1".into(),
                role: "implementer".into(),
            });
        }
        assert!(!session.applies_to(&offered));
        assert_eq!(session.resolution(), "approved_for_session");
    }

    #[test]
    fn items_and_requests_round_trip_as_tagged_json() {
        let item = TurnItem::ToolCallStarted {
            call_id: "c1".into(),
            name: "read_file".into(),
            arguments: "{\"path\":\"a\"}".into(),
            read_only: Some(true),
        };
        let text = serde_json::to_value(&item).unwrap();
        assert_eq!(text["item"], "tool_call_started");
        assert_eq!(serde_json::from_value::<TurnItem>(text).unwrap(), item);
        let answer: ServerRequestAnswer =
            serde_json::from_str(r#"{"decision":"request_changes","feedback":"keep a backup"}"#)
                .unwrap();
        assert_eq!(
            answer,
            ServerRequestAnswer::RequestChanges {
                feedback: "keep a backup".into()
            }
        );
    }
}
