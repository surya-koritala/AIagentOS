//! The orchestrator state machine, its commands and its events.
//!
//! The API is events + commands: a surface sends an [`OrchestratorCommand`]
//! and receives [`OrchestratorEvent`]s and an [`Outcome`] saying what the run
//! is waiting for. Every type here is serde, so a wire layer can carry them.

use serde::{Deserialize, Serialize};

use crate::docs::{CheckKind, CheckStatus, Finding, PlanStep, StepKind, StepStatus};
use crate::port::AgentId;

/// How much process a request gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Answer directly. No brief, no plan.
    Direct,
    /// Brief and a short plan, carried out by the main agent itself.
    Light,
    /// Brief, done-contract, plan, sub-agents.
    Full,
}

impl std::str::FromStr for Mode {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "direct" => Ok(Mode::Direct),
            "light" => Ok(Mode::Light),
            "full" => Ok(Mode::Full),
            other => Err(format!(
                "invalid mode '{other}' (expected direct, light or full)"
            )),
        }
    }
}

impl std::fmt::Display for Mode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Mode::Direct => "direct",
            Mode::Light => "light",
            Mode::Full => "full",
        })
    }
}

/// The states of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// No request in progress.
    Idle,
    /// Choosing the mode.
    Triage,
    /// Working out what is asked.
    Understand,
    /// Waiting for the user's answers to a batch of questions.
    AskUser,
    /// Defining the done-contract.
    DefineDone,
    /// Writing the plan.
    Plan,
    /// Running the read-only steps.
    Research,
    /// Reporting findings and the proposal.
    Report,
    /// Waiting for approve, request-changes or reject.
    AwaitApproval,
    /// Running the changing steps.
    Execute,
    /// Checking the done-contract.
    Verify,
    /// The run is over; the final report is available.
    Final,
}

impl Phase {
    /// Whether the state machine allows moving from `self` to `next`.
    pub fn can_transition_to(self, next: Phase) -> bool {
        use Phase::*;
        matches!(
            (self, next),
            (Idle | Final, Triage)
                | (Triage, Understand | Final)
                | (Understand, AskUser | DefineDone)
                | (AskUser, Understand | DefineDone | Research | Execute)
                | (DefineDone, Plan)
                | (Plan, Research)
                | (Research, Report | AskUser)
                | (Report, AwaitApproval | Execute | Verify)
                | (AwaitApproval, Execute | DefineDone | Plan | Final)
                | (Execute, Verify | AskUser | AwaitApproval)
                | (Verify, Final | Plan | AwaitApproval)
        )
    }
}

/// A transition that the state machine does not allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid orchestrator transition {from:?} -> {to:?}")]
pub struct InvalidTransition {
    /// The current state.
    pub from: Phase,
    /// The refused target.
    pub to: Phase,
}

/// One recorded transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transition {
    /// State left.
    pub from: Phase,
    /// State entered.
    pub to: Phase,
    /// When (RFC 3339).
    pub at: String,
}

/// Where a question to the user came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "origin", rename_all = "snake_case")]
pub enum QuestionOrigin {
    /// An open question of the brief.
    Brief {
        /// The question's id in `brief.md`.
        question_id: String,
    },
    /// A sub-agent's question the orchestrator could not answer.
    Child {
        /// The plan step the sub-agent is working on.
        step_id: String,
        /// The paused sub-agent.
        agent: AgentId,
        /// The request to answer on the sub-agent.
        request_id: String,
    },
}

/// One question in a batch put to the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserQuestionItem {
    /// Id to answer with.
    pub id: String,
    /// The question.
    pub question: String,
    /// Suggested answers.
    #[serde(default)]
    pub choices: Vec<String>,
    /// Where it came from.
    pub origin: QuestionOrigin,
}

/// How a sub-agent run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubagentStatus {
    /// Finished the step.
    Done,
    /// Reported failure, or could not be started or run.
    Failed,
    /// Reported that it could not proceed.
    Blocked,
    /// Ran out of wall-clock time.
    Timeout,
    /// Ran out of steps or tokens.
    BudgetExhausted,
}

/// A finding reported by a sub-agent.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChildFinding {
    /// The finding.
    #[serde(default)]
    pub summary: String,
    /// Evidence references.
    #[serde(default)]
    pub evidence: Vec<String>,
}

/// The structured result of a sub-agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentResult {
    /// The plan step (or an ad-hoc id for a dynamically delegated task).
    pub step_id: String,
    /// The sub-agent's role.
    pub role: String,
    /// The sub-agent, when one was started.
    pub agent: Option<AgentId>,
    /// How it ended.
    pub status: SubagentStatus,
    /// What it did or found.
    pub summary: String,
    /// Findings with evidence.
    pub findings: Vec<ChildFinding>,
    /// Files it changed (from the tool calls the kernel admitted, plus what
    /// it reported).
    pub files_touched: Vec<String>,
    /// Questions it left open.
    pub open_questions: Vec<String>,
    /// Tool calls the kernel refused, as `tool: reason`.
    pub denied_tools: Vec<String>,
    /// Tool calls made.
    pub tool_calls: usize,
    /// Provider tokens used.
    pub tokens: u32,
    /// Question rounds with the orchestrator.
    pub question_rounds: u32,
    /// Attempts made (2 when the step was retried with a narrowed brief).
    pub attempts: u32,
    /// How the first attempt ended, when there was a retry.
    #[serde(default)]
    pub first_attempt: Option<String>,
    /// Set by a repair step that cannot fix the failing checks within the
    /// approved plan: the reason a new plan (and approval) is needed.
    #[serde(default)]
    pub needs_replan: Option<String>,
}

/// "This is what we found, this is what we are going to do."
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// The plan version the report describes.
    pub plan_version: u64,
    /// What research established.
    pub found: String,
    /// What will be done.
    pub proposal: String,
    /// The findings.
    pub findings: Vec<Finding>,
    /// The plan's steps.
    pub steps: Vec<PlanStep>,
    /// What will change.
    pub will_change: Vec<String>,
    /// What will not be done.
    pub will_not_do: Vec<String>,
    /// Open risks.
    pub open_risks: Vec<String>,
    /// Sub-agent runs that did not end well. Never hidden.
    pub problems: Vec<String>,
}

/// A request for the user's decision on a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    /// The plan version to approve.
    pub plan_version: u64,
    /// The plan digest the approval will be bound to.
    pub digest: String,
    /// The steps that change state.
    pub changing_steps: Vec<PlanStep>,
    /// The question put to the user.
    pub prompt: String,
}

/// What a piece of evidence refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// A tool call the verifier made in its own turn (validated against the
    /// turn's receipt).
    ToolCall,
    /// A file a check read through a gated read-only tool.
    File,
    /// A command a check ran.
    Command,
}

/// One validated piece of evidence behind a verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    /// What it refers to.
    pub kind: EvidenceKind,
    /// The tool call id, the path, or the command line.
    pub reference: String,
    /// `sha256:<hex>` of what was observed, when there is one.
    #[serde(default)]
    pub digest: Option<String>,
}

fn default_check_kind() -> CheckKind {
    CheckKind::StateAssertion
}

/// The outcome of one done-contract check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    /// The check's id.
    pub id: String,
    /// What must be true.
    pub description: String,
    /// The verdict. A manual check is never `Passed`.
    pub status: CheckStatus,
    /// What was observed, or why it could not be verified.
    pub evidence: String,
    /// The kind of check.
    #[serde(default = "default_check_kind")]
    pub kind: CheckKind,
    /// Whether the check is left to a person.
    #[serde(default)]
    pub manual: bool,
    /// Validated evidence references.
    #[serde(default)]
    pub refs: Vec<EvidenceRef>,
}

/// The overall verdict of a verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Every check that is not manual passed, and at least one did.
    Verified,
    /// At least one check failed.
    Failed,
    /// Nothing failed, but at least one non-manual check could not be
    /// verified.
    PartiallyVerified,
}

impl Verdict {
    /// The verdict that follows from `checks`.
    pub fn of(checks: &[CheckResult]) -> Self {
        if checks
            .iter()
            .any(|check| check.status == CheckStatus::Failed)
        {
            Verdict::Failed
        } else if checks
            .iter()
            .all(|check| check.manual || check.status == CheckStatus::Passed)
            && checks
                .iter()
                .any(|check| check.status == CheckStatus::Passed)
        {
            Verdict::Verified
        } else {
            Verdict::PartiallyVerified
        }
    }

    /// `verified`, `failed` or `partially_verified`.
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Verified => "verified",
            Verdict::Failed => "failed",
            Verdict::PartiallyVerified => "partially_verified",
        }
    }
}

/// Who verified, and where the signed record is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationSummary {
    /// The overall verdict.
    pub verdict: Verdict,
    /// Repair rounds that were run.
    pub repair_rounds: u32,
    /// The verifier agent of the last verification, when one was started.
    pub verifier: Option<AgentId>,
    /// The provider it ran on.
    pub verifier_provider: Option<String>,
    /// The model it ran on (from its turn receipt).
    pub verifier_model: Option<String>,
    /// Where the list of changed files came from (`receipts` or `findings`).
    pub files_source: String,
    /// Id of the signed verification record, when it could be signed.
    pub record_id: Option<String>,
    /// `sha256:<hex>` of the signed record.
    pub record_hash: Option<String>,
}

/// One step in the final report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepSummary {
    /// The step id.
    pub id: String,
    /// The title.
    pub title: String,
    /// Read-only or changing.
    pub kind: StepKind,
    /// How it ended.
    pub status: StepStatus,
    /// What its agent reported.
    pub summary: String,
}

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunResult {
    /// A direct answer.
    Answered,
    /// The plan was carried out.
    Completed,
    /// The plan was carried out with failed or skipped steps.
    CompletedWithFailures,
    /// The plan was carried out but verification found a failing check that
    /// the repair rounds did not fix.
    Failed,
    /// The user rejected the plan; nothing was changed.
    Rejected,
}

/// The final report of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalReport {
    /// The mode that was used.
    pub mode: Mode,
    /// Why that mode was chosen.
    pub mode_reason: String,
    /// How the run ended.
    pub result: RunResult,
    /// The answer (direct mode) or a summary of what was done.
    pub summary: String,
    /// The steps and how each ended.
    pub steps: Vec<StepSummary>,
    /// Done: checks an independent verification passed, with evidence.
    pub verified: Vec<CheckResult>,
    /// Checks that failed.
    #[serde(default)]
    pub failed: Vec<CheckResult>,
    /// Checks that could not be verified, each with the reason.
    pub not_verified: Vec<CheckResult>,
    /// Checks left to the user. Never passed automatically.
    #[serde(default)]
    pub manual_checks: Vec<CheckResult>,
    /// The verification, when the done-contract was checked.
    #[serde(default)]
    pub verification: Option<VerificationSummary>,
    /// What changed: files.
    pub files_touched: Vec<String>,
    /// Problems: failed sub-agents, refused tool calls, skipped steps.
    pub problems: Vec<String>,
}

/// A command from a surface to the orchestrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum OrchestratorCommand {
    /// Start a new request.
    Request {
        /// The request as typed.
        text: String,
        /// Force a mode for this request.
        #[serde(default)]
        mode: Option<Mode>,
    },
    /// Answer the pending batch of questions. Questions left out are treated
    /// as unanswered and the run proceeds on stated assumptions.
    Answer {
        /// `(question id, answer)` pairs.
        answers: Vec<(String, String)>,
    },
    /// Approve the plan in the pending approval request.
    Approve,
    /// Ask for changes: the plan is rewritten with this feedback and a new
    /// approval request is issued.
    RequestChanges {
        /// What to change.
        feedback: String,
    },
    /// Reject the plan. Nothing is changed.
    Reject,
    /// Continue a run that was interrupted (for example by a restart).
    Resume,
}

/// Something that happened during a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum OrchestratorEvent {
    /// Triage chose a mode.
    ModeChosen {
        /// The mode.
        mode: Mode,
        /// Why.
        reason: String,
    },
    /// The state machine moved.
    PhaseChanged {
        /// State left.
        from: Phase,
        /// State entered.
        to: Phase,
    },
    /// A session document was written.
    FileWritten {
        /// File name.
        file: String,
        /// New version.
        version: u64,
        /// Content digest.
        digest: String,
    },
    /// A batch of questions for the user.
    Questions {
        /// The questions.
        questions: Vec<UserQuestionItem>,
    },
    /// A sub-agent started.
    SubagentStarted {
        /// The step.
        step_id: String,
        /// The role.
        role: String,
        /// The agent.
        agent: AgentId,
        /// Whether it is read-only.
        read_only: bool,
    },
    /// A sub-agent asked its orchestrator a question.
    SubagentQuestion {
        /// The step.
        step_id: String,
        /// The question.
        question: String,
        /// The orchestrator's answer, or `None` when it was passed on to the
        /// user.
        answer: Option<String>,
    },
    /// A tool call that needed approval was decided by the attached surface.
    ToolApprovalDecided {
        /// The agent whose call it was.
        agent: AgentId,
        /// The step.
        step_id: String,
        /// The tool.
        tool: String,
        /// Whether the call was approved.
        approved: bool,
        /// Set when the approval came from the approved plan, which listed
        /// exactly this call: that plan's version. Nobody was asked.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        plan_version: Option<u64>,
    },
    /// A sub-agent finished.
    SubagentFinished {
        /// Its result.
        result: SubagentResult,
    },
    /// The kernel refused a tool call.
    ToolDenied {
        /// The agent.
        agent: AgentId,
        /// The tool.
        tool: String,
        /// Why.
        reason: String,
    },
    /// Findings and the proposal.
    Report {
        /// The report.
        report: Report,
    },
    /// The run is waiting for a decision on the plan.
    ApprovalRequested {
        /// The request.
        request: ApprovalRequest,
    },
    /// A model request hit a rate limit; the run waits and retries.
    Waiting {
        /// Why (the kernel's message).
        reason: String,
        /// When the request is retried (RFC 3339).
        until: String,
    },
    /// An independent verifier was started.
    VerifierStarted {
        /// The verifier agent.
        agent: AgentId,
        /// 0 for the first verification, then the repair round it follows.
        round: u32,
    },
    /// A verification ended.
    Verified {
        /// The verdict.
        verdict: Verdict,
        /// One result per check.
        checks: Vec<CheckResult>,
    },
    /// Failing checks were sent back for repair.
    RepairStarted {
        /// The repair round, starting at 1.
        round: u32,
        /// The failing checks.
        failing: Vec<CheckResult>,
    },
    /// A plan was approved (by the user or by configuration).
    PlanApproved {
        /// The plan version.
        plan_version: u64,
        /// True when configuration approved it.
        automatic: bool,
    },
    /// The run finished.
    Final {
        /// The final report.
        report: FinalReport,
    },
}

/// What a run is waiting for after a command has been handled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    /// The user must answer these questions ([`OrchestratorCommand::Answer`]).
    NeedsAnswers {
        /// The questions.
        questions: Vec<UserQuestionItem>,
    },
    /// The user must decide on the plan (approve, request changes, reject).
    NeedsApproval {
        /// The report the decision is about.
        report: Report,
        /// The approval request.
        request: ApprovalRequest,
    },
    /// The run is over.
    Finished {
        /// The final report.
        report: FinalReport,
    },
}

/// A sub-agent that is kept for follow-up questions or is waiting on the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildRecord {
    /// The plan step.
    pub step_id: String,
    /// The agent.
    pub agent: AgentId,
    /// The role.
    pub role: String,
    /// Whether it is read-only.
    pub read_only: bool,
    /// Question rounds so far.
    pub question_rounds: u32,
    /// Tokens used in finished turns.
    pub tokens: u32,
    /// Attempt number (1 or 2).
    pub attempt: u32,
    /// How the first attempt ended, on a retry.
    #[serde(default)]
    pub first_attempt: Option<String>,
}

/// The persisted state of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrchestratorState {
    /// Format version.
    pub version: u32,
    /// Current state.
    pub phase: Phase,
    /// The request being handled.
    #[serde(default)]
    pub request: String,
    /// The chosen mode.
    #[serde(default)]
    pub mode: Option<Mode>,
    /// Why it was chosen.
    #[serde(default)]
    pub mode_reason: String,
    /// The latest plan version.
    #[serde(default)]
    pub plan_version: u64,
    /// The questions the user is being asked.
    #[serde(default)]
    pub pending_questions: Vec<UserQuestionItem>,
    /// The state to return to once they are answered.
    #[serde(default)]
    pub resume_phase: Option<Phase>,
    /// Feedback to apply to the next plan.
    #[serde(default)]
    pub feedback: Option<String>,
    /// The latest report.
    #[serde(default)]
    pub report: Option<Report>,
    /// The pending approval request.
    #[serde(default)]
    pub approval_request: Option<ApprovalRequest>,
    /// The plan the user approved: `(version, digest)`.
    #[serde(default)]
    pub approved: Option<(u64, String)>,
    /// Sub-agent results so far, by step.
    #[serde(default)]
    pub results: Vec<SubagentResult>,
    /// Sub-agents kept alive.
    #[serde(default)]
    pub children: Vec<ChildRecord>,
    /// The final report, once the run is over.
    #[serde(default)]
    pub final_report: Option<FinalReport>,
    /// Repair rounds used for this request.
    #[serde(default)]
    pub repair_rounds: u32,
    /// Failing checks waiting to be repaired.
    #[serde(default)]
    pub pending_repair: Vec<CheckResult>,
    /// Whether any plan of this request was approved.
    #[serde(default)]
    pub ever_approved: bool,
    /// The latest verification.
    #[serde(default)]
    pub verification: Option<VerificationSummary>,
    /// Problems the verifier ran into (refused tool calls, an unsigned
    /// record).
    #[serde(default)]
    pub verifier_problems: Vec<String>,
    /// Files changed so far in this request, as observed from admitted tool
    /// calls and as reported by the agents.
    #[serde(default)]
    pub changed_files: Vec<String>,
    /// Agents that carried out steps of this request.
    #[serde(default)]
    pub worker_agents: Vec<AgentId>,
    /// The transitions taken, oldest first.
    #[serde(default)]
    pub history: Vec<Transition>,
}

impl Default for OrchestratorState {
    fn default() -> Self {
        Self {
            version: 1,
            phase: Phase::Idle,
            request: String::new(),
            mode: None,
            mode_reason: String::new(),
            plan_version: 0,
            pending_questions: Vec::new(),
            resume_phase: None,
            feedback: None,
            report: None,
            approval_request: None,
            approved: None,
            results: Vec::new(),
            children: Vec::new(),
            final_report: None,
            repair_rounds: 0,
            pending_repair: Vec::new(),
            ever_approved: false,
            verification: None,
            verifier_problems: Vec::new(),
            changed_files: Vec::new(),
            worker_agents: Vec::new(),
            history: Vec::new(),
        }
    }
}

impl OrchestratorState {
    /// Move to `next`, recording the transition. Refuses a transition the
    /// state machine does not allow.
    pub fn transition(&mut self, next: Phase) -> Result<(), InvalidTransition> {
        if !self.phase.can_transition_to(next) {
            return Err(InvalidTransition {
                from: self.phase,
                to: next,
            });
        }
        self.history.push(Transition {
            from: self.phase,
            to: next,
            at: crate::now(),
        });
        self.phase = next;
        Ok(())
    }
}
