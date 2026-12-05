//! The orchestrator: one request, driven through an explicit state machine.
//!
//! ```text
//! Idle ─▶ Triage ─▶ Understand ─▶ (AskUser) ─▶ DefineDone ─▶ Plan ─▶ Research
//!            │                                                 ▲        │
//!            └─▶ Final (direct answer)            request changes       ▼
//!                                                              │      Report
//!                              Final ◀─ reject ─ AwaitApproval ◀────────┤
//!                                                      │ approve        │ (no changing steps,
//!                                                      ▼                │  or auto-approve)
//!                                    Final ◀─ Verify ◀─ Execute ◀───────┘
//! ```
//!
//! State is saved in the session after every phase, so a run resumes after a
//! restart. The orchestrator never changes anything itself: every tool call
//! is made by an agent through the kernel, and until a plan is approved the
//! kernel admits read-only tools only.

use std::sync::Arc;

use serde::Deserialize;
use tokio::sync::mpsc::UnboundedSender;

use crate::config::{AutoApprove, HarnessConfig};
use crate::docs::{
    Brief, Check, CheckKind, CheckStatus, DecisionKind, DoneContract, Finding, Findings,
    OpenQuestion, Plan, PlanStep, PlannedCall, QuestionStatus, SessionDoc, SessionFile, StepKind,
    StepStatus,
};
use crate::port::{AgentId, KernelPort, PortError};
use crate::prompts;
use crate::state::{
    ApprovalRequest, CheckResult, EvidenceKind, FinalReport, InvalidTransition, Mode,
    OrchestratorCommand, OrchestratorEvent, OrchestratorState, Outcome, Phase, QuestionOrigin,
    Report, RunResult, StepSummary, SubagentStatus, UserQuestionItem, Verdict, VerificationSummary,
};
use crate::structured::PhaseReply;
use crate::subagent::{ChildRun, ChildTask, Shared, TurnContext};
use crate::triage;
use crate::verify::{IndependentVerifier, VerificationRun, Verifier, VerifyRequest};
use crate::wait::CancelHandle;
use crate::workspace::{SessionWorkspace, WorkspaceError};

/// An orchestrator failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OrchestratorError {
    /// The kernel refused or failed an operation.
    #[error("kernel: {0}")]
    Kernel(#[from] PortError),
    /// The session workspace failed.
    #[error(transparent)]
    Workspace(#[from] WorkspaceError),
    /// The command does not apply in the current state.
    #[error("{0}")]
    InvalidCommand(String),
    /// The state machine refused a transition.
    #[error(transparent)]
    Transition(#[from] InvalidTransition),
    /// The model's output could not be used, even after a repair.
    #[error("the model's {phase} output could not be used: {error}")]
    Model {
        /// The phase.
        phase: &'static str,
        /// What was wrong.
        error: String,
    },
}

const STATE_KEY: &str = "state.json";
/// Session entry (and mirrored file) holding the signed verification record.
pub const VERIFICATION_RECORD_FILE: &str = "verification-record.json";
const UNANSWERED: &str = "(the user gave no answer; proceed on your best assumption and state it)";

#[derive(Debug, Deserialize)]
struct TriageReply {
    mode: String,
    #[serde(default)]
    reason: String,
}

#[derive(Debug, Default, Deserialize)]
struct RawQuestion {
    #[serde(default)]
    id: String,
    #[serde(default)]
    question: String,
    #[serde(default)]
    changes_plan: bool,
    #[serde(default)]
    choices: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct UnderstandReply {
    #[serde(default)]
    what: String,
    #[serde(default)]
    how: String,
    #[serde(default)]
    r#where: String,
    #[serde(default)]
    which: String,
    #[serde(default)]
    assumptions: Vec<String>,
    #[serde(default)]
    open_questions: Vec<RawQuestion>,
}

#[derive(Debug, Default, Deserialize)]
struct Resolution {
    #[serde(default)]
    id: String,
    #[serde(default)]
    resolved: bool,
    #[serde(default)]
    answer: Option<String>,
    #[serde(default)]
    source: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct ResolveReply {
    #[serde(default)]
    resolutions: Vec<Resolution>,
}

#[derive(Debug, Deserialize)]
struct RawCheck {
    #[serde(default)]
    id: String,
    #[serde(default)]
    description: String,
    kind: CheckKind,
    #[serde(default)]
    verify: String,
    #[serde(default)]
    manual: bool,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default)]
    regex: bool,
}

#[derive(Debug, Deserialize)]
struct DoneReply {
    #[serde(default)]
    checks: Vec<RawCheck>,
}

#[derive(Debug, Default, Deserialize)]
struct RawStep {
    #[serde(default)]
    id: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    tools: Vec<String>,
    #[serde(default)]
    depends_on: Vec<String>,
    #[serde(default)]
    changing: bool,
    /// Exact calls needing approval that the step will make, listed for
    /// approval with the plan. Read leniently: an entry that is not a
    /// usable call is dropped, not an error.
    #[serde(default, alias = "approved_calls")]
    calls: Vec<serde_json::Value>,
}

#[derive(Debug, Default, Deserialize)]
struct PlanReply {
    #[serde(default)]
    summary: String,
    #[serde(default)]
    steps: Vec<RawStep>,
    #[serde(default)]
    will_change: Vec<String>,
    #[serde(default)]
    will_not_do: Vec<String>,
    #[serde(default)]
    risks: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct ReportReply {
    #[serde(default)]
    found: String,
    #[serde(default)]
    proposal: String,
    #[serde(default)]
    open_risks: Vec<String>,
}

/// Longest text a single field of a phase reply may hold. A longer one is
/// a reply that ran away, not an answer.
const MAX_FIELD_CHARS: usize = 4_000;

fn too_long(field: &str, text: &str) -> Result<(), String> {
    let length = text.chars().count();
    if length > MAX_FIELD_CHARS {
        return Err(format!(
            "`{field}` is {length} characters long; keep each field to what it asks for (at most {MAX_FIELD_CHARS} characters)"
        ));
    }
    Ok(())
}

fn blank(text: &Option<String>) -> bool {
    text.as_deref().is_none_or(|text| text.trim().is_empty())
}

impl PhaseReply for TriageReply {
    const NAME: &'static str = "triage";
    const SCHEMA: &'static str = r#"{
  "type": "object",
  "properties": {
    "mode": {"type": "string", "enum": ["direct", "light", "full"]},
    "reason": {"type": "string"}
  },
  "required": ["mode", "reason"],
  "additionalProperties": false
}"#;

    fn check(&self) -> Result<(), String> {
        self.mode
            .parse::<Mode>()
            .map(|_| ())
            .map_err(|_| "`mode` must be one of direct, light, full".to_string())
    }
}

impl PhaseReply for UnderstandReply {
    const NAME: &'static str = "understand";
    const SCHEMA: &'static str = r#"{
  "type": "object",
  "properties": {
    "what": {"type": "string"},
    "how": {"type": "string"},
    "where": {"type": "string"},
    "which": {"type": "string"},
    "assumptions": {"type": "array", "items": {"type": "string"}},
    "open_questions": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "id": {"type": "string"},
          "question": {"type": "string"},
          "changes_plan": {"type": "boolean"},
          "choices": {"type": "array", "items": {"type": "string"}}
        },
        "required": ["id", "question", "changes_plan", "choices"],
        "additionalProperties": false
      }
    }
  },
  "required": ["what", "how", "where", "which", "assumptions", "open_questions"],
  "additionalProperties": false
}"#;

    fn check(&self) -> Result<(), String> {
        if self.what.trim().is_empty() {
            return Err("`what` is empty: state the outcome that is wanted".into());
        }
        for (field, text) in [
            ("what", &self.what),
            ("how", &self.how),
            ("where", &self.r#where),
            ("which", &self.which),
        ] {
            too_long(field, text)?;
        }
        Ok(())
    }
}

impl PhaseReply for DoneReply {
    const NAME: &'static str = "define_done";
    const SCHEMA: &'static str = r#"{
  "type": "object",
  "properties": {
    "checks": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "properties": {
          "id": {"type": "string"},
          "kind": {
            "type": "string",
            "enum": ["command_succeeds", "tests_pass", "file_exists", "file_contains", "file_absent", "file_unchanged", "state_assertion"]
          },
          "description": {"type": "string"},
          "path": {"type": "string"},
          "pattern": {"type": "string"},
          "regex": {"type": "boolean"},
          "command": {"type": "string"},
          "args": {"type": "array", "items": {"type": "string"}},
          "verify": {"type": "string"},
          "manual": {"type": "boolean"}
        },
        "required": ["id", "kind", "description", "path", "pattern", "regex", "command", "args", "verify", "manual"],
        "additionalProperties": false
      }
    }
  },
  "required": ["checks"],
  "additionalProperties": false
}"#;

    fn check(&self) -> Result<(), String> {
        if self.checks.is_empty() {
            return Err("`checks` is empty: give at least one check".into());
        }
        for (index, check) in self.checks.iter().enumerate() {
            let name = if check.id.trim().is_empty() {
                format!("check {}", index + 1)
            } else {
                format!("check `{}`", check.id.trim())
            };
            if check.description.trim().is_empty() {
                return Err(format!("{name} has no `description`"));
            }
            too_long("description", &check.description)
                .map_err(|error| format!("{name}: {error}"))?;
            too_long("verify", &check.verify).map_err(|error| format!("{name}: {error}"))?;
            // A check left to a person needs nothing to run it with.
            if check.manual {
                continue;
            }
            let kind = serde_json::to_value(check.kind)
                .ok()
                .and_then(|value| value.as_str().map(str::to_string))
                .unwrap_or_default();
            let missing = match check.kind {
                CheckKind::CommandSucceeds | CheckKind::TestsPass => {
                    blank(&check.command).then_some("`command`")
                }
                CheckKind::FileExists | CheckKind::FileAbsent | CheckKind::FileUnchanged => {
                    blank(&check.path).then_some("`path`")
                }
                CheckKind::FileContains => match (blank(&check.path), blank(&check.pattern)) {
                    (true, true) => Some("`path` and `pattern`"),
                    (true, false) => Some("`path`"),
                    (false, true) => Some("`pattern`"),
                    (false, false) => None,
                },
                CheckKind::StateAssertion => None,
            };
            if let Some(missing) = missing {
                return Err(format!(
                    "{name} is a `{kind}` check but has no {missing}; a `{kind}` check needs it (or set `manual` to true if only a person can judge it)"
                ));
            }
            if check.kind == CheckKind::FileContains && check.regex {
                if let Some(error) = check
                    .pattern
                    .as_deref()
                    .and_then(|pattern| regex::Regex::new(pattern).err())
                {
                    return Err(format!(
                        "{name} sets `regex` to true but its `pattern` is not a valid regular expression: {error}"
                    ));
                }
            }
        }
        Ok(())
    }

    /// A check that still lacks what its kind needs is not lost: it is
    /// listed as a manual check for the user, never passed automatically.
    /// That needs at least one described check to be there.
    fn usable_degraded(&self) -> bool {
        self.checks
            .iter()
            .any(|check| !check.description.trim().is_empty())
            && self.checks.iter().all(|check| {
                check.description.chars().count() <= MAX_FIELD_CHARS
                    && check.verify.chars().count() <= MAX_FIELD_CHARS
            })
    }
}

impl PhaseReply for PlanReply {
    const NAME: &'static str = "plan";
    const SCHEMA: &'static str = r#"{
  "type": "object",
  "properties": {
    "summary": {"type": "string"},
    "steps": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "properties": {
          "id": {"type": "string"},
          "title": {"type": "string"},
          "detail": {"type": "string"},
          "role": {"type": "string"},
          "tools": {"type": "array", "items": {"type": "string"}},
          "depends_on": {"type": "array", "items": {"type": "string"}},
          "changing": {"type": "boolean"},
          "calls": {
            "type": "array",
            "items": {
              "type": "object",
              "properties": {
                "tool": {"type": "string"},
                "arguments": {"type": "string", "description": "the exact arguments as one JSON object, written as JSON text"},
                "uses": {"type": "integer"}
              },
              "required": ["tool", "arguments", "uses"],
              "additionalProperties": false
            }
          }
        },
        "required": ["id", "title", "detail", "role", "tools", "depends_on", "changing", "calls"],
        "additionalProperties": false
      }
    },
    "will_change": {"type": "array", "items": {"type": "string"}},
    "will_not_do": {"type": "array", "items": {"type": "string"}},
    "risks": {"type": "array", "items": {"type": "string"}}
  },
  "required": ["summary", "steps", "will_change", "will_not_do", "risks"],
  "additionalProperties": false
}"#;

    fn check(&self) -> Result<(), String> {
        if !self
            .steps
            .iter()
            .any(|step| !step.title.trim().is_empty() || !step.detail.trim().is_empty())
        {
            return Err(
                "the plan has no steps: `steps` must list at least one step with a title and what to do"
                    .into(),
            );
        }
        too_long("summary", &self.summary)?;
        for step in &self.steps {
            too_long("detail", &step.detail)?;
        }
        Ok(())
    }
}

impl PhaseReply for ReportReply {
    const NAME: &'static str = "report";
    const SCHEMA: &'static str = r#"{
  "type": "object",
  "properties": {
    "found": {"type": "string"},
    "proposal": {"type": "string"},
    "open_risks": {"type": "array", "items": {"type": "string"}}
  },
  "required": ["found", "proposal", "open_risks"],
  "additionalProperties": false
}"#;

    fn check(&self) -> Result<(), String> {
        if self.proposal.trim().is_empty() {
            return Err("`proposal` is empty: say what will be done".into());
        }
        too_long("found", &self.found)?;
        too_long("proposal", &self.proposal)
    }
}

/// Most calls one step may list for approval with the plan.
const MAX_PLANNED_CALLS: usize = 10;
/// Most uses one listed call may carry.
const MAX_PLANNED_USES: u32 = 10;

/// The calls a step listed that a plan approval can answer: a known tool the
/// step is offered whose declaration needs a user's approval, with a JSON
/// object of arguments (given as an object or as JSON text). Anything else is
/// dropped; the call would then be asked for as usual.
fn planned_calls(
    raw: Vec<serde_json::Value>,
    tools: &[String],
    policy: impl Fn(&str) -> Option<kernel::tools::ApprovalPolicy>,
) -> Vec<PlannedCall> {
    let mut calls: Vec<PlannedCall> = Vec::new();
    for entry in raw {
        let Some(tool) = entry
            .get("tool")
            .and_then(|tool| tool.as_str())
            .map(str::trim)
            .filter(|tool| !tool.is_empty())
        else {
            continue;
        };
        if !tools.iter().any(|offered| offered == tool)
            || policy(tool) != Some(kernel::tools::ApprovalPolicy::User)
        {
            continue;
        }
        let arguments = match entry.get("arguments") {
            Some(serde_json::Value::String(text)) => {
                match serde_json::from_str::<serde_json::Value>(text) {
                    Ok(value) => value,
                    Err(_) => continue,
                }
            }
            Some(value) => value.clone(),
            None => continue,
        };
        if !arguments.is_object() {
            continue;
        }
        let uses = entry
            .get("uses")
            .and_then(|uses| uses.as_u64())
            .map(|uses| u32::try_from(uses).unwrap_or(MAX_PLANNED_USES))
            .unwrap_or(1)
            .clamp(1, MAX_PLANNED_USES);
        let call = PlannedCall {
            tool: tool.to_string(),
            arguments: crate::docs::canonical_arguments(&arguments),
            uses,
        };
        if let Some(existing) = calls
            .iter_mut()
            .find(|existing| existing.matches(&call.tool, &call.arguments))
        {
            existing.uses = existing.uses.saturating_add(uses).min(MAX_PLANNED_USES);
            continue;
        }
        if calls.len() < MAX_PLANNED_CALLS {
            calls.push(call);
        }
    }
    calls
}

fn clean(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

/// The main agent as an orchestrator.
pub struct Orchestrator {
    shared: Arc<Shared>,
    verifier: Arc<dyn Verifier>,
    state: OrchestratorState,
}

impl Orchestrator {
    /// Attach an orchestrator to `agent`. The agent is placed in research
    /// mode at once: from here on the kernel admits only read-only tools
    /// until a plan is approved. A run saved in the agent's session is
    /// restored.
    pub async fn attach(
        port: Arc<dyn KernelPort>,
        agent: AgentId,
        config: HarnessConfig,
        events: Option<UnboundedSender<OrchestratorEvent>>,
    ) -> Result<Self, OrchestratorError> {
        let conversation = port.conversation_id(agent).await?;
        port.enter_research(agent, &conversation)?;
        port.supervise(agent, true);
        // The agent now plans and reports; it is told so instead of being
        // left with a general assistant's prompt.
        port.set_system_prompt(agent, prompts::SYSTEM).await?;
        let workspace = SessionWorkspace::open(port.clone(), agent, conversation);
        let state = match port.kv_get(agent, &workspace.key(STATE_KEY))? {
            Some(text) => serde_json::from_str(&text).unwrap_or_default(),
            None => OrchestratorState::default(),
        };
        let mut orchestrator = Self {
            shared: Arc::new(Shared::new(port, agent, config, workspace, events)),
            verifier: Arc::new(IndependentVerifier),
            state,
        };
        orchestrator.restore()?;
        Ok(orchestrator)
    }

    /// Attach (or, with `None`, detach) whoever decides tool calls that
    /// need approval. While one is attached, such a call by the main agent
    /// or one of its sub-agents pauses and is put to it; the answer becomes
    /// the kernel's exact, single-use approval of that call. With none
    /// attached the kernel refuses those calls, as in a headless run.
    pub fn set_tool_approver(&self, approver: Option<Arc<dyn crate::ToolApprover>>) {
        self.shared
            .port
            .set_tool_approvals(self.shared.agent, approver.is_some());
        self.shared.set_approver(approver);
    }

    /// Replace the done-contract verifier.
    pub fn with_verifier(mut self, verifier: Arc<dyn Verifier>) -> Self {
        self.verifier = verifier;
        self
    }

    /// A handle that cancels a rate-limit wait in progress. The request that
    /// was waiting fails, the run stops where it is, and `Resume` continues
    /// it. Each new command clears a pending cancellation.
    pub fn cancel_handle(&self) -> CancelHandle {
        self.shared.waiter.cancel_handle()
    }

    /// The session workspace.
    pub fn workspace(&self) -> &SessionWorkspace {
        &self.shared.workspace
    }

    /// The current state.
    pub fn state(&self) -> &OrchestratorState {
        &self.state
    }

    /// The current phase.
    pub fn phase(&self) -> Phase {
        self.state.phase
    }

    /// What the run is waiting for, if it is waiting or finished.
    pub fn pending(&self) -> Option<Outcome> {
        match self.state.phase {
            Phase::AskUser => Some(Outcome::NeedsAnswers {
                questions: self.state.pending_questions.clone(),
            }),
            Phase::AwaitApproval => Some(Outcome::NeedsApproval {
                report: self.state.report.clone()?,
                request: self.state.approval_request.clone()?,
            }),
            Phase::Final => Some(Outcome::Finished {
                report: self.state.final_report.clone()?,
            }),
            _ => None,
        }
    }

    /// After a restart: tell the kernel the current plan again (the gate's
    /// record is in memory) and drop what cannot be continued. A plan
    /// approval never survives a restart; a run that was executing asks for
    /// approval again.
    fn restore(&mut self) -> Result<(), OrchestratorError> {
        if let Some(plan) = self.shared.workspace.read::<Plan>()? {
            self.shared.port.record_plan(
                self.shared.agent,
                self.shared.workspace.conversation(),
                plan.plan_version,
                &plan.approval_digest(),
            )?;
        }
        Ok(())
    }

    fn save(&self) -> Result<(), OrchestratorError> {
        let text = serde_json::to_string(&self.state).map_err(|error| {
            OrchestratorError::InvalidCommand(format!("state cannot be saved: {error}"))
        })?;
        self.shared.port.kv_put(
            self.shared.agent,
            &self.shared.workspace.key(STATE_KEY),
            &text,
        )?;
        Ok(())
    }

    async fn go(&mut self, next: Phase) -> Result<(), OrchestratorError> {
        let from = self.state.phase;
        self.state.transition(next)?;
        self.shared
            .emit(OrchestratorEvent::PhaseChanged { from, to: next });
        // A direct answer leaves no session documents behind, so nothing is
        // logged until triage has chosen a planned mode.
        if self.state.mode.is_some_and(|mode| mode != Mode::Direct) && next != Phase::Triage {
            let _ = self
                .shared
                .workspace
                .log("phase", &format!("{from:?} -> {next:?}"))
                .await;
        }
        self.save()
    }

    async fn write<T: SessionDoc>(&self, doc: &T) -> Result<(), OrchestratorError> {
        let before = self.shared.workspace.version(T::FILE)?;
        let version = self.shared.workspace.write(doc).await?;
        if before.as_ref() != Some(&version) {
            self.shared.emit(OrchestratorEvent::FileWritten {
                file: T::FILE.file_name().to_string(),
                version: version.version,
                digest: version.digest,
            });
        }
        Ok(())
    }

    /// Handle one command and run until the next point where the user is
    /// needed or the run is over.
    pub async fn handle(
        &mut self,
        command: OrchestratorCommand,
    ) -> Result<Outcome, OrchestratorError> {
        let wrong = |expected: &str, phase: Phase| {
            OrchestratorError::InvalidCommand(format!(
                "{expected} does not apply while the run is in {phase:?}"
            ))
        };
        self.shared.waiter.cancel_handle().reset();
        match command {
            OrchestratorCommand::Request { text, mode } => {
                if !matches!(self.state.phase, Phase::Idle | Phase::Final) {
                    return Err(wrong("a new request", self.state.phase));
                }
                if text.trim().is_empty() {
                    return Err(OrchestratorError::InvalidCommand(
                        "the request is empty".into(),
                    ));
                }
                self.retire_children().await;
                let history = std::mem::take(&mut self.state.history);
                let phase = self.state.phase;
                // Plan versions keep counting within a conversation, so a
                // version names one plan only.
                let plan_version = self.state.plan_version;
                self.state = OrchestratorState {
                    phase,
                    history,
                    request: text,
                    mode,
                    plan_version,
                    ..OrchestratorState::default()
                };
                self.shared.set_plan_calls(None);
                self.shared.port.revoke_approval(self.shared.agent);
                self.go(Phase::Triage).await?;
            }
            OrchestratorCommand::Answer { answers } => {
                if self.state.phase != Phase::AskUser {
                    return Err(wrong("an answer", self.state.phase));
                }
                self.apply_answers(answers).await?;
            }
            OrchestratorCommand::Approve => {
                if self.state.phase != Phase::AwaitApproval {
                    return Err(wrong("an approval", self.state.phase));
                }
                self.approve(false).await?;
                self.go(Phase::Execute).await?;
            }
            OrchestratorCommand::RequestChanges { feedback } => {
                if self.state.phase != Phase::AwaitApproval {
                    return Err(wrong("a change request", self.state.phase));
                }
                if feedback.trim().is_empty() {
                    return Err(OrchestratorError::InvalidCommand(
                        "say what should change".into(),
                    ));
                }
                self.shared
                    .workspace
                    .decide(
                        DecisionKind::ChangeRequest,
                        &format!("plan version {}", self.state.plan_version),
                        &feedback,
                    )
                    .await?;
                self.state.feedback = Some(feedback);
                self.state.approval_request = None;
                self.state.approved = None;
                self.shared.set_plan_calls(None);
                self.shared.port.revoke_approval(self.shared.agent);
                // What the user asked for may change what "done" means (a
                // different name, a file left alone), so the contract is
                // written again before the plan: otherwise the verifier
                // would hold the new plan to the old contract.
                self.go(Phase::DefineDone).await?;
            }
            OrchestratorCommand::Reject => {
                if self.state.phase != Phase::AwaitApproval {
                    return Err(wrong("a rejection", self.state.phase));
                }
                self.shared
                    .workspace
                    .decide(
                        DecisionKind::Rejection,
                        &format!("plan version {}", self.state.plan_version),
                        "rejected; nothing was changed",
                    )
                    .await?;
                self.shared.set_plan_calls(None);
                self.shared.port.revoke_approval(self.shared.agent);
                if let Some(mut plan) = self.shared.workspace.read::<Plan>()? {
                    for step in &mut plan.steps {
                        if step.status == StepStatus::Pending {
                            step.status = StepStatus::Skipped;
                        }
                    }
                    self.write(&plan).await?;
                }
                self.finish(RunResult::Rejected, Vec::new()).await?;
            }
            OrchestratorCommand::Resume => {
                if let Some(pending) = self.pending() {
                    return Ok(pending);
                }
                if self.state.phase == Phase::Idle {
                    return Err(wrong("resume", self.state.phase));
                }
                // Steps that were running when the process stopped start over.
                if let Some(mut plan) = self.shared.workspace.read::<Plan>()? {
                    let waiting: Vec<&str> = self
                        .state
                        .children
                        .iter()
                        .map(|child| child.step_id.as_str())
                        .collect();
                    let mut changed = false;
                    for step in &mut plan.steps {
                        if step.status == StepStatus::Running
                            && !waiting.contains(&step.id.as_str())
                        {
                            step.status = StepStatus::Pending;
                            changed = true;
                        }
                    }
                    if changed {
                        self.write(&plan).await?;
                    }
                }
            }
        }
        self.run().await
    }

    /// Start a new request (triage decides the mode unless configuration
    /// forces one).
    pub async fn handle_request(&mut self, text: &str) -> Result<Outcome, OrchestratorError> {
        self.handle(OrchestratorCommand::Request {
            text: text.to_string(),
            mode: None,
        })
        .await
    }

    async fn run(&mut self) -> Result<Outcome, OrchestratorError> {
        loop {
            match self.state.phase {
                Phase::Idle => {
                    return Err(OrchestratorError::InvalidCommand(
                        "no request in progress".into(),
                    ))
                }
                Phase::Triage => self.triage().await?,
                Phase::Understand => self.understand().await?,
                Phase::DefineDone => self.define_done().await?,
                Phase::Plan => self.plan().await?,
                Phase::Research => self.steps(false).await?,
                Phase::Report => self.report().await?,
                Phase::Execute => self.steps(true).await?,
                Phase::Verify => self.verify().await?,
                Phase::AskUser | Phase::AwaitApproval | Phase::Final => {
                    self.save()?;
                    if let Some(Outcome::NeedsAnswers { questions }) = self.pending() {
                        self.shared.emit(OrchestratorEvent::Questions { questions });
                    }
                    return self.pending().ok_or_else(|| {
                        OrchestratorError::InvalidCommand(
                            "the saved run is incomplete and cannot be continued".into(),
                        )
                    });
                }
            }
        }
    }

    // ─── Triage ──────────────────────────────────────────────────────────────

    /// Ask for the triage reply: of the auxiliary model when one is
    /// configured (a fresh tool-less agent, retired afterwards), otherwise,
    /// or when it cannot be started, of the main agent.
    async fn ask_triage(
        &self,
        prompt: &str,
    ) -> Result<Result<TriageReply, crate::structured::StructuredError>, PortError> {
        if let Some(provider) = self.shared.config.auxiliary_provider.as_deref() {
            match self
                .shared
                .port
                .spawn_auxiliary(self.shared.agent, provider)
                .await
            {
                Ok(auxiliary) => {
                    tracing::info!(provider, "triage runs on the auxiliary model");
                    let reply = self
                        .shared
                        .ask_plain_on::<TriageReply>(auxiliary, prompt)
                        .await;
                    self.shared.port.retire(auxiliary).await;
                    match reply {
                        Ok(reply) => return Ok(reply),
                        Err(error) => tracing::warn!(
                            %error,
                            "the auxiliary model could not triage; the main agent does"
                        ),
                    }
                }
                Err(error) => tracing::warn!(
                    %error,
                    "the auxiliary model is unavailable; the main agent triages"
                ),
            }
        }
        self.shared.ask_main_plain::<TriageReply>(prompt).await
    }

    async fn triage(&mut self) -> Result<(), OrchestratorError> {
        let request = self.state.request.clone();
        let forced = self.state.mode.or(self.shared.config.force_mode);
        let (mode, reason) = match forced {
            Some(mode) => (
                mode,
                "the mode was set by the user or configuration".to_string(),
            ),
            None => {
                let (fallback, fallback_reason) = triage::heuristic_mode(&request);
                let prompt = prompts::fill(prompts::TRIAGE, &[("request", &request)]);
                let reply = self.ask_triage(&prompt).await?;
                match reply
                    .ok()
                    .and_then(|reply| Some((reply.mode.parse::<Mode>().ok()?, reply.reason)))
                {
                    // A request that asks for a change is never answered
                    // directly, whatever the model said.
                    Some((Mode::Direct, _)) if triage::asks_for_change(&request) => (
                        Mode::Light,
                        "the request asks for a change, so it is planned rather than answered directly"
                            .to_string(),
                    ),
                    Some((mode, reason)) if !reason.trim().is_empty() => (mode, reason),
                    Some((mode, _)) => (mode, "chosen by triage".to_string()),
                    None => (
                        fallback,
                        format!("{fallback_reason} (triage output was unreadable; heuristics used)"),
                    ),
                }
            }
        };
        self.state.mode = Some(mode);
        self.state.mode_reason = reason.clone();
        self.shared.emit(OrchestratorEvent::ModeChosen {
            mode,
            reason: reason.clone(),
        });
        if mode == Mode::Direct {
            // A direct answer writes no session documents.
            let (outcome, _) = self.shared.main_turn(&request, "direct").await?;
            let report = FinalReport {
                mode,
                mode_reason: reason,
                result: RunResult::Answered,
                summary: outcome.content,
                steps: Vec::new(),
                verified: Vec::new(),
                failed: Vec::new(),
                not_verified: Vec::new(),
                manual_checks: Vec::new(),
                verification: None,
                files_touched: Vec::new(),
                problems: Vec::new(),
            };
            self.state.final_report = Some(report.clone());
            self.shared.emit(OrchestratorEvent::Final { report });
            let from = self.state.phase;
            self.state.transition(Phase::Final)?;
            self.shared.emit(OrchestratorEvent::PhaseChanged {
                from,
                to: Phase::Final,
            });
            return self.save();
        }
        // Findings belong to one request; decisions and the log are the
        // conversation's history and are kept.
        if self
            .shared
            .workspace
            .read::<Findings>()?
            .is_some_and(|findings| !findings.items.is_empty())
        {
            self.write(&Findings::default()).await?;
        }
        self.shared
            .workspace
            .decide(DecisionKind::Mode, &mode.to_string(), &reason)
            .await?;
        self.go(Phase::Understand).await
    }

    // ─── Understand ──────────────────────────────────────────────────────────

    async fn understand(&mut self) -> Result<(), OrchestratorError> {
        let prompt = prompts::fill(
            prompts::UNDERSTAND,
            &[("request", &self.state.request), ("feedback", "")],
        );
        let reply = self
            .shared
            .ask_main_plain::<UnderstandReply>(&prompt)
            .await?
            .map_err(|error| OrchestratorError::Model {
                phase: "understand",
                error: error.to_string(),
            })?;
        let mut questions: Vec<OpenQuestion> = Vec::new();
        for (index, raw) in reply.open_questions.into_iter().enumerate() {
            if raw.question.trim().is_empty() {
                continue;
            }
            let mut id = raw.id.trim().to_string();
            if id.is_empty() || questions.iter().any(|question| question.id == id) {
                id = format!("q{}", index + 1);
            }
            questions.push(OpenQuestion {
                id,
                question: raw.question.trim().to_string(),
                changes_plan: raw.changes_plan,
                choices: clean(raw.choices),
                status: QuestionStatus::Open,
                answer: None,
                source: None,
            });
        }
        let mut brief = Brief {
            request: self.state.request.clone(),
            what: reply.what,
            how: reply.how,
            r#where: reply.r#where,
            which: reply.which,
            assumptions: clean(reply.assumptions),
            open_questions: questions,
        };
        self.write(&brief).await?;

        // Files and memory first: only what they cannot settle may go to the
        // user.
        if !brief.open_questions.is_empty() {
            let listing: String = brief
                .open_questions
                .iter()
                .map(|question| format!("- {}: {}\n", question.id, question.question))
                .collect();
            let prompt = prompts::fill(prompts::RESOLVE, &[("questions", &listing)]);
            if let Ok(resolved) = self.shared.ask_main::<ResolveReply>(&prompt).await? {
                for resolution in resolved.resolutions {
                    let answer = resolution.answer.unwrap_or_default();
                    if !resolution.resolved || answer.trim().is_empty() {
                        continue;
                    }
                    if let Some(question) = brief
                        .open_questions
                        .iter_mut()
                        .find(|question| question.id == resolution.id)
                    {
                        question.status = QuestionStatus::Resolved;
                        question.answer = Some(answer);
                        question.source = resolution.source.filter(|s| !s.trim().is_empty());
                    }
                }
            }
        }

        // What is left: one batch for the user, limited to the questions whose
        // answer changes the plan. The rest become stated assumptions.
        let mut batch = Vec::new();
        for question in &mut brief.open_questions {
            if question.status != QuestionStatus::Open {
                continue;
            }
            if question.changes_plan {
                batch.push(UserQuestionItem {
                    id: question.id.clone(),
                    question: question.question.clone(),
                    choices: question.choices.clone(),
                    origin: QuestionOrigin::Brief {
                        question_id: question.id.clone(),
                    },
                });
            } else {
                question.status = QuestionStatus::Assumed;
                question.answer =
                    Some("not asked: the answer does not change the plan".to_string());
                brief.assumptions.push(format!(
                    "Left open (does not change the plan): {}",
                    question.question
                ));
            }
        }
        self.write(&brief).await?;
        if batch.is_empty() {
            return self.go(Phase::DefineDone).await;
        }
        self.state.pending_questions = batch;
        self.state.resume_phase = Some(Phase::DefineDone);
        self.go(Phase::AskUser).await
    }

    async fn apply_answers(
        &mut self,
        answers: Vec<(String, String)>,
    ) -> Result<(), OrchestratorError> {
        let questions = std::mem::take(&mut self.state.pending_questions);
        let resume = self.state.resume_phase.take().unwrap_or(Phase::DefineDone);
        let mut brief = self.shared.workspace.read::<Brief>()?;
        let mut child_runs = Vec::new();
        for item in questions {
            let answer = answers
                .iter()
                .find(|(id, _)| *id == item.id)
                .map(|(_, answer)| answer.trim())
                .filter(|answer| !answer.is_empty());
            match answer {
                Some(answer) => {
                    self.shared
                        .workspace
                        .decide(DecisionKind::UserAnswer, &item.question, answer)
                        .await?
                }
                None => {
                    self.shared
                        .workspace
                        .decide(
                            DecisionKind::Assumption,
                            &item.question,
                            "unanswered; proceeding on the most reasonable reading",
                        )
                        .await?
                }
            }
            match &item.origin {
                QuestionOrigin::Brief { question_id } => {
                    let Some(brief) = brief.as_mut() else {
                        continue;
                    };
                    let Some(question) = brief
                        .open_questions
                        .iter_mut()
                        .find(|question| question.id == *question_id)
                    else {
                        continue;
                    };
                    match answer {
                        Some(answer) => {
                            question.status = QuestionStatus::Answered;
                            question.answer = Some(answer.to_string());
                            question.source = Some("user".into());
                        }
                        None => {
                            question.status = QuestionStatus::Assumed;
                            question.answer = Some("unanswered by the user".into());
                            brief.assumptions.push(format!(
                                "Unanswered, proceeding on the most reasonable reading: {}",
                                question.question
                            ));
                        }
                    }
                }
                QuestionOrigin::Child {
                    step_id,
                    agent,
                    request_id,
                } => {
                    let position = self
                        .state
                        .children
                        .iter()
                        .position(|child| child.agent == *agent);
                    if let Some(position) = position {
                        let record = self.state.children.remove(position);
                        let run = self
                            .shared
                            .resume_child(record, request_id, answer.unwrap_or(UNANSWERED))
                            .await;
                        child_runs.push((step_id.clone(), run));
                    }
                }
            }
        }
        if let Some(brief) = &brief {
            self.write(brief).await?;
        }
        self.go(resume).await?;
        for (step_id, run) in child_runs {
            let step = self
                .shared
                .workspace
                .read::<Plan>()?
                .and_then(|plan| plan.step(&step_id).cloned());
            let run = match &step {
                Some(step) => {
                    self.shared
                        .settle(step, run, resume == Phase::Execute)
                        .await
                }
                None => run,
            };
            self.absorb(&step_id, run).await?;
        }
        if !self.state.pending_questions.is_empty() {
            self.state.resume_phase = Some(resume);
            self.go(Phase::AskUser).await?;
        }
        Ok(())
    }

    // ─── Define done ─────────────────────────────────────────────────────────

    async fn define_done(&mut self) -> Result<(), OrchestratorError> {
        let brief = self
            .shared
            .workspace
            .read::<Brief>()?
            .map(|brief| brief.body())
            .unwrap_or_default();
        // After a change request the contract is revised, not started over.
        let feedback = match (
            &self.state.feedback,
            self.shared.workspace.read::<DoneContract>()?,
        ) {
            (Some(feedback), Some(previous)) => format!(
                "\nThe user asked for these changes to the plan. Revise the checks so that they describe the result the user now wants; keep the checks the changes do not affect, with their ids:\n{feedback}\n\nThe checks so far:\n{}\n",
                previous.body()
            ),
            _ => String::new(),
        };
        let prompt = prompts::fill(
            prompts::DEFINE_DONE,
            &[("brief", &brief), ("feedback", &feedback)],
        );
        let reply = self
            .shared
            .ask_main_plain::<DoneReply>(&prompt)
            .await?
            .map_err(|error| OrchestratorError::Model {
                phase: "define-done",
                error: error.to_string(),
            })?;
        let mut checks: Vec<Check> = Vec::new();
        for (index, raw) in reply.checks.into_iter().enumerate() {
            if raw.description.trim().is_empty() {
                continue;
            }
            let mut id = raw.id.trim().to_string();
            if id.is_empty() || checks.iter().any(|check| check.id == id) {
                id = format!("c{}", index + 1);
            }
            let mut check = Check {
                id,
                description: raw.description.trim().to_string(),
                kind: raw.kind,
                verify: raw.verify.trim().to_string(),
                manual: raw.manual,
                command: raw.command.filter(|text| !text.trim().is_empty()),
                args: raw.args,
                path: raw.path.filter(|text| !text.trim().is_empty()),
                pattern: raw.pattern.filter(|text| !text.is_empty()),
                regex: raw.regex,
                baseline: None,
                status: CheckStatus::Pending,
                evidence: None,
            };
            // A statement is judged by the verifier agent unless it is left
            // to a person. Any other check that does not say what to run is
            // manual, explicitly.
            if !check.is_runnable() && check.kind != CheckKind::StateAssertion {
                check.manual = true;
            }
            checks.push(check);
        }
        self.record_baselines(&mut checks).await?;
        self.write(&DoneContract { checks }).await?;
        self.go(Phase::Plan).await
    }

    /// Record what each `file_unchanged` check compares against: the file
    /// as it is now, before any step has run. A revised contract keeps the
    /// baseline an earlier version recorded for the same path, so a revision
    /// after work started cannot move it. A file that cannot be read leaves
    /// the check without a baseline, and the verifier then reports it as not
    /// verified.
    async fn record_baselines(&self, checks: &mut [Check]) -> Result<(), OrchestratorError> {
        let previous = self.shared.workspace.read::<DoneContract>()?;
        for check in checks
            .iter_mut()
            .filter(|check| check.kind == CheckKind::FileUnchanged)
        {
            let Some(path) = check.path.clone() else {
                continue;
            };
            let kept = previous.as_ref().and_then(|previous| {
                previous
                    .checks
                    .iter()
                    .find(|earlier| {
                        earlier.kind == CheckKind::FileUnchanged
                            && earlier.path.as_deref() == Some(path.as_str())
                    })
                    .and_then(|earlier| earlier.baseline.clone())
            });
            check.baseline = match kept {
                Some(baseline) => Some(baseline),
                None => crate::verify::file_fingerprint(
                    self.shared.port.as_ref(),
                    self.shared.agent,
                    &path,
                )
                .await
                .ok(),
            };
        }
        Ok(())
    }

    // ─── Plan ────────────────────────────────────────────────────────────────

    async fn plan(&mut self) -> Result<(), OrchestratorError> {
        let workspace = &self.shared.workspace;
        let brief = workspace
            .read::<Brief>()?
            .map(|brief| brief.body())
            .unwrap_or_default();
        let done = workspace
            .read::<DoneContract>()?
            .map(|done| done.body())
            .unwrap_or_default();
        let previous = workspace.read::<Plan>()?;
        let feedback = match (&self.state.feedback, &previous) {
            (Some(feedback), Some(previous)) => format!(
                "\nThese changes are needed to plan version {}:\n{feedback}\n\nThat plan was:\n{}\n",
                previous.plan_version,
                previous.body()
            ),
            _ => String::new(),
        };
        // Only what an agent in this session is actually offered: a tool
        // that is registered but has nothing behind it (no browser driver,
        // say) is not something a step can be planned around.
        let plannable = self.shared.refresh_offered_tools().await;
        let tools: String = plannable
            .iter()
            .map(|name| {
                if self.shared.port.tool_is_read_only(name) == Some(true) {
                    format!("- {name} (read-only)\n")
                } else if self.shared.port.tool_approval_policy(name)
                    == Some(kernel::tools::ApprovalPolicy::User)
                {
                    format!("- {name} (each call needs approval)\n")
                } else {
                    format!("- {name}\n")
                }
            })
            .collect();
        let prompt = prompts::fill(
            prompts::PLAN,
            &[
                ("tools", &tools),
                ("brief", &brief),
                ("done", &done),
                ("feedback", &feedback),
            ],
        );
        let reply = self
            .shared
            .ask_main_plain::<PlanReply>(&prompt)
            .await?
            .map_err(|error| OrchestratorError::Model {
                phase: "plan",
                error: error.to_string(),
            })?;
        let mut steps: Vec<PlanStep> = Vec::new();
        for (index, raw) in reply.steps.into_iter().enumerate() {
            if raw.title.trim().is_empty() && raw.detail.trim().is_empty() {
                continue;
            }
            let mut id = raw.id.trim().to_string();
            if id.is_empty() || steps.iter().any(|step| step.id == id) {
                id = format!("s{}", index + 1);
            }
            // The tools the model named, before any are dropped: an unknown
            // name still makes the step a changing one.
            let named = clean(raw.tools);
            // A step is read-only only if the model says so *and* every tool
            // it names is classified read-only by the registry. Either way the
            // kernel decides at execution time.
            let changing = raw.changing
                || named
                    .iter()
                    .any(|tool| self.shared.port.tool_is_read_only(tool) != Some(true));
            // The step is offered only what it can use: a name that is not
            // on the list the plan was given would leave it with nothing.
            let tools: Vec<String> = named
                .into_iter()
                .filter(|tool| plannable.contains(tool))
                .collect();
            // Calls listed for approval with the plan: only a changing step
            // waits for that approval, so only a changing step lists any.
            let approved_calls = if changing {
                planned_calls(raw.calls, &tools, |tool| {
                    self.shared.port.tool_approval_policy(tool)
                })
            } else {
                Vec::new()
            };
            // Only earlier steps can be depended on, which rules out cycles.
            let depends_on = clean(raw.depends_on)
                .into_iter()
                .filter(|dependency| steps.iter().any(|step| step.id == *dependency))
                .collect();
            steps.push(PlanStep {
                id,
                title: raw.title.trim().to_string(),
                detail: raw.detail.trim().to_string(),
                kind: if changing {
                    StepKind::Changing
                } else {
                    StepKind::ReadOnly
                },
                role: raw.role.trim().to_string(),
                tools,
                depends_on,
                status: StepStatus::Pending,
                approved_calls,
            });
        }
        if steps.is_empty() {
            return Err(OrchestratorError::Model {
                phase: "plan",
                error: "the plan has no steps".into(),
            });
        }
        self.state.plan_version += 1;
        let plan = Plan {
            plan_version: self.state.plan_version,
            summary: reply.summary.trim().to_string(),
            steps,
            will_change: clean(reply.will_change),
            will_not_do: clean(reply.will_not_do),
            risks: clean(reply.risks),
            // The plan carries the contract's digest, so approving the plan
            // approves exactly this contract.
            done_digest: workspace
                .read::<DoneContract>()?
                .map(|done| done.identity_digest()),
        };
        self.retire_children().await;
        self.state.results.clear();
        self.state.feedback = None;
        self.state.approved = None;
        self.state.approval_request = None;
        self.shared.set_plan_calls(None);
        self.write(&plan).await?;
        // A new plan version: the kernel drops any approval of the old one.
        self.shared.port.record_plan(
            self.shared.agent,
            self.shared.workspace.conversation(),
            plan.plan_version,
            &plan.approval_digest(),
        )?;
        self.go(Phase::Research).await
    }

    // ─── Research and Execute ────────────────────────────────────────────────

    fn approval_in_force(&self, plan: &Plan) -> bool {
        let digest = plan.approval_digest();
        self.state.approved.as_ref() == Some(&(plan.plan_version, digest.clone()))
            && self
                .shared
                .port
                .plan_approved(self.shared.agent, plan.plan_version, &digest)
    }

    /// Run plan steps: the read-only ones that need no approval (`executing`
    /// false, in parallel) or everything that is left (`executing` true, one
    /// at a time).
    async fn steps(&mut self, executing: bool) -> Result<(), OrchestratorError> {
        let inline = self.state.mode == Some(Mode::Light);
        loop {
            let Some(mut plan) = self.shared.workspace.read::<Plan>()? else {
                return Err(OrchestratorError::InvalidCommand(
                    "there is no plan to run".into(),
                ));
            };
            // Nothing runs on top of a step that did not finish.
            let mut changed = false;
            loop {
                let blocked: Vec<String> = plan
                    .steps
                    .iter()
                    .filter(|step| step.status == StepStatus::Pending)
                    .filter(|step| {
                        step.depends_on.iter().any(|dependency| {
                            plan.step(dependency).is_some_and(|dependency| {
                                matches!(
                                    dependency.status,
                                    StepStatus::Failed | StepStatus::Skipped
                                )
                            })
                        })
                    })
                    .map(|step| step.id.clone())
                    .collect();
                if blocked.is_empty() {
                    break;
                }
                for step in &mut plan.steps {
                    if blocked.contains(&step.id) {
                        step.status = StepStatus::Skipped;
                        changed = true;
                    }
                }
            }
            let ready: Vec<PlanStep> = plan
                .steps
                .iter()
                .filter(|step| step.status == StepStatus::Pending)
                .filter(|step| executing || plan.runs_before_approval(&step.id))
                .filter(|step| {
                    step.depends_on.iter().all(|dependency| {
                        plan.step(dependency)
                            .is_some_and(|dependency| dependency.status == StepStatus::Done)
                    })
                })
                .cloned()
                .collect();
            if ready.is_empty() {
                if changed {
                    self.write(&plan).await?;
                }
                break;
            }
            if executing && !self.approval_in_force(&plan) {
                // The approval is gone (a restart, a revocation, or the plan
                // no longer matches what was approved): ask again.
                if changed {
                    self.write(&plan).await?;
                }
                self.state.approved = None;
                self.shared.set_plan_calls(None);
                self.shared.port.revoke_approval(self.shared.agent);
                self.request_approval(&plan).await?;
                return self.go(Phase::AwaitApproval).await;
            }
            // Read-only steps run side by side; changing steps one at a time.
            let batch: Vec<PlanStep> = if executing || inline {
                ready.into_iter().take(1).collect()
            } else {
                ready
                    .into_iter()
                    .take(self.shared.config.max_fan_out.max(1))
                    .collect()
            };
            for step in &mut plan.steps {
                if batch.iter().any(|ready| ready.id == step.id) {
                    step.status = StepStatus::Running;
                }
            }
            self.write(&plan).await?;
            let runs: Vec<ChildRun> = if inline {
                let mut runs = Vec::new();
                for step in &batch {
                    runs.push(ChildRun::Finished(self.shared.run_step_inline(step).await));
                }
                runs
            } else {
                futures::future::join_all(
                    batch
                        .iter()
                        .map(|step| self.shared.run_step(step, executing)),
                )
                .await
            };
            for (step, run) in batch.iter().zip(runs) {
                self.absorb(&step.id, run).await?;
            }
            self.save()?;
            if !self.state.pending_questions.is_empty() {
                self.state.resume_phase = Some(self.state.phase);
                return self.go(Phase::AskUser).await;
            }
        }
        if executing {
            self.go(Phase::Verify).await
        } else {
            self.go(Phase::Report).await
        }
    }

    /// Record what a step's run produced: a result, or a question for the
    /// user.
    async fn absorb(&mut self, step_id: &str, run: ChildRun) -> Result<(), OrchestratorError> {
        match run {
            ChildRun::Waiting { record, request } => {
                self.state.pending_questions.push(UserQuestionItem {
                    id: format!("{step_id}:{}", request.id),
                    question: request.question,
                    choices: request.choices,
                    origin: QuestionOrigin::Child {
                        step_id: step_id.to_string(),
                        agent: record.agent,
                        request_id: request.id,
                    },
                });
                self.state.children.push(record);
                Ok(())
            }
            ChildRun::Finished(result) => {
                let done = result.status == SubagentStatus::Done;
                if let Some(mut plan) = self.shared.workspace.read::<Plan>()? {
                    if let Some(step) = plan.steps.iter_mut().find(|step| step.id == step_id) {
                        step.status = if done {
                            StepStatus::Done
                        } else {
                            StepStatus::Failed
                        };
                    }
                    self.write(&plan).await?;
                }
                let mut findings: Vec<Finding> = result
                    .findings
                    .iter()
                    .map(|finding| Finding {
                        step_id: step_id.to_string(),
                        source: result.role.clone(),
                        summary: finding.summary.clone(),
                        evidence: finding.evidence.clone(),
                        at: crate::now(),
                    })
                    .collect();
                if findings.is_empty() && !result.summary.trim().is_empty() {
                    findings.push(Finding {
                        step_id: step_id.to_string(),
                        source: result.role.clone(),
                        summary: result.summary.clone(),
                        evidence: Vec::new(),
                        at: crate::now(),
                    });
                }
                self.shared.workspace.add_findings(findings).await?;
                self.shared
                    .workspace
                    .log("step", &format!("{step_id} ended as {:?}", result.status))
                    .await?;
                // A finished sub-agent is kept for follow-up questions; one
                // that did not finish is let go.
                match result.agent {
                    Some(agent) if done => self.state.children.push(crate::state::ChildRecord {
                        step_id: step_id.to_string(),
                        agent,
                        role: result.role.clone(),
                        read_only: true,
                        question_rounds: result.question_rounds,
                        tokens: result.tokens,
                        attempt: result.attempts,
                        first_attempt: result.first_attempt.clone(),
                    }),
                    Some(agent) => self.shared.port.retire(agent).await,
                    None => {}
                }
                self.shared.emit(OrchestratorEvent::SubagentFinished {
                    result: result.clone(),
                });
                for path in &result.files_touched {
                    if !self.state.changed_files.contains(path) {
                        self.state.changed_files.push(path.clone());
                    }
                }
                if let Some(agent) = result.agent {
                    if !self.state.worker_agents.contains(&agent) {
                        self.state.worker_agents.push(agent);
                    }
                }
                self.state.results.push(result);
                Ok(())
            }
        }
    }

    /// Ask a finished sub-agent a follow-up question in its own conversation.
    pub async fn ask_child(
        &self,
        step_id: &str,
        question: &str,
    ) -> Result<String, OrchestratorError> {
        let child = self
            .state
            .children
            .iter()
            .find(|child| child.step_id == step_id)
            .ok_or_else(|| {
                OrchestratorError::InvalidCommand(format!(
                    "no sub-agent is available for step {step_id}"
                ))
            })?;
        let outcome = self.shared.port.turn(child.agent, question).await?;
        let mut context = TurnContext::main(step_id);
        context.is_main = false;
        context.depth = 1;
        context.question_rounds = child.question_rounds;
        match self.shared.drive(child.agent, outcome, &mut context).await {
            Ok(crate::subagent::Driven::Finished(outcome)) => Ok(outcome.content),
            Ok(crate::subagent::Driven::Waiting(_)) => Err(OrchestratorError::InvalidCommand(
                "the sub-agent is waiting on a question".into(),
            )),
            Err(crate::subagent::ChildFail::Timeout) => Err(OrchestratorError::Kernel(
                PortError::new("the sub-agent timed out"),
            )),
            Err(crate::subagent::ChildFail::Port(error)) => Err(error.into()),
        }
    }

    async fn retire_children(&mut self) {
        for child in std::mem::take(&mut self.state.children) {
            self.shared.port.retire(child.agent).await;
        }
    }

    // ─── Report and approval ─────────────────────────────────────────────────

    fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for result in &self.state.results {
            if result.status != SubagentStatus::Done {
                problems.push(format!(
                    "step {} ({}) ended as {:?} after {} attempt(s): {}",
                    result.step_id, result.role, result.status, result.attempts, result.summary
                ));
            }
            if let Some(first) = &result.first_attempt {
                problems.push(format!(
                    "step {} was retried once; the first attempt ended as {first}",
                    result.step_id
                ));
            }
            for denied in &result.denied_tools {
                problems.push(format!(
                    "step {}: refused by the kernel: {denied}",
                    result.step_id
                ));
            }
        }
        problems
    }

    async fn report(&mut self) -> Result<(), OrchestratorError> {
        let Some(plan) = self.shared.workspace.read::<Plan>()? else {
            return Err(OrchestratorError::InvalidCommand(
                "there is no plan to report on".into(),
            ));
        };
        let findings = self
            .shared
            .workspace
            .read::<Findings>()?
            .unwrap_or_default();
        let prompt = prompts::fill(
            prompts::REPORT,
            &[("findings", &findings.body()), ("plan", &plan.body())],
        );
        let reply = self
            .shared
            .ask_main_plain::<ReportReply>(&prompt)
            .await?
            .unwrap_or_default();
        let found = if reply.found.trim().is_empty() {
            if findings.items.is_empty() {
                "Research produced no findings.".to_string()
            } else {
                findings
                    .items
                    .iter()
                    .map(|finding| finding.summary.trim())
                    .collect::<Vec<_>>()
                    .join(" ")
            }
        } else {
            reply.found.trim().to_string()
        };
        let proposal = if reply.proposal.trim().is_empty() {
            plan.summary.clone()
        } else {
            reply.proposal.trim().to_string()
        };
        let mut open_risks = plan.risks.clone();
        for risk in clean(reply.open_risks) {
            if !open_risks.contains(&risk) {
                open_risks.push(risk);
            }
        }
        let report = Report {
            plan_version: plan.plan_version,
            found,
            proposal,
            findings: findings.items,
            steps: plan.steps.clone(),
            will_change: plan.will_change.clone(),
            will_not_do: plan.will_not_do.clone(),
            open_risks,
            problems: self.problems(),
        };
        self.state.report = Some(report.clone());
        self.shared.emit(OrchestratorEvent::Report { report });

        let remaining = plan
            .steps
            .iter()
            .any(|step| step.status == StepStatus::Pending);
        if !remaining {
            // Nothing left to run: a plan of read-only steps needs no
            // approval by definition.
            return self.go(Phase::Verify).await;
        }
        if !plan.has_changing_steps() {
            // Pending read-only steps that depend on a failed step were
            // skipped; anything else would have run in research.
            return self.go(Phase::Verify).await;
        }
        self.request_approval(&plan).await?;
        if self.shared.config.auto_approve == AutoApprove::Always {
            self.approve(true).await?;
            return self.go(Phase::Execute).await;
        }
        self.go(Phase::AwaitApproval).await
    }

    async fn request_approval(&mut self, plan: &Plan) -> Result<(), OrchestratorError> {
        let request = ApprovalRequest {
            plan_version: plan.plan_version,
            digest: plan.approval_digest(),
            changing_steps: plan
                .steps
                .iter()
                .filter(|step| step.kind == StepKind::Changing)
                .cloned()
                .collect(),
            prompt: "Nothing has been changed yet. Do you need any changes to this plan before it is carried out?"
                .to_string(),
        };
        self.state.approval_request = Some(request.clone());
        self.shared
            .emit(OrchestratorEvent::ApprovalRequested { request });
        Ok(())
    }

    async fn approve(&mut self, automatic: bool) -> Result<(), OrchestratorError> {
        let Some(request) = self.state.approval_request.clone() else {
            return Err(OrchestratorError::InvalidCommand(
                "there is no approval request".into(),
            ));
        };
        // Approve what is stored, and only if it is still what was shown.
        let plan = self
            .shared
            .workspace
            .read::<Plan>()?
            .ok_or_else(|| OrchestratorError::InvalidCommand("the plan is missing".into()))?;
        if plan.plan_version != request.plan_version || plan.approval_digest() != request.digest {
            return Err(OrchestratorError::InvalidCommand(
                "the plan changed after the approval request was issued; review it again".into(),
            ));
        }
        let conversation = self.shared.workspace.conversation().to_string();
        self.shared.port.record_plan(
            self.shared.agent,
            &conversation,
            request.plan_version,
            &request.digest,
        )?;
        self.shared.port.approve_plan(
            self.shared.agent,
            &conversation,
            request.plan_version,
            &request.digest,
        )?;
        // Calls the plan lists are answered from this approval only when a
        // person gave it: configuration never approves plan text.
        self.shared.set_plan_calls(if automatic {
            None
        } else {
            Some(crate::subagent::PlanCalls::new(&plan, &request.digest))
        });
        self.state.approved = Some((request.plan_version, request.digest.clone()));
        self.state.ever_approved = true;
        self.state.approval_request = None;
        self.shared
            .workspace
            .decide(
                DecisionKind::Approval,
                &format!("plan version {} ({})", request.plan_version, request.digest),
                if automatic {
                    "approved by configuration (auto_approve = always)"
                } else {
                    "approved by the user"
                },
            )
            .await?;
        self.shared.emit(OrchestratorEvent::PlanApproved {
            plan_version: request.plan_version,
            automatic,
        });
        Ok(())
    }

    // ─── Verify and finish ───────────────────────────────────────────────────

    /// Check the done-contract with a fresh, independent verifier; send
    /// failing checks back for repair (a bounded number of times); finish
    /// with what was verified and what was not.
    async fn verify(&mut self) -> Result<(), OrchestratorError> {
        loop {
            if !self.state.pending_repair.is_empty() {
                // A repair is due (or was interrupted): it runs before the
                // next verification.
                if !self.repair().await? {
                    return Ok(());
                }
                self.save()?;
            }
            let (checked, run_result) = self.check_contract().await?;
            let verdict = Verdict::of(&checked);
            let failing: Vec<CheckResult> = checked
                .iter()
                .filter(|check| check.status == CheckStatus::Failed)
                .cloned()
                .collect();
            if failing.is_empty() {
                return self.finish(run_result, checked).await;
            }
            debug_assert_eq!(verdict, Verdict::Failed);
            let incomplete = self.shared.workspace.read::<Plan>()?.is_some_and(|plan| {
                plan.steps
                    .iter()
                    .any(|step| matches!(step.status, StepStatus::Failed | StepStatus::Skipped))
            });
            if incomplete {
                // Repair is for work that was carried out and does not hold
                // up. A plan with failed or skipped steps was not carried
                // out; that is reported as it is.
                self.state.verifier_problems.push(
                    "verification failed and was not sent for repair: the plan was not carried out in full"
                        .into(),
                );
                return self.finish(RunResult::Failed, checked).await;
            }
            if self.state.repair_rounds >= self.shared.config.max_repair_rounds {
                let note = if self.shared.config.max_repair_rounds == 0 {
                    "verification failed and repair is turned off".to_string()
                } else {
                    format!(
                        "verification still fails after {} repair round(s); the bound was reached",
                        self.state.repair_rounds
                    )
                };
                self.state.verifier_problems.push(note);
                return self.finish(RunResult::Failed, checked).await;
            }
            self.state.repair_rounds += 1;
            self.state.pending_repair = failing.clone();
            let round = self.state.repair_rounds;
            self.shared
                .workspace
                .decide(
                    DecisionKind::Repair,
                    &format!("repair round {round}"),
                    &failing
                        .iter()
                        .map(|check| format!("{}: {}", check.id, check.evidence))
                        .collect::<Vec<_>>()
                        .join("; "),
                )
                .await?;
            self.shared.emit(OrchestratorEvent::RepairStarted {
                round,
                failing: failing.clone(),
            });
            self.save()?;
        }
    }

    fn failing_text(failing: &[CheckResult]) -> String {
        failing
            .iter()
            .map(|check| {
                format!(
                    "- `{}` ({}): {} — observed: {}",
                    check.id,
                    serde_json::to_value(check.kind)
                        .ok()
                        .and_then(|kind| kind.as_str().map(str::to_string))
                        .unwrap_or_default(),
                    check.description,
                    check.evidence
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Write a new plan that addresses the failing checks. It goes through
    /// research, report and approval like any plan.
    async fn replan(&mut self, why: &str) -> Result<(), OrchestratorError> {
        let failing = std::mem::take(&mut self.state.pending_repair);
        self.state.feedback = Some(format!(
            "An independent verification found that the work does not meet the done-contract. {why}\nFailing checks:\n{}",
            Self::failing_text(&failing)
        ));
        self.shared.set_plan_calls(None);
        self.shared.port.revoke_approval(self.shared.agent);
        self.state.approved = None;
        self.state.approval_request = None;
        self.go(Phase::Plan).await
    }

    /// Run one repair of the pending failing checks. Returns `true` when the
    /// work should be verified again, `false` when the run left the Verify
    /// phase (to plan again, or to ask for approval again).
    async fn repair(&mut self) -> Result<bool, OrchestratorError> {
        let Some(plan) = self.shared.workspace.read::<Plan>()? else {
            self.state.pending_repair.clear();
            return Ok(true);
        };
        if !self.state.ever_approved || !plan.has_changing_steps() {
            // Nothing was approved to change, so there is nothing a repair
            // could act under: the fix needs a plan the user can see.
            self.replan("No change was approved in this run, so the fix needs a plan.")
                .await?;
            return Ok(false);
        }
        if !self.approval_in_force(&plan) {
            // The approval lapsed (a restart or a revocation). Repair changes
            // state, so it re-enters the approval rules.
            self.state.approved = None;
            self.shared.set_plan_calls(None);
            self.shared.port.revoke_approval(self.shared.agent);
            self.request_approval(&plan).await?;
            self.go(Phase::AwaitApproval).await?;
            return Ok(false);
        }
        let round = self.state.repair_rounds;
        let failing = self.state.pending_repair.clone();
        let step_id = format!("repair-{round}");
        let inline = self.state.mode == Some(Mode::Light);
        let role = if inline {
            "orchestrator"
        } else {
            "implementer"
        };
        let brief = self
            .shared
            .workspace
            .read::<Brief>()?
            .map(|brief| brief.body())
            .unwrap_or_default();
        let prompt = prompts::fill(
            prompts::REPAIR_STEP,
            &[
                ("step_id", &step_id),
                ("role", role),
                ("access", crate::subagent::access_text(false)),
                ("brief", &brief),
                ("plan", &plan.body()),
                ("round", &round.to_string()),
                ("failing", &Self::failing_text(&failing)),
            ],
        );
        let task = ChildTask {
            step_id: step_id.clone(),
            role: role.to_string(),
            read_only: false,
            prompt,
            delegate: !inline,
            // A repair acts on the verifier's findings alone; it does not
            // open a conversation with the user.
            may_escalate: false,
            tools: None,
            plan_step: false,
        };
        let result = if inline {
            match self.shared.main_turn(&task.prompt, &step_id).await {
                Ok((outcome, context)) => {
                    self.shared
                        .read_result(&task, None, &outcome, &context.tool_events)
                        .await
                }
                Err(error) => crate::state::SubagentResult {
                    step_id: step_id.clone(),
                    role: role.to_string(),
                    agent: None,
                    status: SubagentStatus::Failed,
                    summary: format!("the repair turn failed: {error}"),
                    findings: Vec::new(),
                    files_touched: Vec::new(),
                    open_questions: Vec::new(),
                    denied_tools: Vec::new(),
                    tool_calls: 0,
                    tokens: 0,
                    question_rounds: 0,
                    attempts: 1,
                    first_attempt: None,
                    needs_replan: None,
                },
            }
        } else {
            match self
                .shared
                .run_child(self.shared.agent, 1, &task, 1, None)
                .await
            {
                ChildRun::Finished(result) => result,
                ChildRun::Waiting { record, .. } => {
                    self.shared.port.retire(record.agent).await;
                    crate::state::SubagentResult {
                        step_id: step_id.clone(),
                        role: role.to_string(),
                        agent: None,
                        status: SubagentStatus::Blocked,
                        summary: "the repair asked a question instead of repairing".into(),
                        findings: Vec::new(),
                        files_touched: Vec::new(),
                        open_questions: Vec::new(),
                        denied_tools: Vec::new(),
                        tool_calls: 0,
                        tokens: 0,
                        question_rounds: 0,
                        attempts: 1,
                        first_attempt: None,
                        needs_replan: None,
                    }
                }
            }
        };
        let needs_replan = result.needs_replan.clone();
        // The repair agent is not kept: the next verification is done by a
        // new verifier and nothing else talks to it again.
        if let Some(agent) = result.agent {
            if !self.state.worker_agents.contains(&agent) {
                self.state.worker_agents.push(agent);
            }
            self.shared.port.retire(agent).await;
        }
        for path in &result.files_touched {
            if !self.state.changed_files.contains(path) {
                self.state.changed_files.push(path.clone());
            }
        }
        self.shared
            .workspace
            .add_findings(vec![Finding {
                step_id: step_id.clone(),
                source: result.role.clone(),
                summary: format!("repair round {round}: {}", result.summary),
                evidence: result.files_touched.clone(),
                at: crate::now(),
            }])
            .await?;
        self.shared
            .workspace
            .log(
                "repair",
                &format!("round {round} ended as {:?}", result.status),
            )
            .await?;
        self.shared.emit(OrchestratorEvent::SubagentFinished {
            result: result.clone(),
        });
        self.state.results.push(result);
        if let Some(reason) = needs_replan {
            self.replan(&format!(
                "A repair within the approved plan was not possible: {reason}"
            ))
            .await?;
            return Ok(false);
        }
        self.state.pending_repair.clear();
        Ok(true)
    }

    /// The files changed in this request: from the kernel's receipts when
    /// they record any, otherwise what the tool calls and agents reported.
    fn files_changed(&self) -> (Vec<String>, &'static str) {
        let mut from_receipts: Vec<String> = Vec::new();
        for agent in
            std::iter::once(self.shared.agent).chain(self.state.worker_agents.iter().copied())
        {
            for path in self
                .shared
                .port
                .receipt_files_changed(agent)
                .unwrap_or_default()
            {
                if !from_receipts.contains(&path) {
                    from_receipts.push(path);
                }
            }
        }
        if from_receipts.is_empty() {
            (self.state.changed_files.clone(), "findings")
        } else {
            (from_receipts, "receipts")
        }
    }

    /// Run one independent verification, record it (done.md, findings.md,
    /// decisions.md, the signed record) and return the normalised results
    /// with the run result that follows from them.
    async fn check_contract(&mut self) -> Result<(Vec<CheckResult>, RunResult), OrchestratorError> {
        let mut done = self
            .shared
            .workspace
            .read::<DoneContract>()?
            .unwrap_or_default();
        let brief = self.shared.workspace.read::<Brief>()?;
        let plan = self.shared.workspace.read::<Plan>()?;
        let done_digest = done.identity_digest();
        // The contract that is checked must be the one the plan (and so the
        // approval) was written against.
        let contract_bound = plan.as_ref().is_none_or(|plan| {
            plan.done_digest
                .as_deref()
                .is_none_or(|bound| bound == done_digest)
        });
        let commands_approved = contract_bound
            && plan.as_ref().is_some_and(|plan| {
                plan.done_digest.as_deref() == Some(done_digest.as_str())
                    && self.approval_in_force(plan)
            });
        let (files_changed, files_source) = self.files_changed();
        let round = self.state.repair_rounds;
        let run: VerificationRun = if !contract_bound {
            VerificationRun::default()
        } else {
            let shared = self.shared.clone();
            let on_started = move |agent| {
                shared.emit(OrchestratorEvent::VerifierStarted { agent, round });
            };
            let request = VerifyRequest {
                port: &self.shared.port,
                parent: self.shared.agent,
                config: &self.shared.config,
                waiter: &self.shared.waiter,
                request: &self.state.request,
                brief: brief.as_ref(),
                plan: plan.as_ref(),
                done: &done,
                files_changed: &files_changed,
                files_source,
                commands_approved,
                on_started: &on_started,
            };
            self.verifier.verify(&request).await
        };
        let mut checked = Vec::new();
        for check in &mut done.checks {
            // A check the verifier did not report on is not verified.
            let mut result = run
                .results
                .iter()
                .find(|result| result.id == check.id)
                .cloned()
                .unwrap_or_else(|| CheckResult {
                    id: check.id.clone(),
                    description: check.description.clone(),
                    status: CheckStatus::NotVerified,
                    evidence: if contract_bound {
                        "the verifier returned no result for this check".into()
                    } else {
                        "the done-contract is not the one the plan was written against, so it was not checked"
                            .into()
                    },
                    kind: check.kind,
                    manual: check.manual,
                    refs: Vec::new(),
                });
            // What the check is comes from the contract, not the verifier.
            result.description = check.description.clone();
            result.kind = check.kind;
            result.manual = check.manual;
            if result.status == CheckStatus::Pending {
                result.status = CheckStatus::NotVerified;
            }
            if check.manual && result.status != CheckStatus::NotVerified {
                // A manual check is for a person. Nothing passes or fails it.
                result.status = CheckStatus::NotVerified;
                result.evidence = "manual check: left to the user".into();
                result.refs.clear();
            }
            if !check.manual && result.status == CheckStatus::Passed && result.refs.is_empty() {
                // No verdict stands without evidence.
                result.status = CheckStatus::NotVerified;
                result.evidence = format!(
                    "passed without evidence, so not counted: {}",
                    result.evidence
                );
            }
            check.status = result.status;
            check.evidence = Some(result.evidence.clone());
            checked.push(result);
        }
        self.write(&done).await?;
        let verdict = Verdict::of(&checked);
        if !contract_bound {
            self.state.verifier_problems.push(
                "the done-contract changed after the plan was written; nothing was verified against it"
                    .into(),
            );
        }
        for denied in &run.denied_tools {
            let problem = format!("verifier: refused by the kernel: {denied}");
            if !self.state.verifier_problems.contains(&problem) {
                self.state.verifier_problems.push(problem);
            }
        }
        let count = |status: CheckStatus| {
            checked
                .iter()
                .filter(|check| !check.manual && check.status == status)
                .count()
        };
        let manual = checked.iter().filter(|check| check.manual).count();
        let tally = format!(
            "{} passed, {} failed, {} not verified, {} manual",
            count(CheckStatus::Passed),
            count(CheckStatus::Failed),
            count(CheckStatus::NotVerified),
            manual
        );
        self.shared
            .workspace
            .add_findings(vec![Finding {
                step_id: "verify".into(),
                source: "verifier".into(),
                summary: format!(
                    "verification {} (after {round} repair round(s)): {} — {tally}",
                    round + 1,
                    verdict.as_str()
                ),
                evidence: checked
                    .iter()
                    .map(|check| format!("{}: {:?} — {}", check.id, check.status, check.evidence))
                    .collect(),
                at: crate::now(),
            }])
            .await?;
        self.shared
            .workspace
            .decide(
                DecisionKind::Verification,
                &format!("done-contract {done_digest}"),
                &format!("{}: {tally}", verdict.as_str()),
            )
            .await?;

        // The signed record of this verification.
        let record = kernel::receipt::VerificationRecord {
            schema_version: 0,
            record_id: String::new(),
            agent_id: String::new(),
            conversation: self.shared.workspace.conversation().to_string(),
            plan_version: plan.as_ref().map_or(0, |plan| plan.plan_version),
            plan_digest: plan
                .as_ref()
                .map(|plan| plan.approval_digest())
                .unwrap_or_default(),
            done_digest: done_digest.clone(),
            verdict: verdict.as_str().to_string(),
            repair_rounds: round,
            checks: checked
                .iter()
                .map(|check| kernel::receipt::VerificationCheck {
                    id: check.id.clone(),
                    kind: serde_json::to_value(check.kind)
                        .ok()
                        .and_then(|kind| kind.as_str().map(str::to_string))
                        .unwrap_or_default(),
                    status: match check.status {
                        CheckStatus::Passed => "passed",
                        CheckStatus::Failed => "failed",
                        _ => "not_verified",
                    }
                    .to_string(),
                    manual: check.manual,
                    reason: check.evidence.clone(),
                    evidence: check
                        .refs
                        .iter()
                        .map(|reference| kernel::receipt::VerificationEvidence {
                            kind: match reference.kind {
                                EvidenceKind::ToolCall => "tool_call",
                                EvidenceKind::File => "file",
                                EvidenceKind::Command => "command",
                            }
                            .to_string(),
                            reference: reference.reference.clone(),
                            digest: reference.digest.clone(),
                        })
                        .collect(),
                })
                .collect(),
            verifier_agent_id: run.verifier.as_ref().map(|info| info.agent.to_string()),
            verifier_provider_id: run.verifier.as_ref().and_then(|info| info.provider.clone()),
            verifier_model_id: run.verifier.as_ref().and_then(|info| info.model.clone()),
            verifier_receipt_ids: run
                .verifier
                .as_ref()
                .map(|info| info.receipt_ids.clone())
                .unwrap_or_default(),
            files_changed: files_changed.clone(),
            run_receipt_id: None,
            run_receipt_hash: None,
            created_at: String::new(),
        };
        let (record_id, record_hash) = match self
            .shared
            .port
            .sign_verification(self.shared.agent, record)
        {
            Ok(signed) => {
                let text = String::from_utf8_lossy(&signed.bytes).into_owned();
                self.shared.port.kv_put(
                    self.shared.agent,
                    &self.shared.workspace.key(VERIFICATION_RECORD_FILE),
                    &text,
                )?;
                let _ = self.shared.port.mirror_file(
                    self.shared.agent,
                    VERIFICATION_RECORD_FILE,
                    &text,
                );
                (Some(signed.record_id), Some(signed.record_hash))
            }
            Err(error) => {
                let problem = format!("the verification record could not be signed: {error}");
                if !self.state.verifier_problems.contains(&problem) {
                    self.state.verifier_problems.push(problem);
                }
                (None, None)
            }
        };
        self.state.verification = Some(VerificationSummary {
            verdict,
            repair_rounds: round,
            verifier: run.verifier.as_ref().map(|info| info.agent),
            verifier_provider: run.verifier.as_ref().and_then(|info| info.provider.clone()),
            verifier_model: run.verifier.as_ref().and_then(|info| info.model.clone()),
            files_source: files_source.to_string(),
            record_id,
            record_hash,
        });
        self.shared.emit(OrchestratorEvent::Verified {
            verdict,
            checks: checked.clone(),
        });
        let failed_steps = plan.as_ref().is_some_and(|plan| {
            plan.steps
                .iter()
                .any(|step| matches!(step.status, StepStatus::Failed | StepStatus::Skipped))
        });
        let result = if verdict == Verdict::Failed {
            RunResult::Failed
        } else if failed_steps {
            RunResult::CompletedWithFailures
        } else {
            RunResult::Completed
        };
        Ok((checked, result))
    }

    /// The signed record of the latest verification, as stored in the
    /// session (`verification-record.json`).
    pub fn verification_record(&self) -> Result<Option<Vec<u8>>, OrchestratorError> {
        Ok(self
            .shared
            .port
            .kv_get(
                self.shared.agent,
                &self.shared.workspace.key(VERIFICATION_RECORD_FILE),
            )?
            .map(String::into_bytes))
    }

    async fn finish(
        &mut self,
        result: RunResult,
        checks: Vec<CheckResult>,
    ) -> Result<(), OrchestratorError> {
        // The approval ends with the run.
        self.shared.set_plan_calls(None);
        self.shared.port.revoke_approval(self.shared.agent);
        self.state.approved = None;
        self.state.approval_request = None;
        self.state.pending_repair.clear();
        let plan = self.shared.workspace.read::<Plan>()?;
        let steps: Vec<StepSummary> = plan
            .iter()
            .flat_map(|plan| plan.steps.iter())
            .map(|step| StepSummary {
                id: step.id.clone(),
                title: step.title.clone(),
                kind: step.kind,
                status: step.status,
                summary: self
                    .state
                    .results
                    .iter()
                    .rev()
                    .find(|result| result.step_id == step.id)
                    .map(|result| result.summary.clone())
                    .unwrap_or_default(),
            })
            .collect();
        let done_steps = steps
            .iter()
            .filter(|step| step.status == StepStatus::Done)
            .count();
        let verification = if result == RunResult::Rejected && !self.state.ever_approved {
            None
        } else {
            self.state.verification.clone()
        };
        let summary = match result {
            RunResult::Rejected if self.state.ever_approved => format!(
                "Plan version {} was rejected after an earlier plan had been approved and carried out. What was changed before stays changed; nothing further was done.",
                self.state.plan_version
            ),
            RunResult::Rejected => format!(
                "Plan version {} was rejected. Nothing was changed.",
                self.state.plan_version
            ),
            _ => {
                let steps_text = format!(
                    "Plan version {}: {done_steps} of {} steps done.",
                    self.state.plan_version,
                    steps.len()
                );
                let verdict_text = match verification.as_ref().map(|summary| summary.verdict) {
                    Some(Verdict::Verified) => {
                        " Verification: verified — every check that can be checked passed."
                    }
                    Some(Verdict::Failed) => {
                        " Verification: failed — the work does not meet the done-contract."
                    }
                    Some(Verdict::PartiallyVerified) => {
                        " Verification: partially verified — nothing failed, but not everything could be checked."
                    }
                    None => " Verification: not run.",
                };
                format!("{steps_text}{verdict_text}")
            }
        };
        let mut files_touched = self.state.changed_files.clone();
        for path in self
            .state
            .results
            .iter()
            .flat_map(|result| result.files_touched.iter())
        {
            if !files_touched.contains(path) {
                files_touched.push(path.clone());
            }
        }
        let mut verified = Vec::new();
        let mut failed = Vec::new();
        let mut not_verified = Vec::new();
        let mut manual_checks = Vec::new();
        for check in checks {
            if check.manual {
                manual_checks.push(check);
            } else {
                match check.status {
                    CheckStatus::Passed => verified.push(check),
                    CheckStatus::Failed => failed.push(check),
                    _ => not_verified.push(check),
                }
            }
        }
        let mut problems = self.problems();
        for step in &steps {
            if step.status == StepStatus::Skipped && result != RunResult::Rejected {
                problems.push(format!(
                    "step {} was skipped because a step it depends on did not finish",
                    step.id
                ));
            }
        }
        if result != RunResult::Rejected {
            problems.extend(self.state.verifier_problems.iter().cloned());
        }
        let report = FinalReport {
            mode: self.state.mode.unwrap_or(Mode::Full),
            mode_reason: self.state.mode_reason.clone(),
            result,
            summary,
            steps,
            verified,
            failed,
            not_verified,
            manual_checks,
            verification,
            files_touched,
            problems,
        };
        self.retire_children().await;
        self.state.final_report = Some(report.clone());
        self.shared.emit(OrchestratorEvent::Final { report });
        self.go(Phase::Final).await
    }
}

impl Orchestrator {
    /// The file names of the session documents written so far.
    pub fn files_written(&self) -> Result<Vec<String>, OrchestratorError> {
        let manifest = self.shared.workspace.manifest()?;
        Ok(SessionFile::ALL
            .iter()
            .map(|file| file.file_name())
            .filter(|name| manifest.files.contains_key(*name))
            .map(str::to_string)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel::connector::StructuredOutput;

    fn keys(schema: &StructuredOutput) -> Vec<String> {
        let wire = serde_json::to_string(&schema.wire_schema()).unwrap();
        let start = wire.find("\"properties\":{").unwrap();
        // Top-level property names in the order they go on the wire.
        let mut names = Vec::new();
        let mut depth = 0usize;
        let mut rest = &wire[start + "\"properties\":".len()..];
        while let Some(ch) = rest.chars().next() {
            match ch {
                '{' | '[' => depth += 1,
                '}' | ']' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                '"' if depth == 1 => {
                    let end = rest[1..].find('"').unwrap();
                    names.push(rest[1..=end].to_string());
                    rest = &rest[end + 2..];
                    continue;
                }
                _ => {}
            }
            rest = &rest[ch.len_utf8()..];
        }
        names
    }

    #[test]
    fn every_phase_schema_is_strict_and_keeps_its_declared_order() {
        // A constrained decoder writes properties in schema order and leaves
        // out what is not required, so both are part of the contract.
        let cases: [(&str, &str, &[&str]); 5] = [
            (TriageReply::NAME, TriageReply::SCHEMA, &["mode", "reason"]),
            (
                UnderstandReply::NAME,
                UnderstandReply::SCHEMA,
                &[
                    "what",
                    "how",
                    "where",
                    "which",
                    "assumptions",
                    "open_questions",
                ],
            ),
            (DoneReply::NAME, DoneReply::SCHEMA, &["checks"]),
            (
                PlanReply::NAME,
                PlanReply::SCHEMA,
                &["summary", "steps", "will_change", "will_not_do", "risks"],
            ),
            (
                ReportReply::NAME,
                ReportReply::SCHEMA,
                &["found", "proposal", "open_risks"],
            ),
        ];
        for (name, text, order) in cases {
            let schema = StructuredOutput::from_ordered_text(name, text)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(schema.strict, "{name} is not strict");
            assert_eq!(keys(&schema), order, "{name}");
        }
    }
}
