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
    OpenQuestion, Plan, PlanStep, QuestionStatus, SessionDoc, SessionFile, StepKind, StepStatus,
};
use crate::port::{AgentId, KernelPort, PortError};
use crate::prompts;
use crate::state::{
    ApprovalRequest, CheckResult, FinalReport, InvalidTransition, Mode, OrchestratorCommand,
    OrchestratorEvent, OrchestratorState, Outcome, Phase, QuestionOrigin, Report, RunResult,
    StepSummary, SubagentStatus, UserQuestionItem,
};
use crate::subagent::{ChildRun, Shared, TurnContext};
use crate::triage;
use crate::verify::{BuiltinVerifier, Verifier, VerifyContext};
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
        let workspace = SessionWorkspace::open(port.clone(), agent, conversation);
        let state = match port.kv_get(agent, &workspace.key(STATE_KEY))? {
            Some(text) => serde_json::from_str(&text).unwrap_or_default(),
            None => OrchestratorState::default(),
        };
        let mut orchestrator = Self {
            shared: Arc::new(Shared::new(port, agent, config, workspace, events)),
            verifier: Arc::new(BuiltinVerifier),
            state,
        };
        orchestrator.restore()?;
        Ok(orchestrator)
    }

    /// Replace the done-contract verifier.
    pub fn with_verifier(mut self, verifier: Arc<dyn Verifier>) -> Self {
        self.verifier = verifier;
        self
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
                self.shared.port.revoke_approval(self.shared.agent);
                self.go(Phase::Plan).await?;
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
                let reply = self.shared.ask_main::<TriageReply>(&prompt).await?;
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
                not_verified: Vec::new(),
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
            .ask_main::<UnderstandReply>(&prompt)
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
        let prompt = prompts::fill(prompts::DEFINE_DONE, &[("brief", &brief)]);
        let reply = self
            .shared
            .ask_main::<DoneReply>(&prompt)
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
                manual: raw.manual || raw.kind == CheckKind::StateAssertion,
                command: raw.command,
                args: raw.args,
                path: raw.path,
                pattern: raw.pattern,
                status: CheckStatus::Pending,
                evidence: None,
            };
            // A check that does not say what to run is manual, explicitly.
            if !check.is_runnable() {
                check.manual = true;
            }
            checks.push(check);
        }
        self.write(&DoneContract { checks }).await?;
        self.go(Phase::Plan).await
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
                "\nThe user asked for these changes to plan version {}:\n{feedback}\n\nThat plan was:\n{}\n",
                previous.plan_version,
                previous.body()
            ),
            _ => String::new(),
        };
        let tools: String = self
            .shared
            .port
            .tool_names()
            .into_iter()
            .map(|name| {
                if self.shared.port.tool_is_read_only(&name) == Some(true) {
                    format!("- {name} (read-only)\n")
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
            .ask_main::<PlanReply>(&prompt)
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
            let tools = clean(raw.tools);
            // A step is read-only only if the model says so *and* every tool
            // it names is classified read-only by the registry. Either way the
            // kernel decides at execution time.
            let changing = raw.changing
                || tools
                    .iter()
                    .any(|tool| self.shared.port.tool_is_read_only(tool) != Some(true));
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
        };
        self.retire_children().await;
        self.state.results.clear();
        self.state.feedback = None;
        self.state.approved = None;
        self.state.approval_request = None;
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
            Err(crate::subagent::ChildFail::Timeout) => Err(OrchestratorError::Kernel(PortError(
                "the sub-agent timed out".into(),
            ))),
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
            .ask_main::<ReportReply>(&prompt)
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
        self.state.approved = Some((request.plan_version, request.digest.clone()));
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

    async fn verify(&mut self) -> Result<(), OrchestratorError> {
        let workspace = &self.shared.workspace;
        let mut done = workspace.read::<DoneContract>()?.unwrap_or_default();
        let brief = workspace.read::<Brief>()?;
        let plan = workspace.read::<Plan>()?;
        let findings = workspace.read::<Findings>()?.unwrap_or_default();
        let results = {
            let context = VerifyContext {
                port: self.shared.port.as_ref(),
                agent: self.shared.agent,
                brief: brief.as_ref(),
                plan: plan.as_ref(),
                findings: &findings,
            };
            self.verifier.verify(&context, &done).await
        };
        let mut checked = Vec::new();
        for check in &mut done.checks {
            // A check the verifier did not report on is not verified.
            let result = results
                .iter()
                .find(|result| result.id == check.id)
                .cloned()
                .unwrap_or_else(|| CheckResult {
                    id: check.id.clone(),
                    description: check.description.clone(),
                    status: CheckStatus::NotVerified,
                    evidence: "the verifier returned no result for this check".into(),
                });
            check.status = match result.status {
                CheckStatus::Pending => CheckStatus::NotVerified,
                status => status,
            };
            check.evidence = Some(result.evidence.clone());
            checked.push(CheckResult {
                status: check.status,
                ..result
            });
        }
        self.write(&done).await?;
        let failed_steps = plan.as_ref().is_some_and(|plan| {
            plan.steps
                .iter()
                .any(|step| matches!(step.status, StepStatus::Failed | StepStatus::Skipped))
        });
        let result = if failed_steps {
            RunResult::CompletedWithFailures
        } else {
            RunResult::Completed
        };
        self.finish(result, checked).await
    }

    async fn finish(
        &mut self,
        result: RunResult,
        checks: Vec<CheckResult>,
    ) -> Result<(), OrchestratorError> {
        // The approval ends with the run.
        self.shared.port.revoke_approval(self.shared.agent);
        self.state.approved = None;
        self.state.approval_request = None;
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
        let summary = match result {
            RunResult::Rejected => format!(
                "Plan version {} was rejected. Nothing was changed.",
                self.state.plan_version
            ),
            _ => format!(
                "Plan version {}: {done_steps} of {} steps done.",
                self.state.plan_version,
                steps.len()
            ),
        };
        let mut files_touched: Vec<String> = Vec::new();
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
        let (verified, not_verified): (Vec<CheckResult>, Vec<CheckResult>) = checks
            .into_iter()
            .partition(|check| matches!(check.status, CheckStatus::Passed | CheckStatus::Failed));
        let mut problems = self.problems();
        for step in &steps {
            if step.status == StepStatus::Skipped && result != RunResult::Rejected {
                problems.push(format!(
                    "step {} was skipped because a step it depends on did not finish",
                    step.id
                ));
            }
        }
        let report = FinalReport {
            mode: self.state.mode.unwrap_or(Mode::Full),
            mode_reason: self.state.mode_reason.clone(),
            result,
            summary,
            steps,
            verified,
            not_verified,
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
