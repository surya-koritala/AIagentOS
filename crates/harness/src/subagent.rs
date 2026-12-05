//! Sub-agents: starting them, driving their turns, answering their questions
//! and reading their results.
//!
//! A sub-agent is a kernel agent started through
//! [`KernelPort::spawn_child`]: it holds no capability its parent lacks, has
//! its own cgroup and budget, and every tool call it makes passes the syscall
//! gate under the same run mode as its parent. It is given the step and the
//! relevant session documents, not the conversation.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use tokio::sync::mpsc::UnboundedSender;

use crate::approval::{ToolApprovalRequest, ToolApprover};
use crate::config::HarnessConfig;
use crate::docs::{DecisionKind, Plan, PlanStep, PlannedCall, SessionDoc, StepKind};
use crate::port::{
    AgentId, ApprovalCall, ApprovalDecision, ChildSpec, KernelPort, PendingRequest, PortError,
    ReplySchema, RequestKind, ToolEvent, TurnOutcome, TurnShape,
};
use crate::prompts;
use crate::state::{ChildFinding, ChildRecord, OrchestratorEvent, SubagentResult, SubagentStatus};
use crate::structured::PhaseReply;
use crate::structured::{parse_reply, StructuredError};
use crate::wait::{CancelHandle, RateLimitWaiter};
use crate::workspace::SessionWorkspace;

/// Longest answer the kernel accepts for a paused request, with headroom.
const MAX_ANSWER_BYTES: usize = 12 * 1024;

const NO_USER_FROM_MAIN: &str = "Questions are not put to the user from here. Record the question under open_questions in your reply and continue on your best assumption.";
const NO_ANSWER_AVAILABLE: &str = "No answer is available. Continue on your best assumption and state the assumption in your result.";
const NO_MORE_QUESTIONS: &str = "The question limit for this task is reached. Continue on your best assumption and state the assumption in your result.";

/// What the orchestrator and its sub-agent runners share.
pub(crate) struct Shared {
    pub(crate) port: Arc<dyn KernelPort>,
    pub(crate) agent: AgentId,
    pub(crate) config: HarnessConfig,
    pub(crate) workspace: SessionWorkspace,
    pub(crate) events: Option<UnboundedSender<OrchestratorEvent>>,
    /// Waits out rate limits on every model request the orchestrator makes.
    pub(crate) waiter: RateLimitWaiter,
    /// Serialises the orchestrator's own turns on the main agent.
    main_turn: tokio::sync::Mutex<()>,
    /// Set while the main agent's turn is paused on a `spawn_agent` call; the
    /// main agent cannot take another turn until that call is answered.
    main_paused: AtomicBool,
    /// The tools the kernel offers the main agent, as of the last plan.
    /// Empty until a plan has been written.
    offered: std::sync::RwLock<Vec<String>>,
    /// Who decides tool calls that need approval; `None` leaves them refused.
    approver: std::sync::RwLock<Option<Arc<dyn ToolApprover>>>,
    /// Calls the approved plan listed; `None` when there are none in force.
    plan_calls: std::sync::Mutex<Option<PlanCalls>>,
}

/// The calls an approved plan listed, with the uses left, for the agents
/// working its steps.
///
/// Built when a person approves a plan and dropped whenever that approval
/// goes (a new plan version, a change request, a rejection, the end of the
/// run). It is never saved, so a restart drops it too. Each use is checked
/// against the kernel's plan approval before it is spent.
pub(crate) struct PlanCalls {
    plan_version: u64,
    digest: String,
    /// `(step id, call with the uses left)`.
    remaining: Vec<(String, PlannedCall)>,
    /// The agent currently working each step.
    bound: std::collections::HashMap<String, AgentId>,
}

impl PlanCalls {
    /// The listed calls of `plan`'s changing steps, approved as `digest`.
    pub(crate) fn new(plan: &Plan, digest: &str) -> Self {
        Self {
            plan_version: plan.plan_version,
            digest: digest.to_string(),
            remaining: plan
                .steps
                .iter()
                .filter(|step| step.kind == StepKind::Changing)
                .flat_map(|step| {
                    step.approved_calls
                        .iter()
                        .map(|call| (step.id.clone(), call.clone()))
                })
                .collect(),
            bound: std::collections::HashMap::new(),
        }
    }

    fn source(&self, step_id: &str) -> String {
        format!("plan:v{}:{}:{step_id}", self.plan_version, self.digest)
    }
}

/// Why a sub-agent turn did not complete.
pub(crate) enum ChildFail {
    Timeout,
    Port(PortError),
}

/// A turn that ran until it finished or needs the user.
pub(crate) enum Driven {
    Finished(TurnOutcome),
    Waiting(PendingRequest),
}

/// A sub-agent run that finished or is waiting on the user.
pub(crate) enum ChildRun {
    Finished(SubagentResult),
    Waiting {
        record: ChildRecord,
        request: PendingRequest,
    },
}

/// Per-turn bookkeeping while a turn is driven through its pauses.
pub(crate) struct TurnContext {
    pub(crate) step_id: String,
    /// The role shown with an approval request.
    pub(crate) role: String,
    pub(crate) depth: u32,
    pub(crate) is_main: bool,
    pub(crate) may_escalate: bool,
    pub(crate) question_rounds: u32,
    pub(crate) spawned: usize,
    pub(crate) tool_events: Vec<ToolEvent>,
    pub(crate) wall_time: Option<Duration>,
}

impl TurnContext {
    pub(crate) fn main(step_id: &str) -> Self {
        Self {
            step_id: step_id.to_string(),
            role: "orchestrator".to_string(),
            depth: 0,
            is_main: true,
            may_escalate: false,
            question_rounds: 0,
            spawned: 0,
            tool_events: Vec::new(),
            wall_time: None,
        }
    }
}

/// A task for a sub-agent.
pub(crate) struct ChildTask {
    pub(crate) step_id: String,
    pub(crate) role: String,
    pub(crate) read_only: bool,
    pub(crate) prompt: String,
    /// Give the child the right to change state for this step (requires the
    /// parent's plan to be approved; the kernel checks).
    pub(crate) delegate: bool,
    pub(crate) may_escalate: bool,
    /// Tools offered to the child's model; `None` offers everything.
    pub(crate) tools: Option<Vec<String>>,
    /// The task is a step of the plan: the calls the approved plan lists for
    /// that step are answered for this child.
    pub(crate) plan_step: bool,
}

/// The JSON a sub-agent (or the main agent, for an inline step) replies with.
#[derive(Debug, Default, Deserialize)]
struct StepReply {
    #[serde(default)]
    status: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    findings: Vec<ChildFinding>,
    #[serde(default)]
    files_touched: Vec<String>,
    #[serde(default)]
    open_questions: Vec<String>,
    #[serde(default)]
    needs_replan: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ChildAnswer {
    #[serde(default)]
    can_answer: bool,
    #[serde(default)]
    answer: String,
}

fn truncate(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

fn non_empty(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .filter(|item| !item.trim().is_empty())
        .collect()
}

impl Shared {
    pub(crate) fn new(
        port: Arc<dyn KernelPort>,
        agent: AgentId,
        config: HarnessConfig,
        workspace: SessionWorkspace,
        events: Option<UnboundedSender<OrchestratorEvent>>,
    ) -> Self {
        let waiter = RateLimitWaiter::new(
            config.max_rate_limit_wait,
            events.clone(),
            CancelHandle::default(),
        );
        Self {
            port,
            agent,
            config,
            workspace,
            events,
            waiter,
            main_turn: tokio::sync::Mutex::new(()),
            main_paused: AtomicBool::new(false),
            offered: std::sync::RwLock::new(Vec::new()),
            approver: std::sync::RwLock::new(None),
            plan_calls: std::sync::Mutex::new(None),
        }
    }

    /// Install (or drop) the calls a person approved with the plan.
    pub(crate) fn set_plan_calls(&self, calls: Option<PlanCalls>) {
        if let Ok(mut slot) = self.plan_calls.lock() {
            *slot = calls;
        }
    }

    /// Make `agent` the one agent working `step_id`, so the calls the plan
    /// lists for that step are answered for it. Returns whether the step has
    /// listed calls left.
    pub(crate) fn bind_plan_step(&self, agent: AgentId, step_id: &str) -> bool {
        let Ok(mut slot) = self.plan_calls.lock() else {
            return false;
        };
        let Some(calls) = slot.as_mut() else {
            return false;
        };
        if !calls.remaining.iter().any(|(step, _)| step == step_id) {
            return false;
        }
        calls.bound.insert(step_id.to_string(), agent);
        true
    }

    /// Spend one use of a call the approved plan lists for `step_id`, if
    /// `agent` is the agent working that step, the plan approval is still in
    /// force in the kernel, and `tool` with `arguments` is exactly a listed
    /// call. Returns the approval's source for the receipt.
    fn take_plan_call(
        &self,
        agent: AgentId,
        step_id: &str,
        tool: &str,
        arguments: &serde_json::Value,
    ) -> Option<String> {
        let mut slot = self.plan_calls.lock().ok()?;
        let calls = slot.as_mut()?;
        if calls.bound.get(step_id) != Some(&agent) {
            return None;
        }
        if !self
            .port
            .plan_approved(self.agent, calls.plan_version, &calls.digest)
        {
            // The approval went (revoked, or another plan was recorded):
            // nothing it listed is approved any more.
            *slot = None;
            return None;
        }
        let entry = calls.remaining.iter_mut().find(|(step, call)| {
            step == step_id && call.uses > 0 && call.matches(tool, arguments)
        })?;
        entry.1.uses -= 1;
        Some(calls.source(step_id))
    }

    /// Attach or detach the approver of tool calls.
    pub(crate) fn set_approver(&self, approver: Option<Arc<dyn ToolApprover>>) {
        if let Ok(mut slot) = self.approver.write() {
            *slot = approver;
        }
    }

    pub(crate) fn approver(&self) -> Option<Arc<dyn ToolApprover>> {
        self.approver.read().ok().and_then(|slot| slot.clone())
    }

    /// Decide a paused tool call: from the approved plan when it lists
    /// exactly this call for this agent's step, otherwise by the attached
    /// approver, and record the decision. The kernel grants nothing until
    /// the decision is handed back through the port. Returns the decision
    /// and, for a plan-derived approval, its source.
    async fn decide_approval(
        &self,
        agent: AgentId,
        context: &TurnContext,
        pending: &PendingRequest,
    ) -> (ApprovalDecision, Option<String>) {
        let call = pending.approval.clone().unwrap_or(ApprovalCall {
            tool: String::new(),
            arguments: pending.arguments.to_string(),
            policy: kernel::tools::ApprovalPolicy::User,
        });
        let from_plan = if call.policy == kernel::tools::ApprovalPolicy::User {
            serde_json::from_str::<serde_json::Value>(&call.arguments)
                .ok()
                .and_then(|arguments| {
                    self.take_plan_call(agent, &context.step_id, &call.tool, &arguments)
                })
        } else {
            None
        };
        let decision = match (&from_plan, self.approver()) {
            (Some(_), _) => ApprovalDecision::Approved {
                level: kernel::tools::ApprovalPolicy::User,
            },
            (None, Some(approver)) => {
                approver
                    .decide(&ToolApprovalRequest {
                        agent,
                        step_id: context.step_id.clone(),
                        role: context.role.clone(),
                        call_id: pending.id.clone(),
                        tool: call.tool.clone(),
                        arguments: call.arguments.clone(),
                        policy: call.policy,
                    })
                    .await
            }
            (None, None) => ApprovalDecision::Denied {
                reason: crate::approval::NO_APPROVER.to_string(),
            },
        };
        let approved = matches!(decision, ApprovalDecision::Approved { .. });
        let plan_version = from_plan.as_ref().and_then(|_| {
            self.plan_calls
                .lock()
                .ok()
                .and_then(|slot| slot.as_ref().map(|calls| calls.plan_version))
        });
        self.emit(OrchestratorEvent::ToolApprovalDecided {
            agent,
            step_id: context.step_id.clone(),
            tool: call.tool.clone(),
            approved,
            plan_version,
        });
        let kind = match (&from_plan, approved) {
            (Some(_), _) => "tool_approved_by_plan",
            (None, true) => "tool_approved",
            (None, false) => "tool_denied",
        };
        let _ = self
            .workspace
            .log(
                kind,
                &format!(
                    "step {} ({}): {} {}{}",
                    context.step_id,
                    context.role,
                    call.tool,
                    truncate(&call.arguments, 512),
                    from_plan
                        .as_deref()
                        .map(|source| format!(" ({source})"))
                        .unwrap_or_default()
                ),
            )
            .await;
        (decision, from_plan)
    }

    pub(crate) fn emit(&self, event: OrchestratorEvent) {
        if let Some(events) = &self.events {
            let _ = events.send(event);
        }
    }

    async fn bounded(
        &self,
        wall_time: Option<Duration>,
        call: impl std::future::Future<Output = Result<TurnOutcome, PortError>>,
    ) -> Result<TurnOutcome, ChildFail> {
        match wall_time {
            Some(wall_time) if !wall_time.is_zero() => {
                // The kernel stops the turn at its own deadline; the grace
                // only covers a provider call that ignores it.
                let grace = (wall_time / 4).min(Duration::from_secs(30));
                match tokio::time::timeout(wall_time + grace, call).await {
                    Ok(result) => result.map_err(ChildFail::Port),
                    Err(_) => Err(ChildFail::Timeout),
                }
            }
            _ => call.await.map_err(ChildFail::Port),
        }
    }

    /// Drive a turn through its pauses: delegate `spawn_agent` requests,
    /// answer questions, and stop when the turn finishes or a question has to
    /// go to the user.
    pub(crate) fn drive<'a>(
        &'a self,
        agent: AgentId,
        mut outcome: TurnOutcome,
        context: &'a mut TurnContext,
    ) -> BoxFuture<'a, Result<Driven, ChildFail>> {
        Box::pin(async move {
            loop {
                for event in outcome.tool_events.drain(..) {
                    if let Some(reason) = &event.denial {
                        self.emit(OrchestratorEvent::ToolDenied {
                            agent,
                            tool: event.name.clone(),
                            reason: reason.clone(),
                        });
                    }
                    context.tool_events.push(event);
                }
                let Some(pending) = outcome.pending.take() else {
                    return Ok(Driven::Finished(outcome));
                };
                if pending.kind == RequestKind::ToolApproval {
                    // The wait for the decision is the user's time, not the
                    // agent's: only the resumed segment is bounded.
                    let (decision, source) = self.decide_approval(agent, context, &pending).await;
                    outcome = self
                        .bounded(
                            context.wall_time,
                            self.waiter.retry(|| async {
                                match &source {
                                    Some(source) => {
                                        self.port
                                            .answer_approval_from(
                                                agent,
                                                &pending.id,
                                                decision.clone(),
                                                source,
                                            )
                                            .await
                                    }
                                    None => {
                                        self.port
                                            .answer_approval(agent, &pending.id, decision.clone())
                                            .await
                                    }
                                }
                            }),
                        )
                        .await?;
                    continue;
                }
                let answer = match pending.kind {
                    RequestKind::SpawnAgent => self.delegate(agent, &pending, context).await,
                    RequestKind::AskUser | RequestKind::AskParent if context.is_main => {
                        NO_USER_FROM_MAIN.to_string()
                    }
                    // `ToolApproval` was served above and never reaches here.
                    RequestKind::AskUser | RequestKind::AskParent | RequestKind::ToolApproval => {
                        context.question_rounds += 1;
                        if context.question_rounds > self.config.max_question_rounds {
                            NO_MORE_QUESTIONS.to_string()
                        } else {
                            match self.answer_child(&context.step_id, &pending).await {
                                Some(answer) => {
                                    self.emit(OrchestratorEvent::SubagentQuestion {
                                        step_id: context.step_id.clone(),
                                        question: pending.question.clone(),
                                        answer: Some(answer.clone()),
                                    });
                                    answer
                                }
                                None if context.may_escalate => {
                                    self.emit(OrchestratorEvent::SubagentQuestion {
                                        step_id: context.step_id.clone(),
                                        question: pending.question.clone(),
                                        answer: None,
                                    });
                                    return Ok(Driven::Waiting(pending));
                                }
                                None => NO_ANSWER_AVAILABLE.to_string(),
                            }
                        }
                    }
                };
                let answer = truncate(&answer, MAX_ANSWER_BYTES);
                outcome = self
                    .bounded(
                        context.wall_time,
                        self.waiter
                            .retry(|| self.port.answer(agent, &pending.id, &answer)),
                    )
                    .await?;
            }
        })
    }

    /// One turn of the main agent, driven to completion.
    pub(crate) async fn main_turn(
        &self,
        prompt: &str,
        step_id: &str,
    ) -> Result<(TurnOutcome, TurnContext), PortError> {
        self.main_turn_shaped(prompt, step_id, None).await
    }

    /// One turn of the main agent with a [`TurnShape`] (no tools, and
    /// possibly a reply schema), driven to completion.
    pub(crate) async fn main_turn_shaped(
        &self,
        prompt: &str,
        step_id: &str,
        shape: Option<TurnShape>,
    ) -> Result<(TurnOutcome, TurnContext), PortError> {
        let _guard = self.main_turn.lock().await;
        let mut context = TurnContext::main(step_id);
        let outcome = self
            .waiter
            .retry(|| async {
                match shape.clone() {
                    Some(shape) => self.port.turn_shaped(self.agent, prompt, shape).await,
                    None => self.port.turn(self.agent, prompt).await,
                }
            })
            .await?;
        match self.drive(self.agent, outcome, &mut context).await {
            Ok(Driven::Finished(outcome)) => Ok((outcome, context)),
            Ok(Driven::Waiting(_)) => Err(PortError::new(
                "the main agent's turn is waiting on a request that cannot be answered",
            )),
            Err(ChildFail::Timeout) => Err(PortError::new("the main agent's turn timed out")),
            Err(ChildFail::Port(error)) => Err(error),
        }
    }

    /// Ask the main agent for structured output: parse the fenced JSON in its
    /// reply, with one repair retry.
    pub(crate) async fn ask_main<T: DeserializeOwned>(
        &self,
        prompt: &str,
    ) -> Result<Result<T, StructuredError>, PortError> {
        let (outcome, _) = self.main_turn(prompt, "orchestrator").await?;
        match parse_reply::<T>(&outcome.content) {
            Ok(value) => Ok(Ok(value)),
            Err(error) => {
                let repair = prompts::repair(&error.to_string(), true);
                let (outcome, _) = self.main_turn(&repair, "orchestrator").await?;
                Ok(parse_reply::<T>(&outcome.content))
            }
        }
    }

    /// Ask the main agent for a phase reply that needs no tools. No tool
    /// definitions are sent.
    ///
    /// A reply is used only when it parses *and* passes the phase's own
    /// [`check`](PhaseReply::check); a reply cut off at the output limit is
    /// never used. The attempts are bounded:
    ///
    /// - When the model reports JSON-schema output, the reply is held to the
    ///   phase's schema. A reply that cannot be used is asked for once more,
    ///   on the same path, with what was wrong. If that fails too, the fenced
    ///   path is tried once.
    /// - Otherwise the reply is read from fenced JSON, with one such retry.
    ///
    /// After that the last error is returned, unless an earlier reply failed
    /// only its check and can be used degraded
    /// ([`PhaseReply::usable_degraded`]).
    pub(crate) async fn ask_main_plain<T: PhaseReply>(
        &self,
        prompt: &str,
    ) -> Result<Result<T, StructuredError>, PortError> {
        self.ask_plain_on(self.agent, prompt).await
    }

    /// One tool-free turn of `agent`, driven to completion: the main agent's
    /// under its turn lock, any other (the auxiliary agent) directly.
    async fn turn_shaped_on(
        &self,
        agent: AgentId,
        prompt: &str,
        step_id: &str,
        shape: Option<TurnShape>,
    ) -> Result<(TurnOutcome, TurnContext), PortError> {
        if agent == self.agent {
            return self.main_turn_shaped(prompt, step_id, shape).await;
        }
        let mut context = TurnContext::main(step_id);
        let outcome = self
            .waiter
            .retry(|| async {
                match shape.clone() {
                    Some(shape) => self.port.turn_shaped(agent, prompt, shape).await,
                    None => self.port.turn(agent, prompt).await,
                }
            })
            .await?;
        match self.drive(agent, outcome, &mut context).await {
            Ok(Driven::Finished(outcome)) => Ok((outcome, context)),
            Ok(Driven::Waiting(_)) => Err(PortError::new(
                "the auxiliary agent's turn is waiting on a request that cannot be answered",
            )),
            Err(ChildFail::Timeout) => Err(PortError::new("the auxiliary agent's turn timed out")),
            Err(ChildFail::Port(error)) => Err(error),
        }
    }

    /// [`ask_main_plain`](Self::ask_main_plain) asked of `agent`, which is
    /// the main agent or the auxiliary agent on the smaller model.
    pub(crate) async fn ask_plain_on<T: PhaseReply>(
        &self,
        agent: AgentId,
        prompt: &str,
    ) -> Result<Result<T, StructuredError>, PortError> {
        /// A usable reply, or why it is not one, together with the reply
        /// itself when the orchestrator could still use it degraded.
        fn read<T: PhaseReply>(outcome: &TurnOutcome) -> Result<T, (StructuredError, Option<T>)> {
            if outcome.truncated {
                return Err((StructuredError::Truncated, None));
            }
            let reply = parse_reply::<T>(&outcome.content).map_err(|error| (error, None))?;
            match reply.check() {
                Ok(()) => Ok(reply),
                Err(error) => {
                    let degraded = reply.usable_degraded().then_some(reply);
                    Err((StructuredError::Invalid(error), degraded))
                }
            }
        }

        let no_tools = Some(TurnShape::no_tools());
        // The last unusable reply's error, when the prompt has been answered.
        let mut answered: Option<StructuredError> = None;
        // The latest reply that failed its check but could be used degraded.
        let mut degraded: Option<T> = None;
        let settle = |result: Result<T, (StructuredError, Option<T>)>, degraded: &mut Option<T>| {
            match result {
                Ok(reply) => Ok(reply),
                Err((error, usable)) => {
                    if usable.is_some() {
                        *degraded = usable;
                    }
                    Err(error)
                }
            }
        };
        // Once the retries are spent, a degraded reply is better than none.
        let last = |result: Result<T, StructuredError>, degraded: Option<T>| match result {
            Ok(reply) => Ok(reply),
            Err(error) => degraded.ok_or(error),
        };
        if self.port.supports_structured(agent).await {
            let shape = Some(TurnShape {
                tools: Some(Vec::new()),
                schema: Some(ReplySchema {
                    name: T::NAME.to_string(),
                    text: T::SCHEMA.to_string(),
                }),
            });
            let mut ask = prompt.to_string();
            for _ in 0..2 {
                // A failed constrained request is not final: the fenced path
                // below is the fallback, whatever went wrong with it.
                let Ok((outcome, _)) = self
                    .turn_shaped_on(agent, &ask, "orchestrator", shape.clone())
                    .await
                else {
                    break;
                };
                match settle(read::<T>(&outcome), &mut degraded) {
                    Ok(reply) => return Ok(Ok(reply)),
                    Err(error) => {
                        ask = prompts::repair(&error.to_string(), false);
                        answered = Some(error);
                    }
                }
            }
            // The fenced path, once: a correction when the prompt was
            // answered, the prompt itself when it never was.
            let ask = match &answered {
                Some(error) => prompts::repair(&error.to_string(), true),
                None => prompt.to_string(),
            };
            let (outcome, _) = self
                .turn_shaped_on(agent, &ask, "orchestrator", no_tools)
                .await?;
            let result = settle(read::<T>(&outcome), &mut degraded);
            return Ok(last(result, degraded));
        }
        let (outcome, _) = self
            .turn_shaped_on(agent, prompt, "orchestrator", no_tools.clone())
            .await?;
        let error = match settle(read::<T>(&outcome), &mut degraded) {
            Ok(reply) => return Ok(Ok(reply)),
            Err(error) => error,
        };
        let repair = prompts::repair(&error.to_string(), true);
        let (outcome, _) = self
            .turn_shaped_on(agent, &repair, "orchestrator", no_tools)
            .await?;
        let result = settle(read::<T>(&outcome), &mut degraded);
        Ok(last(result, degraded))
    }

    /// Answer a sub-agent's question from the session, or `None` when the
    /// orchestrator cannot.
    async fn answer_child(&self, step_id: &str, pending: &PendingRequest) -> Option<String> {
        if self.main_paused.load(Ordering::SeqCst) {
            return None;
        }
        let mut question = pending.question.clone();
        if let Some(context) = pending
            .arguments
            .get("context")
            .and_then(|context| context.as_str())
            .filter(|context| !context.trim().is_empty())
        {
            question.push_str("\n\nContext given by the sub-agent: ");
            question.push_str(context);
        }
        let prompt = prompts::fill(
            prompts::ANSWER_CHILD,
            &[("step_id", step_id), ("question", &question)],
        );
        let reply = self.ask_main::<ChildAnswer>(&prompt).await.ok()?.ok()?;
        if !reply.can_answer || reply.answer.trim().is_empty() {
            return None;
        }
        let _ = self
            .workspace
            .decide(DecisionKind::ParentAnswer, &pending.question, &reply.answer)
            .await;
        Some(reply.answer)
    }

    /// Handle a `spawn_agent` request from `parent`: run the task in a
    /// sub-agent and return its result as the tool result.
    async fn delegate(
        &self,
        parent: AgentId,
        pending: &PendingRequest,
        context: &mut TurnContext,
    ) -> String {
        let refuse = |reason: String| {
            serde_json::json!({"spawned": false, "reason": reason, "guidance": "Do the task yourself."})
                .to_string()
        };
        if context.depth >= self.config.max_depth {
            return refuse(format!(
                "sub-agent depth limit ({}) reached",
                self.config.max_depth
            ));
        }
        if context.spawned >= self.config.max_fan_out {
            return refuse(format!(
                "sub-agent fan-out limit ({}) reached for this turn",
                self.config.max_fan_out
            ));
        }
        context.spawned += 1;
        let argument = |name: &str| {
            pending
                .arguments
                .get(name)
                .and_then(|value| value.as_str())
                .map(str::trim)
                .filter(|value| !value.is_empty())
        };
        let role = argument("role").unwrap_or("assistant").to_string();
        let read_only = pending
            .arguments
            .get("read_only")
            .and_then(|value| value.as_bool())
            .unwrap_or(true);
        let step_id = format!("{}.d{}", context.step_id, context.spawned);
        let access = access_text(read_only);
        let prompt = prompts::fill(
            prompts::STEP,
            &[
                ("step_id", &step_id),
                ("role", &role),
                ("access", access),
                ("brief", ""),
                ("done", ""),
                ("title", "delegated task"),
                ("detail", &pending.question),
                ("findings", "_none_"),
                ("narrowing", ""),
            ],
        );
        let task = ChildTask {
            step_id,
            role,
            read_only,
            prompt,
            delegate: !read_only,
            may_escalate: false,
            tools: read_only.then(|| self.read_only_tools()),
            plan_step: false,
        };
        if context.is_main {
            self.main_paused.store(true, Ordering::SeqCst);
        }
        let run = self
            .run_child(parent, context.depth + 1, &task, 1, None)
            .await;
        if context.is_main {
            self.main_paused.store(false, Ordering::SeqCst);
        }
        let ChildRun::Finished(mut result) = run else {
            return refuse("the sub-agent could not finish".into());
        };
        // A dynamically delegated sub-agent is not kept for follow-ups.
        if let Some(child) = result.agent {
            self.port.retire(child).await;
        }
        result.summary = truncate(&result.summary, 4 * 1024);
        result.findings.truncate(20);
        serde_json::to_string(&result).unwrap_or_else(|_| refuse("unreadable result".into()))
    }

    fn failed(
        task: &ChildTask,
        agent: Option<AgentId>,
        status: SubagentStatus,
        summary: String,
        attempt: u32,
        first_attempt: Option<String>,
    ) -> SubagentResult {
        SubagentResult {
            step_id: task.step_id.clone(),
            role: task.role.clone(),
            agent,
            status,
            summary,
            findings: Vec::new(),
            files_touched: Vec::new(),
            open_questions: Vec::new(),
            denied_tools: Vec::new(),
            tool_calls: 0,
            tokens: 0,
            question_rounds: 0,
            attempts: attempt,
            first_attempt,
            needs_replan: None,
        }
    }

    /// Ask the kernel which tools the main agent is offered, remember them,
    /// and return the ones a plan step can name: everything offered except
    /// the calls an agent makes to its supervisor or its user.
    pub(crate) async fn refresh_offered_tools(&self) -> Vec<String> {
        let offered = self.port.offered_tool_names(self.agent).await;
        *self
            .offered
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = offered;
        self.plannable_tools()
    }

    /// The tools a plan step can name (see
    /// [`refresh_offered_tools`](Self::refresh_offered_tools)). Before the
    /// first plan this is every registered tool.
    pub(crate) fn plannable_tools(&self) -> Vec<String> {
        let offered = self
            .offered
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let names = if offered.is_empty() {
            self.port.tool_names()
        } else {
            offered
        };
        names
            .into_iter()
            .filter(|name| !COORDINATION_TOOLS.contains(&name.as_str()))
            .collect()
    }

    /// The offered tools the registry classifies read-only, plus the two
    /// supervisor calls.
    pub(crate) fn read_only_tools(&self) -> Vec<String> {
        let mut tools: Vec<String> = self
            .plannable_tools()
            .into_iter()
            .filter(|name| self.port.tool_is_read_only(name) == Some(true))
            .collect();
        for name in SUPERVISOR_TOOLS {
            if !tools.iter().any(|tool| tool == name) {
                tools.push(name.to_string());
            }
        }
        tools
    }

    /// The tools to offer for one plan step: the ones the plan names for it
    /// together with the read-only tools and the supervisor calls; for a
    /// read-only step that names none, the read-only tools; for a changing
    /// step that names none, everything.
    ///
    /// A plan names the tools a step acts with, and planners leave out what
    /// they take for granted: a step that names only `edit_file` still has
    /// to read the file it edits. Reading changes nothing, so every step may
    /// look; what it may change stays what the plan named.
    pub(crate) fn step_tools(&self, step: &PlanStep) -> Option<Vec<String>> {
        if step.tools.is_empty() {
            return (step.kind == StepKind::ReadOnly).then(|| self.read_only_tools());
        }
        let mut tools = step.tools.clone();
        for name in self.read_only_tools() {
            if !tools.contains(&name) {
                tools.push(name);
            }
        }
        Some(tools)
    }

    /// Start a sub-agent for `task` and run it until it finishes or needs the
    /// user.
    pub(crate) fn run_child<'a>(
        &'a self,
        parent: AgentId,
        depth: u32,
        task: &'a ChildTask,
        attempt: u32,
        first_attempt: Option<String>,
    ) -> BoxFuture<'a, ChildRun> {
        Box::pin(async move {
            let budget = self.config.child_budget;
            let spec = ChildSpec {
                name: format!(
                    "{}-{}-{}",
                    task.role,
                    task.step_id,
                    &uuid::Uuid::new_v4().simple().to_string()[..8]
                ),
                task: format!("step {}", task.step_id),
                read_only: task.read_only,
                max_steps: budget.max_steps,
                max_tool_calls: budget.max_tool_calls,
                turn_deadline: budget.wall_time,
                tools: task.tools.clone(),
            };
            let child = match self.port.spawn_child(parent, spec).await {
                Ok(child) => child,
                Err(error) => {
                    return ChildRun::Finished(Self::failed(
                        task,
                        None,
                        SubagentStatus::Failed,
                        format!("the sub-agent could not be started: {error}"),
                        attempt,
                        first_attempt,
                    ))
                }
            };
            // A call that needs approval pauses the sub-agent only while
            // somebody is attached who can decide it, or the approved plan
            // lists calls for its step (anything else is then refused).
            let listed =
                task.delegate && task.plan_step && self.bind_plan_step(child, &task.step_id);
            self.port
                .set_tool_approvals(child, self.approver().is_some() || listed);
            self.emit(OrchestratorEvent::SubagentStarted {
                step_id: task.step_id.clone(),
                role: task.role.clone(),
                agent: child,
                read_only: task.read_only,
            });
            let mut delegation_note = None;
            if task.delegate {
                if let Err(error) = self.port.delegate_step(parent, child, &task.step_id) {
                    // The child stays locked down; the kernel will refuse its
                    // changing calls and that is reported with the result.
                    delegation_note = Some(format!(
                        "the step was not authorised to change state: {error}"
                    ));
                }
            }
            let record = ChildRecord {
                step_id: task.step_id.clone(),
                agent: child,
                role: task.role.clone(),
                read_only: task.read_only,
                question_rounds: 0,
                tokens: 0,
                attempt,
                first_attempt,
            };
            let first = self
                .bounded(
                    Some(budget.wall_time),
                    self.waiter.retry(|| self.port.turn(child, &task.prompt)),
                )
                .await;
            let mut run = self
                .continue_child(record, depth, task.may_escalate, first)
                .await;
            if let (ChildRun::Finished(result), Some(note)) = (&mut run, delegation_note) {
                result.denied_tools.push(note);
            }
            run
        })
    }

    /// Resume a sub-agent that was waiting on the user.
    pub(crate) async fn resume_child(
        &self,
        record: ChildRecord,
        request_id: &str,
        answer: &str,
    ) -> ChildRun {
        let answer = truncate(answer, MAX_ANSWER_BYTES);
        let next = self
            .bounded(
                Some(self.config.child_budget.wall_time),
                self.waiter
                    .retry(|| self.port.answer(record.agent, request_id, &answer)),
            )
            .await;
        self.continue_child(record, 1, true, next).await
    }

    async fn continue_child(
        &self,
        mut record: ChildRecord,
        depth: u32,
        may_escalate: bool,
        outcome: Result<TurnOutcome, ChildFail>,
    ) -> ChildRun {
        let budget = self.config.child_budget;
        let task = ChildTask {
            step_id: record.step_id.clone(),
            role: record.role.clone(),
            read_only: record.read_only,
            prompt: String::new(),
            delegate: false,
            may_escalate,
            tools: None,
            plan_step: false,
        };
        let mut context = TurnContext {
            step_id: record.step_id.clone(),
            role: record.role.clone(),
            depth,
            is_main: false,
            may_escalate,
            question_rounds: record.question_rounds,
            spawned: 0,
            tool_events: Vec::new(),
            wall_time: Some(budget.wall_time),
        };
        let driven = match outcome {
            Ok(outcome) => self.drive(record.agent, outcome, &mut context).await,
            Err(fail) => Err(fail),
        };
        record.question_rounds = context.question_rounds;
        let fail = |status, summary: String| {
            let mut result = Self::failed(
                &task,
                Some(record.agent),
                status,
                summary,
                record.attempt,
                record.first_attempt.clone(),
            );
            result.question_rounds = record.question_rounds;
            result
        };
        let outcome = match driven {
            Ok(Driven::Waiting(request)) => return ChildRun::Waiting { record, request },
            Ok(Driven::Finished(outcome)) => outcome,
            Err(ChildFail::Timeout) => {
                return ChildRun::Finished(fail(
                    SubagentStatus::Timeout,
                    format!(
                        "the sub-agent did not finish within {} seconds",
                        budget.wall_time.as_secs_f32()
                    ),
                ))
            }
            Err(ChildFail::Port(error)) => {
                return ChildRun::Finished(fail(
                    SubagentStatus::Failed,
                    format!("the sub-agent's turn failed: {error}"),
                ))
            }
        };
        let tokens = record.tokens.saturating_add(outcome.tokens);
        let mut result = self
            .read_result(&task, Some(record.agent), &outcome, &context.tool_events)
            .await;
        result.tokens = tokens;
        result.question_rounds = record.question_rounds;
        result.attempts = record.attempt;
        result.first_attempt = record.first_attempt.clone();
        if outcome.llm_requests > budget.max_steps {
            result.status = SubagentStatus::BudgetExhausted;
            result.summary = format!(
                "step budget ({} model rounds) exhausted. Last output: {}",
                budget.max_steps,
                truncate(&outcome.content, 2 * 1024)
            );
        } else if tokens > budget.max_tokens {
            result.status = SubagentStatus::BudgetExhausted;
            result.summary = format!(
                "token budget ({}) exhausted after {tokens} tokens. Last output: {}",
                budget.max_tokens,
                truncate(&outcome.content, 2 * 1024)
            );
        }
        ChildRun::Finished(result)
    }

    /// Read a step result out of a finished turn. An unreadable reply is asked
    /// for once more (sub-agents only); a reply that is still prose is kept as
    /// the summary.
    pub(crate) async fn read_result(
        &self,
        task: &ChildTask,
        agent: Option<AgentId>,
        outcome: &TurnOutcome,
        tool_events: &[ToolEvent],
    ) -> SubagentResult {
        let mut reply = parse_reply::<StepReply>(&outcome.content);
        let mut tool_calls = outcome.tool_calls;
        if let (Err(error), Some(child)) = (&reply, agent) {
            let repair = prompts::repair(&error.to_string(), true);
            if let Ok(repaired) = self
                .bounded(
                    Some(self.config.child_budget.wall_time),
                    self.waiter.retry(|| self.port.turn(child, &repair)),
                )
                .await
            {
                tool_calls += repaired.tool_calls;
                reply = parse_reply::<StepReply>(&repaired.content);
            }
        }
        let structured = reply.is_ok();
        let reply = reply.unwrap_or_else(|_| StepReply {
            status: "done".into(),
            summary: outcome.content.clone(),
            ..StepReply::default()
        });
        let status = match reply.status.trim().to_ascii_lowercase().as_str() {
            "failed" => SubagentStatus::Failed,
            "blocked" => SubagentStatus::Blocked,
            _ => SubagentStatus::Done,
        };
        let mut files_touched = Vec::new();
        let mut denied_tools = Vec::new();
        for event in tool_events {
            match &event.denial {
                Some(reason) => denied_tools.push(format!("{}: {reason}", event.name)),
                None if self.port.tool_is_read_only(&event.name) != Some(true) => {
                    if let Some(path) = serde_json::from_str::<serde_json::Value>(&event.arguments)
                        .ok()
                        .and_then(|arguments| {
                            arguments
                                .get("path")
                                .and_then(|path| path.as_str())
                                .map(str::to_string)
                        })
                    {
                        files_touched.push(path);
                    }
                }
                None => {}
            }
        }
        for path in non_empty(reply.files_touched) {
            if !files_touched.contains(&path) {
                files_touched.push(path);
            }
        }
        files_touched.dedup();
        let mut open_questions = non_empty(reply.open_questions);
        if !structured {
            open_questions.push("the result was not in the requested structured form".into());
        }
        SubagentResult {
            step_id: task.step_id.clone(),
            role: task.role.clone(),
            agent,
            status,
            summary: reply.summary,
            findings: reply
                .findings
                .into_iter()
                .filter(|finding| !finding.summary.trim().is_empty())
                .collect(),
            files_touched,
            open_questions,
            denied_tools,
            tool_calls,
            tokens: outcome.tokens,
            question_rounds: 0,
            attempts: 1,
            first_attempt: None,
            needs_replan: reply
                .needs_replan
                .map(|reason| reason.trim().to_string())
                .filter(|reason| !reason.is_empty() && reason != "null"),
        }
    }

    /// The prompt for one plan step.
    pub(crate) fn step_prompt(
        &self,
        step: &PlanStep,
        role: &str,
        read_only: bool,
        narrowing: Option<&str>,
    ) -> String {
        let packet = self.workspace.step_packet(&step.id).ok().flatten();
        let (brief, done, findings) = match &packet {
            Some(packet) => (
                packet.brief.clone(),
                packet.done.clone(),
                if packet.findings.is_empty() {
                    "_none_".to_string()
                } else {
                    crate::docs::Findings {
                        items: packet.findings.clone(),
                    }
                    .body()
                },
            ),
            None => (String::new(), String::new(), "_none_".to_string()),
        };
        let narrowing = narrowing
            .map(|first| {
                format!(
                    "\n## Second attempt\n\nA first attempt at this step ended like this: {first}\nDo the smallest part of the step that still gives a useful result, and say what you left out.\n"
                )
            })
            .unwrap_or_default();
        let mut detail = step.detail.clone();
        if !read_only && !step.approved_calls.is_empty() {
            detail.push_str(
                "\n\nThe user approved these exact calls together with the plan; made with exactly these arguments they run without a further approval (any other call still needs one):\n",
            );
            for call in &step.approved_calls {
                detail.push_str(&format!("- {}\n", call.display()));
            }
        }
        prompts::fill(
            prompts::STEP,
            &[
                ("step_id", &step.id),
                ("role", role),
                ("access", access_text(read_only)),
                ("brief", &brief),
                ("done", &done),
                ("title", &step.title),
                ("detail", &detail),
                ("findings", &findings),
                ("narrowing", &narrowing),
            ],
        )
    }

    /// Run one plan step in a sub-agent, retrying once with a narrowed brief
    /// when the first attempt does not end well.
    pub(crate) async fn run_step(&self, step: &PlanStep, executing: bool) -> ChildRun {
        let read_only = step.kind == StepKind::ReadOnly;
        let role = if step.role.trim().is_empty() {
            if read_only {
                "researcher"
            } else {
                "implementer"
            }
        } else {
            step.role.trim()
        };
        let task = |narrowing: Option<&str>| ChildTask {
            step_id: step.id.clone(),
            role: role.to_string(),
            read_only,
            prompt: self.step_prompt(step, role, read_only, narrowing),
            delegate: executing && !read_only,
            may_escalate: true,
            tools: self.step_tools(step),
            plan_step: true,
        };
        let first_task = task(None);
        let run = self.run_child(self.agent, 1, &first_task, 1, None).await;
        self.settle(step, run, executing).await
    }

    /// Apply the retry rule to a finished run.
    pub(crate) async fn settle(&self, step: &PlanStep, run: ChildRun, executing: bool) -> ChildRun {
        let ChildRun::Finished(result) = run else {
            return run;
        };
        if result.status == SubagentStatus::Done || result.attempts >= 2 {
            return ChildRun::Finished(result);
        }
        self.emit(OrchestratorEvent::SubagentFinished {
            result: result.clone(),
        });
        if let Some(child) = result.agent {
            self.port.retire(child).await;
        }
        let first = format!("{:?}: {}", result.status, truncate(&result.summary, 1024));
        let read_only = step.kind == StepKind::ReadOnly;
        let role = result.role.clone();
        let task = ChildTask {
            step_id: step.id.clone(),
            role: role.clone(),
            read_only,
            prompt: self.step_prompt(step, &role, read_only, Some(&first)),
            delegate: executing && !read_only,
            may_escalate: true,
            tools: self.step_tools(step),
            plan_step: true,
        };
        self.run_child(self.agent, 1, &task, 2, Some(first)).await
    }

    /// Run one plan step on the main agent itself (light mode).
    pub(crate) async fn run_step_inline(&self, step: &PlanStep) -> SubagentResult {
        let read_only = step.kind == StepKind::ReadOnly;
        let task = ChildTask {
            step_id: step.id.clone(),
            role: "orchestrator".into(),
            read_only,
            prompt: self.step_prompt(step, "orchestrator", read_only, None),
            delegate: false,
            may_escalate: false,
            tools: None,
            plan_step: true,
        };
        // The calls the approved plan lists for this step are answered for
        // the main agent while it works the step, attached approver or not.
        let listed = !read_only && self.bind_plan_step(self.agent, &step.id);
        if listed {
            self.port.set_tool_approvals(self.agent, true);
        }
        let turn = self.main_turn(&task.prompt, &step.id).await;
        if listed {
            self.port
                .set_tool_approvals(self.agent, self.approver().is_some());
        }
        match turn {
            Ok((outcome, context)) => {
                self.read_result(&task, None, &outcome, &context.tool_events)
                    .await
            }
            Err(error) => Self::failed(
                &task,
                None,
                SubagentStatus::Failed,
                format!("the step's turn failed: {error}"),
                1,
                None,
            ),
        }
    }
}

/// Calls a supervised sub-agent can always make to its orchestrator.
const SUPERVISOR_TOOLS: [&str; 2] = ["ask_parent", "spawn_agent"];
/// Calls an agent makes to its supervisor or its user. They are not work a
/// plan step can be made of, so a plan never names them: a step always has
/// the supervisor calls, and questions for the user go through the
/// orchestrator.
pub(crate) const COORDINATION_TOOLS: [&str; 3] = ["ask_user", "ask_parent", "spawn_agent"];

pub(crate) fn access_text(read_only: bool) -> &'static str {
    if read_only {
        "You can only read. The kernel refuses every tool that changes anything, so do not try; report what would need to change instead."
    } else {
        "The plan is approved for this step. Change only what this step calls for. Some tools still need their own approval; if the kernel refuses a call, report it instead of working around it."
    }
}
