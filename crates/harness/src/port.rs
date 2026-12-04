//! The orchestrator's view of the kernel.
//!
//! [`KernelPort`] is the whole surface the orchestrator needs: turns, gated
//! tool calls, durable per-agent storage, the run-mode boundary and sub-agent
//! lifecycle. [`InProcessKernel`] implements it over an in-process
//! `AgentKernelImpl` using only the kernel's public API. A wire- or SDK-backed
//! implementation can be added without touching the orchestrator.

use std::sync::Arc;
use std::time::Duration;

use kernel::execution::{StreamEvent, ToolGateDecision};
use kernel::resources::ResourceBroker;
use kernel::supervisor::{SubagentSpec, TurnLimits};
use kernel::tools::ToolAuthorizationError;
use kernel::AgentKernelImpl;

/// Kernel agent identifier.
pub type AgentId = uuid::Uuid;

/// A failure reported by the kernel.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct PortError(pub String);

impl PortError {
    fn from_display(error: impl std::fmt::Display) -> Self {
        Self(error.to_string())
    }
}

/// Which tool paused a turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestKind {
    /// `ask_user`: a question for the user.
    AskUser,
    /// `ask_parent`: a sub-agent's question for its orchestrator.
    AskParent,
    /// `spawn_agent`: a request to delegate a task to a sub-agent.
    SpawnAgent,
}

/// A paused turn's request, waiting for an answer.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingRequest {
    /// Identifier to answer with.
    pub id: String,
    /// The tool that paused the turn.
    pub kind: RequestKind,
    /// The question (for `spawn_agent`: the task).
    pub question: String,
    /// Suggested answers, possibly empty.
    pub choices: Vec<String>,
    /// The tool call's full arguments.
    pub arguments: serde_json::Value,
}

/// One tool call observed during a turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolEvent {
    /// Tool name.
    pub name: String,
    /// Arguments as JSON text.
    pub arguments: String,
    /// `None` when the gate admitted the call; otherwise why it did not run.
    pub denial: Option<String>,
}

/// What one agent turn produced.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TurnOutcome {
    /// The agent's final text (or a waiting notice when `pending` is set).
    pub content: String,
    /// Tool calls made so far in the turn.
    pub tool_calls: usize,
    /// Provider tokens used so far in the turn.
    pub tokens: u32,
    /// Model requests made so far in the turn.
    pub llm_requests: u32,
    /// Set when the turn paused on a request.
    pub pending: Option<PendingRequest>,
    /// Tool calls observed, in order.
    pub tool_events: Vec<ToolEvent>,
}

/// Result of one gated tool call made on an agent's behalf.
#[derive(Debug, Clone, PartialEq)]
pub enum ToolOutcome {
    /// The gate admitted the call and the tool succeeded.
    Success(serde_json::Value),
    /// The gate admitted the call and the tool failed.
    Failed(String),
    /// The gate refused the call.
    Denied(String),
}

/// What to start a sub-agent with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildSpec {
    /// Agent name.
    pub name: String,
    /// One-line task.
    pub task: String,
    /// Read-only permission profile.
    pub read_only: bool,
    /// Model rounds allowed per turn.
    pub max_steps: u32,
    /// Tool calls allowed per turn (0 keeps the kernel default).
    pub max_tool_calls: u32,
    /// Wall-clock budget per turn.
    pub turn_deadline: Duration,
}

/// The kernel surface the orchestrator runs against.
#[async_trait::async_trait]
pub trait KernelPort: Send + Sync {
    /// The conversation id of `agent`'s turns.
    async fn conversation_id(&self, agent: AgentId) -> Result<String, PortError>;
    /// Run one turn of `agent` through the kernel's normal message path.
    async fn turn(&self, agent: AgentId, message: &str) -> Result<TurnOutcome, PortError>;
    /// Answer a paused turn's request and resume it.
    async fn answer(
        &self,
        agent: AgentId,
        request_id: &str,
        answer: &str,
    ) -> Result<TurnOutcome, PortError>;
    /// Mark `agent` as supervised: its `spawn_agent` and `ask_parent` calls
    /// pause the turn so the orchestrator can serve them.
    fn supervise(&self, agent: AgentId, supervised: bool);
    /// Make one tool call as `agent`, through the syscall gate.
    async fn call_tool(
        &self,
        agent: AgentId,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<ToolOutcome, PortError>;
    /// The registry's side-effect classification of a tool; `None` if unknown.
    fn tool_is_read_only(&self, name: &str) -> Option<bool>;
    /// Names of every registered tool, sorted.
    fn tool_names(&self) -> Vec<String>;

    /// Read a durable per-agent value.
    fn kv_get(&self, agent: AgentId, key: &str) -> Result<Option<String>, PortError>;
    /// Write a durable per-agent value.
    fn kv_put(&self, agent: AgentId, key: &str, value: &str) -> Result<(), PortError>;
    /// Keys stored for `agent` that start with `prefix`, sorted.
    fn kv_list(&self, agent: AgentId, prefix: &str) -> Result<Vec<String>, PortError>;
    /// Mirror a session document into the agent's workspace. Returns whether
    /// a workspace existed to mirror into.
    fn mirror_file(&self, agent: AgentId, name: &str, content: &str) -> Result<bool, PortError>;

    /// Lock `agent` down: only read-only tools until a plan is approved.
    fn enter_research(&self, agent: AgentId, conversation: &str) -> Result<(), PortError>;
    /// Tell the kernel the conversation's current plan.
    fn record_plan(
        &self,
        agent: AgentId,
        conversation: &str,
        plan_version: u64,
        digest: &str,
    ) -> Result<(), PortError>;
    /// Record the user's approval of exactly this plan.
    fn approve_plan(
        &self,
        agent: AgentId,
        conversation: &str,
        plan_version: u64,
        digest: &str,
    ) -> Result<(), PortError>;
    /// Revoke the plan approval.
    fn revoke_approval(&self, agent: AgentId);
    /// Whether the kernel currently holds an approval for exactly this plan.
    fn plan_approved(&self, agent: AgentId, plan_version: u64, digest: &str) -> bool;
    /// Let `child` change state for one step of `parent`'s approved plan.
    fn delegate_step(
        &self,
        parent: AgentId,
        child: AgentId,
        step_id: &str,
    ) -> Result<(), PortError>;

    /// Start a supervised sub-agent of `parent`.
    async fn spawn_child(&self, parent: AgentId, spec: ChildSpec) -> Result<AgentId, PortError>;
    /// Stop a sub-agent that is no longer needed.
    async fn retire(&self, agent: AgentId);
}

/// [`KernelPort`] over an in-process kernel.
#[derive(Clone)]
pub struct InProcessKernel {
    kernel: Arc<AgentKernelImpl>,
}

impl InProcessKernel {
    /// Wrap an in-process kernel.
    pub fn new(kernel: Arc<AgentKernelImpl>) -> Self {
        Self { kernel }
    }

    /// The wrapped kernel.
    pub fn kernel(&self) -> &Arc<AgentKernelImpl> {
        &self.kernel
    }

    async fn collect(
        &self,
        agent: AgentId,
        run: impl std::future::Future<
            Output = Result<kernel::execution::AgentOutput, kernel::KernelError>,
        >,
        mut events: tokio::sync::mpsc::Receiver<StreamEvent>,
    ) -> Result<TurnOutcome, PortError> {
        let drain = async {
            let mut tool_events = Vec::new();
            let mut arguments = std::collections::VecDeque::new();
            while let Some(event) = events.recv().await {
                match event {
                    StreamEvent::ToolCallStarted {
                        arguments: text, ..
                    } => arguments.push_back(text),
                    StreamEvent::ToolCallResult { name, receipt, .. } => {
                        tool_events.push(ToolEvent {
                            name,
                            arguments: arguments.pop_front().unwrap_or_default(),
                            denial: match receipt.decision {
                                ToolGateDecision::Allowed => None,
                                ToolGateDecision::Denied { reason }
                                | ToolGateDecision::NotEvaluated { reason } => Some(reason),
                            },
                        });
                    }
                    _ => {}
                }
            }
            tool_events
        };
        let (output, tool_events) = tokio::join!(run, drain);
        let output = output.map_err(PortError::from_display)?;
        let pending = self.kernel.pending_user_question(agent).map(|question| {
            let kind = match question.tool.as_str() {
                "ask_parent" => RequestKind::AskParent,
                "spawn_agent" => RequestKind::SpawnAgent,
                _ => RequestKind::AskUser,
            };
            PendingRequest {
                id: question.id,
                kind,
                question: question.question,
                choices: question.choices,
                arguments: serde_json::from_str(&question.arguments)
                    .unwrap_or(serde_json::Value::Null),
            }
        });
        Ok(TurnOutcome {
            content: output.content,
            tool_calls: output.tool_calls_made,
            tokens: output.tokens_used,
            llm_requests: output.usage.llm_requests,
            pending,
            tool_events,
        })
    }
}

#[async_trait::async_trait]
impl KernelPort for InProcessKernel {
    async fn conversation_id(&self, agent: AgentId) -> Result<String, PortError> {
        self.kernel
            .agent_conversation_id(agent)
            .await
            .map_err(PortError::from_display)
    }

    async fn turn(&self, agent: AgentId, message: &str) -> Result<TurnOutcome, PortError> {
        let (sender, receiver) = tokio::sync::mpsc::channel(256);
        let request_id = uuid::Uuid::new_v4().to_string();
        let run = async {
            let result = self
                .kernel
                .send_message_stream(agent, message, &request_id, sender)
                .await;
            result
        };
        self.collect(agent, run, receiver).await
    }

    async fn answer(
        &self,
        agent: AgentId,
        request_id: &str,
        answer: &str,
    ) -> Result<TurnOutcome, PortError> {
        let (sender, receiver) = tokio::sync::mpsc::channel(256);
        let run = async {
            let result = self
                .kernel
                .answer_user_question_stream(agent, request_id, answer, sender)
                .await;
            result
        };
        self.collect(agent, run, receiver).await
    }

    fn supervise(&self, agent: AgentId, supervised: bool) {
        self.kernel.set_supervised(agent, supervised);
    }

    async fn call_tool(
        &self,
        agent: AgentId,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<ToolOutcome, PortError> {
        let (prepared, _slot) = match self
            .kernel
            .tool_registry
            .authorize_and_acquire_call(&self.kernel.syscall_gate, agent, name, &arguments)
            .await
        {
            Ok(admitted) => admitted,
            Err(ToolAuthorizationError::Denied(denial)) => {
                return Ok(ToolOutcome::Denied(denial.message()))
            }
            Err(ToolAuthorizationError::InvalidDeclaration(error)) => {
                return Ok(ToolOutcome::Failed(error))
            }
        };
        Ok(
            match self.kernel.resource_broker.execute(prepared.request).await {
                Ok(response) if response.success => ToolOutcome::Success(response.data),
                Ok(response) => ToolOutcome::Failed(response.error.unwrap_or_default()),
                Err(error) => ToolOutcome::Failed(error.to_string()),
            },
        )
    }

    fn tool_is_read_only(&self, name: &str) -> Option<bool> {
        self.kernel.tool_registry.is_read_only(name)
    }

    fn tool_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .kernel
            .tool_registry
            .binding_catalog()
            .into_keys()
            .collect();
        names.sort();
        names
    }

    fn kv_get(&self, agent: AgentId, key: &str) -> Result<Option<String>, PortError> {
        self.kernel
            .context_manager
            .kv_get(agent, key)
            .map_err(PortError::from_display)
    }

    fn kv_put(&self, agent: AgentId, key: &str, value: &str) -> Result<(), PortError> {
        self.kernel
            .context_manager
            .kv_put(agent, key, value)
            .map_err(PortError::from_display)
    }

    fn kv_list(&self, agent: AgentId, prefix: &str) -> Result<Vec<String>, PortError> {
        Ok(self
            .kernel
            .context_manager
            .kv_list(agent)
            .map_err(PortError::from_display)?
            .into_iter()
            .filter(|key| key.starts_with(prefix))
            .collect())
    }

    fn mirror_file(&self, agent: AgentId, name: &str, content: &str) -> Result<bool, PortError> {
        self.kernel
            .mirror_session_file(agent, name, content)
            .map(|path| path.is_some())
            .map_err(PortError::from_display)
    }

    fn enter_research(&self, agent: AgentId, conversation: &str) -> Result<(), PortError> {
        self.kernel
            .enter_research_mode(agent, conversation)
            .map_err(PortError::from_display)
    }

    fn record_plan(
        &self,
        agent: AgentId,
        conversation: &str,
        plan_version: u64,
        digest: &str,
    ) -> Result<(), PortError> {
        self.kernel
            .record_plan(agent, conversation, plan_version, digest)
            .map_err(PortError::from_display)
    }

    fn approve_plan(
        &self,
        agent: AgentId,
        conversation: &str,
        plan_version: u64,
        digest: &str,
    ) -> Result<(), PortError> {
        self.kernel
            .approve_plan(agent, conversation, plan_version, digest)
            .map_err(PortError::from_display)
    }

    fn revoke_approval(&self, agent: AgentId) {
        self.kernel.revoke_plan_approval(agent);
    }

    fn plan_approved(&self, agent: AgentId, plan_version: u64, digest: &str) -> bool {
        self.kernel.run_mode(agent).is_some_and(|status| {
            status.approved
                && status
                    .plan
                    .is_some_and(|plan| plan.plan_version == plan_version && plan.digest == digest)
        })
    }

    fn delegate_step(
        &self,
        parent: AgentId,
        child: AgentId,
        step_id: &str,
    ) -> Result<(), PortError> {
        self.kernel
            .delegate_plan_step(parent, child, step_id)
            .map_err(PortError::from_display)
    }

    async fn spawn_child(&self, parent: AgentId, spec: ChildSpec) -> Result<AgentId, PortError> {
        let child = self
            .kernel
            .spawn_supervised_agent(
                parent,
                SubagentSpec {
                    name: spec.name,
                    task: spec.task,
                    read_only: spec.read_only,
                    drop_capabilities: Vec::new(),
                },
            )
            .await
            .map_err(PortError::from_display)?;
        let limits = TurnLimits {
            max_steps: Some(spec.max_steps.max(1)),
            max_tool_calls: (spec.max_tool_calls > 0).then_some(spec.max_tool_calls),
            deadline: (!spec.turn_deadline.is_zero()).then_some(spec.turn_deadline),
        };
        if let Err(error) = self.kernel.set_agent_turn_limits(child, limits).await {
            let _ = self.kernel.kill_agent(child).await;
            return Err(PortError::from_display(error));
        }
        Ok(child)
    }

    async fn retire(&self, agent: AgentId) {
        self.kernel.set_supervised(agent, false);
        let _ = self.kernel.kill_agent(agent).await;
    }
}
