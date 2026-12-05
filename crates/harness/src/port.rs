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
#[error("{message}")]
pub struct PortError {
    /// What went wrong.
    pub message: String,
    /// Set when the failure is a rate limit or an exhausted quota window and
    /// the kernel knows when the request can be retried: how long from now.
    pub retry_after: Option<Duration>,
}

impl PortError {
    /// A failure that is not worth retrying.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retry_after: None,
        }
    }

    fn from_display(error: impl std::fmt::Display) -> Self {
        Self::new(error.to_string())
    }
}

/// What one turn offers the model, when it differs from the default.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TurnShape {
    /// Names of the tools to offer; `None` offers the agent's usual set and
    /// an empty list offers none.
    pub tools: Option<Vec<String>>,
    /// The schema the reply must conform to. Only with an empty tool list,
    /// and only when [`KernelPort::supports_structured`] says the agent's
    /// model can do it.
    pub schema: Option<ReplySchema>,
}

/// A JSON schema a reply is held to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplySchema {
    /// Schema name sent to the provider.
    pub name: String,
    /// The schema as JSON text, properties in the order the reply should
    /// give them.
    pub text: String,
}

impl TurnShape {
    /// A turn that offers no tools.
    pub fn no_tools() -> Self {
        Self {
            tools: Some(Vec::new()),
            schema: None,
        }
    }
}

/// What to start an independent verifier with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierSpec {
    /// Agent name.
    pub name: String,
    /// Provider to run on; `None` uses the parent's.
    pub provider: Option<String>,
    /// Model the provider must serve; `None` accepts whatever it serves.
    pub model: Option<String>,
    /// Model rounds allowed per turn.
    pub max_steps: u32,
    /// Tool calls allowed per turn (0 keeps the kernel default).
    pub max_tool_calls: u32,
    /// Wall-clock budget per turn.
    pub turn_deadline: Duration,
    /// Tools offered to the verifier's model.
    pub tools: Vec<String>,
}

/// One tool call as recorded in a turn's signed receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptCall {
    /// Provider-assigned call id.
    pub call_id: String,
    /// Tool name.
    pub name: String,
    /// Whether the gate admitted the call.
    pub allowed: bool,
    /// `sha256:<hex>` of the argument text.
    pub arguments_digest: String,
    /// `sha256:<hex>` of the result text.
    pub result_digest: String,
}

/// The signed receipt of one turn, as far as the orchestrator needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnReceipt {
    /// Receipt id.
    pub receipt_id: String,
    /// Provider that served the turn.
    pub provider_id: String,
    /// Model that served the turn.
    pub model_id: String,
    /// The turn's tool calls.
    pub tool_calls: Vec<ReceiptCall>,
    /// Paths the kernel recorded as changed in the turn.
    pub files_changed: Vec<String>,
}

/// A signed verification record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRecord {
    /// The record's id.
    pub record_id: String,
    /// `sha256:<hex>` of `bytes`.
    pub record_hash: String,
    /// The canonical signed envelope.
    pub bytes: Vec<u8>,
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
    /// The gate needs an exact approval for one tool call before it runs.
    ToolApproval,
}

/// The call a turn paused on because the gate needs an approval for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalCall {
    /// The tool the agent called.
    pub tool: String,
    /// The call's arguments as observers may see them (JSON text, with the
    /// values the kernel masks replaced by digests).
    pub arguments: String,
    /// The approval level the tool's declaration requires.
    pub policy: kernel::tools::ApprovalPolicy,
}

/// The decision on a paused tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecision {
    /// Run the call once. `level` is the approval level the approver holds;
    /// the kernel refuses a level below what the tool requires.
    Approved {
        /// The approver's level.
        level: kernel::tools::ApprovalPolicy,
    },
    /// Do not run the call; the model is told why.
    Denied {
        /// Why.
        reason: String,
    },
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
    /// For [`RequestKind::ToolApproval`]: the call waiting for a decision.
    pub approval: Option<ApprovalCall>,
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
    /// Provider-assigned call id.
    pub call_id: String,
    /// `sha256:<hex>` of the full result text.
    pub result_digest: String,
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
    /// The request id the turn (and its receipt) is recorded under.
    pub request_id: String,
    /// The final reply was cut off at the output-token limit.
    pub truncated: bool,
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
    /// Tools offered to the sub-agent's model; `None` offers everything the
    /// gate could admit. This trims the prompt only.
    pub tools: Option<Vec<String>>,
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
    /// Decide the tool call `agent`'s turn paused on and resume the turn. An
    /// approval becomes the kernel's exact, single-use grant for that one
    /// call of that one agent; nothing else is granted.
    async fn answer_approval(
        &self,
        _agent: AgentId,
        _request_id: &str,
        _decision: ApprovalDecision,
    ) -> Result<TurnOutcome, PortError> {
        Err(PortError::new("this port cannot answer tool approvals"))
    }
    /// [`answer_approval`](Self::answer_approval) for a decision taken from
    /// an approved plan rather than asked of the user: `source` names the
    /// plan approval and is recorded with the call in the turn's receipt.
    /// The default records nothing beyond the decision.
    async fn answer_approval_from(
        &self,
        agent: AgentId,
        request_id: &str,
        decision: ApprovalDecision,
        source: &str,
    ) -> Result<TurnOutcome, PortError> {
        let _ = source;
        self.answer_approval(agent, request_id, decision).await
    }
    /// Let `agent`'s turns pause on a call that needs approval (`true`), or
    /// have such calls refused outright (`false`, the default).
    fn set_tool_approvals(&self, _agent: AgentId, _enabled: bool) {}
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
    /// The approval level a tool's security declaration requires; `None`
    /// when the tool is unknown. The default knows no tool.
    fn tool_approval_policy(&self, name: &str) -> Option<kernel::tools::ApprovalPolicy> {
        let _ = name;
        None
    }
    /// Names of every registered tool, sorted.
    fn tool_names(&self) -> Vec<String>;
    /// Names of the tools `agent`'s model is actually offered, sorted: the
    /// executor's own offer filter. The default is every registered tool.
    async fn offered_tool_names(&self, agent: AgentId) -> Vec<String> {
        let _ = agent;
        self.tool_names()
    }
    /// Give `agent` a system prompt for its role. The default does nothing.
    async fn set_system_prompt(&self, agent: AgentId, prompt: &str) -> Result<(), PortError> {
        let _ = (agent, prompt);
        Ok(())
    }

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

    /// Run one turn with a [`TurnShape`]. It goes through the same
    /// admission, budget, rate-limit and receipt path as [`turn`](Self::turn).
    /// The default ignores the shape.
    async fn turn_shaped(
        &self,
        agent: AgentId,
        message: &str,
        shape: TurnShape,
    ) -> Result<TurnOutcome, PortError> {
        let _ = shape;
        self.turn(agent, message).await
    }
    /// Whether `agent`'s model reports JSON-schema constrained output.
    async fn supports_structured(&self, agent: AgentId) -> bool {
        let _ = agent;
        false
    }
    /// Start an independent verifier of `parent`'s work: a fresh
    /// conversation, read-only, locked down, with no supervisor.
    async fn spawn_verifier(
        &self,
        parent: AgentId,
        spec: VerifierSpec,
    ) -> Result<AgentId, PortError> {
        let _ = (parent, spec);
        Err(PortError::new("this kernel port cannot start a verifier"))
    }
    /// Start a tool-less, read-only agent of `parent` on `provider`, the
    /// smaller auxiliary model, for routine requests such as triage. Its
    /// turns go through the same admission, budgets and receipts as any
    /// other. The default starts it as a verifier offered no tools.
    async fn spawn_auxiliary(&self, parent: AgentId, provider: &str) -> Result<AgentId, PortError> {
        self.spawn_verifier(
            parent,
            VerifierSpec {
                name: "auxiliary".into(),
                provider: Some(provider.to_string()),
                model: None,
                max_steps: 2,
                max_tool_calls: 0,
                turn_deadline: Duration::from_secs(120),
                tools: Vec::new(),
            },
        )
        .await
    }
    /// Let verifier `child` run the done-contract's commands of `parent`'s
    /// approved plan. Refused unless that approval is in force.
    fn grant_verification_commands(
        &self,
        parent: AgentId,
        child: AgentId,
    ) -> Result<(), PortError> {
        let _ = (parent, child);
        Err(PortError::new(
            "this kernel port cannot grant verification commands",
        ))
    }
    /// Approve exactly one `run_command` call of `agent` (single use).
    fn approve_command(
        &self,
        agent: AgentId,
        arguments: &serde_json::Value,
    ) -> Result<(), PortError> {
        let _ = (agent, arguments);
        Err(PortError::new("this kernel port cannot approve commands"))
    }
    /// The signed receipt of one of `agent`'s turns, verified against the
    /// installation key. `None` when there is none.
    fn turn_receipt(
        &self,
        agent: AgentId,
        request_id: &str,
    ) -> Result<Option<TurnReceipt>, PortError> {
        let _ = (agent, request_id);
        Ok(None)
    }
    /// Paths the kernel's receipts record as changed by `agent`, oldest
    /// first, without duplicates.
    fn receipt_files_changed(&self, agent: AgentId) -> Result<Vec<String>, PortError> {
        let _ = agent;
        Ok(Vec::new())
    }
    /// Sign a verification record for `agent`'s run with the installation
    /// receipt key.
    fn sign_verification(
        &self,
        agent: AgentId,
        record: kernel::receipt::VerificationRecord,
    ) -> Result<SignedRecord, PortError> {
        let _ = (agent, record);
        Err(PortError::new(
            "this kernel port cannot sign verification records",
        ))
    }
}

/// [`KernelPort`] over an in-process kernel.
#[derive(Clone)]
pub struct InProcessKernel {
    kernel: Arc<AgentKernelImpl>,
}

impl InProcessKernel {
    /// Decide a paused call and resume the turn; `source` (a plan approval)
    /// is recorded with the call when given.
    async fn answer_approval_sourced(
        &self,
        agent: AgentId,
        request_id: &str,
        decision: ApprovalDecision,
        source: Option<String>,
    ) -> Result<TurnOutcome, PortError> {
        use kernel::execution::ToolApprovalDecision;
        let (decision, level) = match decision {
            ApprovalDecision::Approved { level } => (ToolApprovalDecision::Approved, level),
            ApprovalDecision::Denied { reason } => (
                ToolApprovalDecision::Denied { reason },
                kernel::tools::ApprovalPolicy::None,
            ),
        };
        let (sender, receiver) = tokio::sync::mpsc::channel(256);
        let run = async {
            let result = self
                .kernel
                .answer_tool_approval_from(agent, request_id, decision, level, source, Some(sender))
                .await;
            result
        };
        self.collect(agent, "", run, receiver).await
    }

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
        request_id: &str,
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
                            call_id: receipt.call_id,
                            result_digest: receipt.result_digest,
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
        let output = output.map_err(|error| self.kernel_error(error))?;
        let pending = self.kernel.pending_user_question(agent).map(|question| {
            let kind = match question.tool.as_str() {
                "ask_parent" => RequestKind::AskParent,
                "spawn_agent" => RequestKind::SpawnAgent,
                kernel::execution::TOOL_APPROVAL_PAUSE => RequestKind::ToolApproval,
                _ => RequestKind::AskUser,
            };
            let approval = (kind == RequestKind::ToolApproval).then(|| ApprovalCall {
                tool: question.target_tool.clone(),
                arguments: question.arguments.clone(),
                policy: question
                    .approval_policy
                    .unwrap_or(kernel::tools::ApprovalPolicy::User),
            });
            PendingRequest {
                id: question.id,
                kind,
                question: question.question,
                choices: question.choices,
                arguments: serde_json::from_str(&question.arguments)
                    .unwrap_or(serde_json::Value::Null),
                approval,
            }
        });
        Ok(TurnOutcome {
            content: output.content,
            tool_calls: output.tool_calls_made,
            tokens: output.tokens_used,
            llm_requests: output.usage.llm_requests,
            pending,
            tool_events,
            request_id: request_id.to_string(),
            truncated: output.truncated,
        })
    }

    /// A kernel failure, with the wait until a retry can succeed when the
    /// kernel knows it: the end of an exhausted quota window, or a
    /// provider's retry-after.
    fn kernel_error(&self, error: kernel::KernelError) -> PortError {
        use kernel::rate_limit::RateLimitError;
        let retry_after = match &error {
            kernel::KernelError::RateLimit(RateLimitError::QuotaExhausted {
                retry_at_unix_ms,
                ..
            }) => Some(Duration::from_millis(
                retry_at_unix_ms
                    .saturating_sub(self.kernel.quota_clock.now_unix_millis())
                    .max(1),
            )),
            kernel::KernelError::Connector(kernel::ConnectorError::RateLimited(limit)) => {
                limit.retry_after_ms.map(Duration::from_millis)
            }
            _ => None,
        };
        PortError {
            message: error.to_string(),
            retry_after,
        }
    }

    fn verified_receipt(&self, bytes: &[u8]) -> Result<kernel::receipt::RunReceipt, PortError> {
        let key = self
            .kernel
            .receipt_public_key()
            .map_err(PortError::from_display)?;
        kernel::receipt::verify_receipt(bytes, &[key])
            .map(|verified| verified.receipt)
            .map_err(PortError::from_display)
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
        self.collect(agent, &request_id, run, receiver).await
    }

    async fn turn_shaped(
        &self,
        agent: AgentId,
        message: &str,
        shape: TurnShape,
    ) -> Result<TurnOutcome, PortError> {
        let (sender, receiver) = tokio::sync::mpsc::channel(256);
        let request_id = uuid::Uuid::new_v4().to_string();
        let structured = match shape.schema {
            Some(schema) => Some(
                kernel::connector::StructuredOutput::from_ordered_text(schema.name, &schema.text)
                    .map_err(|error| {
                    PortError::new(format!("the reply schema is not valid JSON: {error}"))
                })?,
            ),
            None => None,
        };
        let shape = kernel::execution::TurnShape {
            tools: shape.tools,
            structured,
        };
        let run = async {
            let result = self
                .kernel
                .send_message_shaped(agent, message, &request_id, shape, sender)
                .await;
            result
        };
        self.collect(agent, &request_id, run, receiver).await
    }

    async fn supports_structured(&self, agent: AgentId) -> bool {
        self.kernel
            .agent_supports_structured_output(agent)
            .await
            .unwrap_or(false)
    }

    async fn offered_tool_names(&self, agent: AgentId) -> Vec<String> {
        match self.kernel.agent_offered_tool_names(agent).await {
            Ok(names) => names,
            Err(_) => self.tool_names(),
        }
    }

    async fn set_system_prompt(&self, agent: AgentId, prompt: &str) -> Result<(), PortError> {
        self.kernel
            .set_agent_system_prompt(agent, prompt)
            .await
            .map_err(PortError::from_display)
    }

    async fn spawn_verifier(
        &self,
        parent: AgentId,
        spec: VerifierSpec,
    ) -> Result<AgentId, PortError> {
        let child = self
            .kernel
            .spawn_verifier_agent(
                parent,
                kernel::supervisor::VerifierSpec {
                    name: spec.name,
                    task: "verify the done-contract".into(),
                    llm_provider: spec.provider,
                    model: spec.model,
                },
            )
            .await
            .map_err(PortError::from_display)?;
        let limits = TurnLimits {
            max_steps: Some(spec.max_steps.max(1)),
            max_tool_calls: (spec.max_tool_calls > 0).then_some(spec.max_tool_calls),
            deadline: (!spec.turn_deadline.is_zero()).then_some(spec.turn_deadline),
        };
        let configure = async {
            self.kernel.set_agent_turn_limits(child, limits).await?;
            self.kernel
                .set_agent_offered_tools(child, Some(spec.tools))
                .await
        };
        if let Err(error) = configure.await {
            let _ = self.kernel.kill_agent(child).await;
            return Err(PortError::from_display(error));
        }
        Ok(child)
    }

    fn grant_verification_commands(
        &self,
        parent: AgentId,
        child: AgentId,
    ) -> Result<(), PortError> {
        self.kernel
            .grant_verification_commands(parent, child)
            .map_err(PortError::from_display)
    }

    fn approve_command(
        &self,
        agent: AgentId,
        arguments: &serde_json::Value,
    ) -> Result<(), PortError> {
        self.kernel
            .approve_tool_call(
                agent,
                "run_command",
                arguments,
                kernel::tools::ApprovalPolicy::User,
            )
            .map_err(PortError::from_display)
    }

    fn turn_receipt(
        &self,
        agent: AgentId,
        request_id: &str,
    ) -> Result<Option<TurnReceipt>, PortError> {
        let Some(bytes) = self
            .kernel
            .receipt_for_request(agent, request_id)
            .map_err(PortError::from_display)?
        else {
            return Ok(None);
        };
        let receipt = self.verified_receipt(&bytes)?;
        Ok(Some(TurnReceipt {
            receipt_id: receipt.receipt_id,
            provider_id: receipt.provider_id,
            model_id: receipt.model_id,
            tool_calls: receipt
                .tool_calls
                .into_iter()
                .map(|call| ReceiptCall {
                    allowed: call.decision == "allowed",
                    call_id: call.call_id,
                    name: call.name,
                    arguments_digest: call.arguments_digest,
                    result_digest: call.result_digest,
                })
                .collect(),
            files_changed: receipt
                .files_changed
                .into_iter()
                .map(|change| change.path)
                .collect(),
        }))
    }

    fn receipt_files_changed(&self, agent: AgentId) -> Result<Vec<String>, PortError> {
        let mut paths: Vec<String> = Vec::new();
        let entries = self
            .kernel
            .list_receipts(agent, &kernel::receipt::ReceiptRange::default())
            .map_err(PortError::from_display)?;
        for entry in entries {
            let bytes = self
                .kernel
                .export_receipt(&entry.receipt_id)
                .map_err(PortError::from_display)?;
            for change in self.verified_receipt(&bytes)?.files_changed {
                if !paths.contains(&change.path) {
                    paths.push(change.path);
                }
            }
        }
        Ok(paths)
    }

    fn sign_verification(
        &self,
        agent: AgentId,
        record: kernel::receipt::VerificationRecord,
    ) -> Result<SignedRecord, PortError> {
        let signed = self
            .kernel
            .sign_verification_record(agent, record)
            .map_err(PortError::from_display)?;
        Ok(SignedRecord {
            record_id: signed.record.record_id,
            record_hash: signed.record_hash,
            bytes: signed.bytes,
        })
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
        self.collect(agent, "", run, receiver).await
    }

    async fn answer_approval(
        &self,
        agent: AgentId,
        request_id: &str,
        decision: ApprovalDecision,
    ) -> Result<TurnOutcome, PortError> {
        self.answer_approval_sourced(agent, request_id, decision, None)
            .await
    }

    async fn answer_approval_from(
        &self,
        agent: AgentId,
        request_id: &str,
        decision: ApprovalDecision,
        source: &str,
    ) -> Result<TurnOutcome, PortError> {
        self.answer_approval_sourced(agent, request_id, decision, Some(source.to_string()))
            .await
    }

    fn set_tool_approvals(&self, agent: AgentId, enabled: bool) {
        let mut interaction = self.kernel.agent_interaction(agent);
        interaction.tool_approvals = enabled;
        self.kernel.set_agent_interaction(agent, interaction);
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

    fn tool_approval_policy(&self, name: &str) -> Option<kernel::tools::ApprovalPolicy> {
        self.kernel
            .tool_registry
            .security(name)
            .map(|security| security.approval_policy)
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
                    private_workspace: false,
                },
            )
            .await
            .map_err(PortError::from_display)?;
        let limits = TurnLimits {
            max_steps: Some(spec.max_steps.max(1)),
            max_tool_calls: (spec.max_tool_calls > 0).then_some(spec.max_tool_calls),
            deadline: (!spec.turn_deadline.is_zero()).then_some(spec.turn_deadline),
        };
        let configure = async {
            self.kernel.set_agent_turn_limits(child, limits).await?;
            match spec.tools {
                Some(tools) => {
                    self.kernel
                        .set_agent_offered_tools(child, Some(tools))
                        .await
                }
                None => Ok(()),
            }
        };
        if let Err(error) = configure.await {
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
