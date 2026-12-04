//! A scripted, in-process model and a real in-memory kernel. Nothing here
//! touches the network.
//!
//! The script is a function of the conversation, keyed on the
//! `[orchestrator phase: …]` marker of the last user message, so replies stay
//! deterministic when sub-agents run in parallel.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use harness::port::InProcessKernel;
use harness::{HarnessConfig, Orchestrator, OrchestratorEvent};
use kernel::connector::{
    LlmProviderAdapter, LlmRequestOptions, LlmResponse, LlmSession, LlmUsage, ProviderCapabilities,
    ProviderType, StandardMessage, StructuredOutput, ToolCall, ToolDefinition,
};
use kernel::{AgentConfig, AgentKernelImpl, ConnectorError, Priority, ProviderId};
use serde_json::{json, Value};
use tokio::sync::mpsc::UnboundedReceiver;

pub const PROVIDER: &str = "scripted";

/// One model request, as the script sees it.
pub struct Call {
    /// The marker of the last user message (`triage`, `step s1`, …); empty
    /// when the message has none.
    pub phase: String,
    /// The last user message.
    pub prompt: String,
    /// Tool results since that message, oldest first.
    pub tool_results: Vec<String>,
}

impl Call {
    /// Model rounds already taken for this user message.
    pub fn round(&self) -> usize {
        self.tool_results.len()
    }
}

/// What the scripted model does.
pub enum Reply {
    /// Final text.
    Text(String),
    /// Text cut off at the output-token limit (finish reason `length`).
    Truncated(String),
    /// One tool call.
    Tool(&'static str, Value),
    /// A reply after a delay.
    After(Duration, Box<Reply>),
    /// A reply that reports this many tokens.
    Costing(u32, Box<Reply>),
}

/// Text holding a fenced JSON object, the way the prompts ask for it.
pub fn json_reply(value: Value) -> Reply {
    Reply::Text(format!("```json\n{value}\n```"))
}

type Script = dyn Fn(&Call) -> Reply + Send + Sync;

#[derive(Default)]
pub struct Recorder {
    /// The phase marker of every request, in order.
    pub phases: Mutex<Vec<String>>,
    /// Every prompt, in order.
    pub prompts: Mutex<Vec<String>>,
    /// The names of the tools offered with every request, in order.
    pub tools: Mutex<Vec<Vec<String>>>,
    /// The whole conversation sent with every request, in order.
    pub transcripts: Mutex<Vec<String>>,
    /// The schema name of every request, when one was sent with it.
    pub schemas: Mutex<Vec<Option<String>>>,
    in_flight: AtomicUsize,
    /// The largest number of requests in flight at once.
    pub peak: AtomicUsize,
}

impl Recorder {
    pub fn count(&self, phase: &str) -> usize {
        self.phases
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| seen.as_str() == phase)
            .count()
    }

    fn indexes(&self, phase: &str) -> Vec<usize> {
        self.phases
            .lock()
            .unwrap()
            .iter()
            .enumerate()
            .filter(|(_, seen)| seen.as_str() == phase)
            .map(|(index, _)| index)
            .collect()
    }

    /// The tools offered with each request of `phase`.
    pub fn tools_for(&self, phase: &str) -> Vec<Vec<String>> {
        let tools = self.tools.lock().unwrap();
        self.indexes(phase)
            .into_iter()
            .map(|index| tools[index].clone())
            .collect()
    }

    /// The whole conversation sent with each request of `phase`.
    pub fn transcripts_for(&self, phase: &str) -> Vec<String> {
        let transcripts = self.transcripts.lock().unwrap();
        self.indexes(phase)
            .into_iter()
            .map(|index| transcripts[index].clone())
            .collect()
    }

    /// The schema name sent with each request of `phase`.
    pub fn schemas_for(&self, phase: &str) -> Vec<Option<String>> {
        let schemas = self.schemas.lock().unwrap();
        self.indexes(phase)
            .into_iter()
            .map(|index| schemas[index].clone())
            .collect()
    }

    pub fn prompt_for(&self, phase: &str) -> Option<String> {
        let phases = self.phases.lock().unwrap();
        let prompts = self.prompts.lock().unwrap();
        phases
            .iter()
            .position(|seen| seen == phase)
            .map(|index| prompts[index].clone())
    }
}

struct ScriptedAdapter {
    id: ProviderId,
    model: String,
    structured: bool,
    script: Arc<Script>,
    recorder: Arc<Recorder>,
}

struct ScriptedSession {
    id: ProviderId,
    model: String,
    structured: bool,
    script: Arc<Script>,
    recorder: Arc<Recorder>,
}

fn phase_of(prompt: &str) -> String {
    prompt
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("[orchestrator phase: ")
                .and_then(|rest| rest.strip_suffix(']'))
        })
        .unwrap_or_default()
        .to_string()
}

impl ScriptedSession {
    async fn respond(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        schema: Option<&StructuredOutput>,
    ) -> Result<LlmResponse, ConnectorError> {
        self.recorder
            .tools
            .lock()
            .unwrap()
            .push(tools.iter().map(|tool| tool.name.clone()).collect());
        self.recorder.transcripts.lock().unwrap().push(
            messages
                .iter()
                .map(|message| format!("[{}] {}", message.role, message.content))
                .collect::<Vec<_>>()
                .join("\n"),
        );
        self.recorder
            .schemas
            .lock()
            .unwrap()
            .push(schema.map(|schema| schema.name.clone()));
        // A schema-constrained reply is the bare JSON object, as a provider
        // with constrained output returns it.
        let bare = schema.is_some();
        let last_user = messages
            .iter()
            .rposition(|message| message.role == "user")
            .unwrap_or(0);
        let prompt = messages
            .get(last_user)
            .map(|message| message.content.clone())
            .unwrap_or_default();
        let call = Call {
            phase: phase_of(&prompt),
            tool_results: messages[last_user..]
                .iter()
                .filter(|message| message.role == "tool")
                .map(|message| message.content.clone())
                .collect(),
            prompt,
        };
        self.recorder
            .phases
            .lock()
            .unwrap()
            .push(call.phase.clone());
        self.recorder
            .prompts
            .lock()
            .unwrap()
            .push(call.prompt.clone());
        let now = self.recorder.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.recorder.peak.fetch_max(now, Ordering::SeqCst);
        let mut reply = (self.script)(&call);
        let mut tokens = 10;
        let response = loop {
            match reply {
                Reply::After(delay, inner) => {
                    tokio::time::sleep(delay).await;
                    reply = *inner;
                }
                Reply::Costing(cost, inner) => {
                    tokens = cost;
                    reply = *inner;
                }
                Reply::Truncated(content) => {
                    break LlmResponse {
                        content,
                        finish_reason: Some("length".into()),
                        tokens_used: tokens,
                        usage: LlmUsage::reported(tokens / 2, tokens - tokens / 2, 0),
                        tool_calls: Vec::new(),
                        provider_metadata: None,
                    };
                }
                Reply::Text(content) => {
                    let content = if bare {
                        content
                            .trim()
                            .trim_start_matches("```json")
                            .trim_end_matches("```")
                            .trim()
                            .to_string()
                    } else {
                        content
                    };
                    break LlmResponse {
                        content,
                        finish_reason: Some("stop".into()),
                        tokens_used: tokens,
                        usage: LlmUsage::reported(tokens / 2, tokens - tokens / 2, 0),
                        tool_calls: Vec::new(),
                        provider_metadata: None,
                    };
                }
                Reply::Tool(name, arguments) => {
                    break LlmResponse {
                        content: String::new(),
                        finish_reason: Some("tool_calls".into()),
                        tokens_used: tokens,
                        usage: LlmUsage::reported(tokens / 2, tokens - tokens / 2, 0),
                        tool_calls: vec![ToolCall {
                            id: format!("call_{}", uuid::Uuid::new_v4().simple()),
                            name: name.to_string(),
                            arguments,
                            malformed: None,
                        }],
                        provider_metadata: None,
                    }
                }
            }
        };
        self.recorder.in_flight.fetch_sub(1, Ordering::SeqCst);
        Ok(response)
    }
}

#[async_trait]
impl LlmSession for ScriptedSession {
    async fn send(&self, messages: Vec<StandardMessage>) -> Result<LlmResponse, ConnectorError> {
        self.respond(messages, &[], None).await
    }

    async fn send_structured(
        &self,
        messages: Vec<StandardMessage>,
        output: &StructuredOutput,
        _options: LlmRequestOptions,
        _cancellation: &tokio_util::sync::CancellationToken,
    ) -> Result<LlmResponse, ConnectorError> {
        assert!(
            self.structured,
            "a schema was sent to a model without constrained output"
        );
        self.respond(messages, &[], Some(output)).await
    }

    async fn send_with_tools(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
    ) -> Result<LlmResponse, ConnectorError> {
        self.respond(messages, tools, None).await
    }

    fn enforces_max_output_tokens(&self) -> bool {
        true
    }

    fn provider_id(&self) -> &ProviderId {
        &self.id
    }

    fn model_id(&self) -> &str {
        &self.model
    }
}

#[async_trait]
impl LlmProviderAdapter for ScriptedAdapter {
    fn id(&self) -> &ProviderId {
        &self.id
    }

    fn name(&self) -> &str {
        "scripted"
    }

    fn provider_type(&self) -> ProviderType {
        ProviderType::Local
    }

    async fn is_available(&self) -> bool {
        true
    }

    async fn create_session(&self) -> Result<Box<dyn LlmSession>, ConnectorError> {
        Ok(Box::new(ScriptedSession {
            id: self.id.clone(),
            model: self.model.clone(),
            structured: self.structured,
            script: Arc::clone(&self.script),
            recorder: Arc::clone(&self.recorder),
        }))
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            tool_calls: true,
            prompt_cancellation: true,
            json_schema_output: self.structured,
            ..ProviderCapabilities::default()
        }
    }

    fn translate_to_provider(&self, message: &StandardMessage) -> Value {
        json!({"role": message.role, "content": message.content})
    }

    fn translate_from_provider(&self, value: &Value) -> Option<StandardMessage> {
        Some(StandardMessage::assistant(value.get("content")?.as_str()?))
    }
}

/// A kernel, a main agent with a workspace directory, and the recorder.
pub struct Rig {
    pub kernel: Arc<AgentKernelImpl>,
    pub port: Arc<InProcessKernel>,
    pub agent: kernel::AgentId,
    pub recorder: Arc<Recorder>,
    pub workspace: PathBuf,
    _dir: Option<tempfile::TempDir>,
}

fn sandbox(workspace: PathBuf) -> kernel::SandboxConfig {
    sandbox_with(workspace, kernel::IsolationLevel::Filesystem)
}

fn sandbox_with(
    workspace: PathBuf,
    isolation_level: kernel::IsolationLevel,
) -> kernel::SandboxConfig {
    kernel::SandboxConfig {
        workspace_dir: workspace,
        allowed_network_hosts: Some(Vec::new()),
        max_disk_usage_bytes: Some(100 * 1024 * 1024),
        max_memory_bytes: Some(256 * 1024 * 1024),
        isolation_level,
        container_image: None,
    }
}

pub fn main_config(workspace: PathBuf) -> AgentConfig {
    AgentConfig {
        name: "main".into(),
        task: "orchestrate".into(),
        llm_provider: PROVIDER.into(),
        permission_profile: "standard".into(),
        priority: Priority::new(3).unwrap(),
        sandbox_config: Some(sandbox(workspace)),
    }
}

pub fn register(
    kernel: &AgentKernelImpl,
    script: impl Fn(&Call) -> Reply + Send + Sync + 'static,
) -> Arc<Recorder> {
    register_as(kernel, PROVIDER, "scripted-model", false, script)
}

/// Register a scripted provider under `provider`, serving `model`, with or
/// without JSON-schema constrained output.
pub fn register_as(
    kernel: &AgentKernelImpl,
    provider: &str,
    model: &str,
    structured: bool,
    script: impl Fn(&Call) -> Reply + Send + Sync + 'static,
) -> Arc<Recorder> {
    let recorder = Arc::new(Recorder::default());
    kernel
        .register_provider(Arc::new(ScriptedAdapter {
            id: provider.into(),
            model: model.to_string(),
            structured,
            script: Arc::new(script),
            recorder: Arc::clone(&recorder),
        }))
        .unwrap();
    recorder
}

/// A kernel on `data_dir` with the token budgets lifted: every request is
/// charged at least the size of the offered tool definitions (about 20k
/// tokens), so the defaults (50k a minute per agent, 100k provider-wide)
/// admit only a few requests a minute, and these tests are not about the
/// rate limiter.
pub fn kernel_at(data_dir: &std::path::Path) -> Arc<AgentKernelImpl> {
    let mut config = kernel::config::Config {
        data_dir: data_dir.to_path_buf(),
        ..kernel::config::Config::default()
    };
    config.budgets.agent_tokens_per_min = 0;
    config.budgets.tpm = 1_000_000_000;
    config.budgets.rpm = 1_000_000;
    config.budgets.max_concurrent = 8;
    Arc::new(AgentKernelImpl::from_config(&config).unwrap())
}

impl Rig {
    pub async fn new(script: impl Fn(&Call) -> Reply + Send + Sync + 'static) -> Self {
        Self::with_model(false, script).await
    }

    /// Like [`Rig::new`], with a model that does (or does not) report
    /// JSON-schema constrained output.
    pub async fn with_model(
        structured: bool,
        script: impl Fn(&Call) -> Reply + Send + Sync + 'static,
    ) -> Self {
        Self::build(
            structured,
            kernel::IsolationLevel::Filesystem,
            "standard",
            script,
        )
        .await
    }

    /// Like [`Rig::new`], with the main agent's sandbox at `isolation`.
    pub async fn with_isolation(
        isolation: kernel::IsolationLevel,
        script: impl Fn(&Call) -> Reply + Send + Sync + 'static,
    ) -> Self {
        Self::build(false, isolation, "standard", script).await
    }

    /// Like [`Rig::with_isolation`], with the main agent on permission
    /// profile `profile` (`elevated` holds the capability `delete_file`
    /// needs, so the call reaches the approval stage).
    pub async fn with_profile(
        profile: &str,
        isolation: kernel::IsolationLevel,
        script: impl Fn(&Call) -> Reply + Send + Sync + 'static,
    ) -> Self {
        Self::build(false, isolation, profile, script).await
    }

    async fn build(
        structured: bool,
        isolation: kernel::IsolationLevel,
        profile: &str,
        script: impl Fn(&Call) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let kernel = kernel_at(&dir.path().join("data"));
        let recorder = register_as(&kernel, PROVIDER, "scripted-model", structured, script);
        let agent = kernel
            .create_agent_full(AgentConfig {
                sandbox_config: Some(sandbox_with(workspace.clone(), isolation)),
                permission_profile: profile.into(),
                ..main_config(workspace.clone())
            })
            .await
            .unwrap()
            .id;
        Self {
            port: Arc::new(InProcessKernel::new(Arc::clone(&kernel))),
            kernel,
            agent,
            recorder,
            workspace,
            _dir: Some(dir),
        }
    }

    /// Whether the registry classifies `tool` read-only.
    pub fn port_read_only(&self, tool: &str) -> bool {
        use harness::KernelPort;
        self.port.tool_is_read_only(tool) == Some(true)
    }

    pub async fn orchestrator(
        &self,
        config: HarnessConfig,
    ) -> (Orchestrator, UnboundedReceiver<OrchestratorEvent>) {
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        let orchestrator =
            Orchestrator::attach(self.port.clone(), self.agent, config, Some(sender))
                .await
                .unwrap();
        (orchestrator, receiver)
    }
}

pub fn drain(receiver: &mut UnboundedReceiver<OrchestratorEvent>) -> Vec<OrchestratorEvent> {
    let mut events = Vec::new();
    while let Ok(event) = receiver.try_recv() {
        events.push(event);
    }
    events
}

// ─── Stock replies ───────────────────────────────────────────────────────────

pub fn triage(mode: &str) -> Reply {
    json_reply(json!({"mode": mode, "reason": format!("scripted: {mode}")}))
}

pub fn understand(questions: Value) -> Reply {
    json_reply(json!({
        "what": "the task", "how": "carefully", "where": "the workspace", "which": "the notes",
        "assumptions": ["the workspace is the project"],
        "open_questions": questions,
    }))
}

pub fn resolve_none() -> Reply {
    json_reply(json!({"resolutions": []}))
}

pub fn done(checks: Value) -> Reply {
    json_reply(json!({"checks": checks}))
}

pub fn plan(summary: &str, steps: Value) -> Reply {
    json_reply(json!({
        "summary": summary, "steps": steps,
        "will_change": ["notes.txt"], "will_not_do": ["anything outside the workspace"],
        "risks": ["the note may already exist"],
    }))
}

pub fn report() -> Reply {
    json_reply(
        json!({"found": "what research found", "proposal": "what we will do", "open_risks": []}),
    )
}

pub fn step_done(summary: &str) -> Reply {
    json_reply(json!({
        "status": "done", "summary": summary,
        "findings": [{"summary": summary, "evidence": ["observed"]}],
        "files_touched": [], "open_questions": [],
    }))
}

fn changes(steps: &Value) -> bool {
    steps.as_array().is_some_and(|steps| {
        steps.iter().any(|step| {
            step.get("changing").and_then(Value::as_bool) == Some(true)
                || step
                    .get("tools")
                    .and_then(Value::as_array)
                    .is_some_and(|tools| tools.iter().any(|tool| tool == "write_file"))
        })
    })
}

/// The usual replies of the main agent for everything except steps.
pub fn main_phase(call: &Call, mode: &str, steps: Value) -> Option<Reply> {
    Some(match call.phase.as_str() {
        "triage" => triage(mode),
        "understand" => understand(json!([])),
        "resolve" => resolve_none(),
        // A plan that only looks promises no note; its contract has nothing
        // a verifier could find missing.
        "define-done" if !changes(&steps) => done(json!([
            {"id": "c2", "description": "the user is happy with the wording",
             "kind": "state_assertion", "verify": "ask the user", "manual": true},
        ])),
        "define-done" => done(json!([
            {"id": "c1", "description": "the note exists", "kind": "file_exists",
             "verify": "stat notes.txt", "path": "notes.txt"},
            {"id": "c2", "description": "the user is happy with the wording",
             "kind": "state_assertion", "verify": "ask the user", "manual": true},
        ])),
        "plan" => plan("write the note", steps),
        "report" => report(),
        _ => return None,
    })
}
