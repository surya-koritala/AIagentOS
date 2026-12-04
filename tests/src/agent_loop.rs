//! Kernel-level regressions for the general agent loop (#468): configured
//! step budgets, the forced tool-free summary, and mid-turn steering through
//! `AgentKernelImpl::steer_request`. Sessions are in-process mocks; no network.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use kernel::config::BudgetConfig;
use kernel::connector::{
    LlmProviderAdapter, LlmResponse, LlmSession, LlmUsage, ProviderCapabilities, ProviderType,
    StandardMessage, ToolCall, ToolDefinition,
};
use kernel::context::SqliteContextManager;
use kernel::execution::{SteeringError, StreamEvent, ToolGateDecision};
use kernel::{AgentConfig, AgentKernelImpl, ConnectorError, Priority};

/// What one provider call was shown: the conversation and the tool names.
type SeenCall = (Vec<StandardMessage>, Vec<String>);

/// How the scripted provider behaves.
#[derive(Clone, Copy)]
enum Script {
    /// Request `read_file` whenever tools are offered; summarise otherwise.
    AlwaysCallTool,
    /// Answer with text. The first call waits until the test releases it.
    BlockFirstThenAnswer,
}

struct LoopAdapter {
    id: String,
    script: Script,
    seen: Arc<Mutex<Vec<SeenCall>>>,
    first_call_started: Arc<tokio::sync::Notify>,
    release_first_call: Arc<tokio::sync::Notify>,
}

struct LoopSession {
    id: String,
    script: Script,
    seen: Arc<Mutex<Vec<SeenCall>>>,
    first_call_started: Arc<tokio::sync::Notify>,
    release_first_call: Arc<tokio::sync::Notify>,
}

fn text(content: &str) -> LlmResponse {
    LlmResponse {
        provider_metadata: None,
        content: content.into(),
        finish_reason: Some("stop".into()),
        tokens_used: 2,
        usage: LlmUsage::reported(1, 1, 0),
        tool_calls: Vec::new(),
    }
}

#[async_trait]
impl LlmSession for LoopSession {
    async fn send(&self, messages: Vec<StandardMessage>) -> Result<LlmResponse, ConnectorError> {
        self.send_with_tools(messages, &[]).await
    }

    async fn send_with_tools(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
    ) -> Result<LlmResponse, ConnectorError> {
        let index = {
            let mut seen = self.seen.lock().unwrap();
            seen.push((
                messages,
                tools.iter().map(|tool| tool.name.clone()).collect(),
            ));
            seen.len() - 1
        };
        match self.script {
            Script::AlwaysCallTool if tools.is_empty() => {
                Ok(text("Summary: read attempts made; nothing else finished."))
            }
            Script::AlwaysCallTool => Ok(LlmResponse {
                provider_metadata: None,
                content: String::new(),
                finish_reason: Some("tool_calls".into()),
                tokens_used: 2,
                usage: LlmUsage::reported(1, 1, 0),
                tool_calls: vec![ToolCall::new(
                    format!("call-{index}"),
                    "read_file",
                    serde_json::json!({"path": "/nonexistent/loop-test"}),
                )],
            }),
            Script::BlockFirstThenAnswer => {
                if index == 0 {
                    let released = self.release_first_call.notified();
                    self.first_call_started.notify_one();
                    released.await;
                }
                Ok(text(&format!("answer {index}")))
            }
        }
    }

    fn provider_id(&self) -> &String {
        &self.id
    }

    fn enforces_max_output_tokens(&self) -> bool {
        true
    }
}

#[async_trait]
impl LlmProviderAdapter for LoopAdapter {
    fn id(&self) -> &String {
        &self.id
    }

    fn name(&self) -> &str {
        "agent-loop-mock"
    }

    fn provider_type(&self) -> ProviderType {
        ProviderType::Cloud
    }

    async fn is_available(&self) -> bool {
        true
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            tool_calls: true,
            ..Default::default()
        }
    }

    async fn create_session(&self) -> Result<Box<dyn LlmSession>, ConnectorError> {
        Ok(Box::new(LoopSession {
            id: self.id.clone(),
            script: self.script,
            seen: Arc::clone(&self.seen),
            first_call_started: Arc::clone(&self.first_call_started),
            release_first_call: Arc::clone(&self.release_first_call),
        }))
    }

    fn translate_to_provider(&self, message: &StandardMessage) -> serde_json::Value {
        serde_json::json!({"role": message.role, "content": message.content})
    }

    fn translate_from_provider(&self, value: &serde_json::Value) -> Option<StandardMessage> {
        Some(StandardMessage::assistant(value.get("content")?.as_str()?))
    }
}

struct Rig {
    kernel: Arc<AgentKernelImpl>,
    agent: kernel::AgentId,
    seen: Arc<Mutex<Vec<SeenCall>>>,
    first_call_started: Arc<tokio::sync::Notify>,
    release_first_call: Arc<tokio::sync::Notify>,
}

async fn rig(script: Script, budgets: BudgetConfig) -> Rig {
    let context = Arc::new(SqliteContextManager::in_memory().unwrap());
    let kernel = Arc::new(
        AgentKernelImpl::with_context_manager(context, &budgets, false, &[]).expect("kernel"),
    );
    let seen = Arc::new(Mutex::new(Vec::new()));
    let first_call_started = Arc::new(tokio::sync::Notify::new());
    let release_first_call = Arc::new(tokio::sync::Notify::new());
    kernel
        .register_provider(Arc::new(LoopAdapter {
            id: "loop-provider".into(),
            script,
            seen: Arc::clone(&seen),
            first_call_started: Arc::clone(&first_call_started),
            release_first_call: Arc::clone(&release_first_call),
        }))
        .unwrap();
    let agent = kernel
        .create_agent_full(AgentConfig {
            name: "loop-agent".into(),
            task: "exercise the loop".into(),
            llm_provider: "loop-provider".into(),
            permission_profile: "standard".into(),
            priority: Priority::default(),
            sandbox_config: None,
        })
        .await
        .unwrap()
        .id;
    Rig {
        kernel,
        agent,
        seen,
        first_call_started,
        release_first_call,
    }
}

/// `budgets.max_steps` reaches the executor, and a step-budget stop ends with
/// one tool-free summary call whose text is the turn's output.
#[tokio::test]
async fn configured_step_budget_ends_with_a_tool_free_summary() {
    let budgets = BudgetConfig {
        max_steps: 3,
        ..Default::default()
    };
    let rig = rig(Script::AlwaysCallTool, budgets).await;
    let (events_tx, mut events_rx) = tokio::sync::mpsc::channel(256);

    let output = rig
        .kernel
        .send_message_stream(rig.agent, "read forever", "req-steps", events_tx)
        .await
        .unwrap();

    assert_eq!(
        output.content,
        "Summary: read attempts made; nothing else finished."
    );
    assert_eq!(output.tool_calls_made, 3);
    let seen = rig.seen.lock().unwrap();
    assert_eq!(seen.len(), 4, "three steps and one summary call");
    assert!(seen[..3].iter().all(|(_, tools)| !tools.is_empty()));
    assert!(seen[3].1.is_empty(), "the summary call offers no tools");

    // Every tool call produced a receipt with a gate decision and digests.
    let mut receipts = Vec::new();
    while let Ok(event) = events_rx.try_recv() {
        if let StreamEvent::ToolCallResult { receipt, .. } = event {
            receipts.push(receipt);
        }
    }
    assert_eq!(receipts.len(), 3);
    for receipt in receipts {
        assert!(matches!(
            receipt.decision,
            ToolGateDecision::Allowed | ToolGateDecision::Denied { .. }
        ));
        assert!(receipt.arguments_digest.starts_with("sha256:"));
        assert!(receipt.result_digest.starts_with("sha256:"));
    }
}

/// The default budget configuration keeps the historical ten-step ceiling.
#[test]
fn default_loop_budgets_are_unchanged() {
    let budgets = BudgetConfig::default();
    assert_eq!(budgets.max_steps, 10);
    assert_eq!(budgets.max_turn_seconds, 0);
    assert_eq!(budgets.max_malformed_tool_calls, 3);
    assert!(budgets.summarize_on_budget_stop);
    let zero_steps = BudgetConfig {
        max_steps: 0,
        ..Default::default()
    };
    assert!(zero_steps.validate().is_err());
}

/// A message pushed through `steer_request` while a turn runs is seen by the
/// next model call; the handle is scoped to the exact agent and request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn steer_request_reaches_the_running_turn_only() {
    let rig = rig(Script::BlockFirstThenAnswer, BudgetConfig::default()).await;
    let (events_tx, mut events_rx) = tokio::sync::mpsc::channel(256);

    assert_eq!(
        rig.kernel
            .steer_request(rig.agent, "req-steer", "too early"),
        Err(SteeringError::NoActiveRequest)
    );

    let started = rig.first_call_started.notified();
    let turn = {
        let kernel = Arc::clone(&rig.kernel);
        let agent = rig.agent;
        tokio::spawn(async move {
            kernel
                .send_message_stream(agent, "start", "req-steer", events_tx)
                .await
        })
    };
    started.await;

    // Wrong request id and wrong agent cannot steer this turn.
    assert_eq!(
        rig.kernel.steer_request(rig.agent, "other-request", "nope"),
        Err(SteeringError::NoActiveRequest)
    );
    assert_eq!(
        rig.kernel
            .steer_request(uuid::Uuid::new_v4(), "req-steer", "nope"),
        Err(SteeringError::NoActiveRequest)
    );
    assert_eq!(
        rig.kernel.steer_request(rig.agent, "req-steer", ""),
        Err(SteeringError::Empty)
    );
    rig.kernel
        .steer_request(rig.agent, "req-steer", "change of plan")
        .unwrap();
    rig.release_first_call.notify_one();

    let output = turn.await.unwrap().unwrap();
    assert_eq!(output.content, "answer 1");
    {
        let seen = rig.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(!seen[0]
            .0
            .iter()
            .any(|message| message.content == "change of plan"));
        assert!(seen[1]
            .0
            .iter()
            .any(|message| message.role == "user" && message.content == "change of plan"));
    }
    let mut applied = Vec::new();
    while let Ok(event) = events_rx.try_recv() {
        if let StreamEvent::SteeringApplied { message } = event {
            applied.push(message);
        }
    }
    assert_eq!(applied, vec!["change of plan".to_string()]);

    // The request is no longer active once the turn has ended.
    assert_eq!(
        rig.kernel.steer_request(rig.agent, "req-steer", "too late"),
        Err(SteeringError::NoActiveRequest)
    );
}
