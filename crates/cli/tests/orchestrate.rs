//! The terminal loops of `starlings --orchestrate`, against a real kernel and
//! a scripted in-process model (no network, no live model).

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use harness::state::{OrchestratorCommand, Outcome, RunResult};
use harness::{AutoApprove, HarnessConfig, InProcessKernel, Orchestrator};
use kernel::connector::{
    LlmProviderAdapter, LlmResponse, LlmSession, LlmUsage, ProviderCapabilities, ProviderType,
    StandardMessage, ToolCall, ToolDefinition,
};
use kernel::{AgentConfig, AgentKernelImpl, ConnectorError, Priority, ProviderId};
use serde_json::{json, Value};
use starlings_cli::orchestrate::{run_headless, run_interactive, EXIT_APPROVAL_NEEDED};

struct Scripted(ProviderId);

fn fenced(value: Value) -> (String, Vec<ToolCall>) {
    (format!("```json\n{value}\n```"), Vec::new())
}

/// "Look, then write notes.txt", with one question for the user.
fn reply(messages: &[StandardMessage]) -> (String, Vec<ToolCall>) {
    let last_user = messages
        .iter()
        .rposition(|message| message.role == "user")
        .unwrap_or(0);
    let prompt = &messages[last_user].content;
    let tool_results = messages[last_user..]
        .iter()
        .filter(|message| message.role == "tool")
        .count();
    let phase = prompt
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("[orchestrator phase: "))
        .and_then(|line| line.strip_suffix(']'))
        .unwrap_or("");
    match phase {
        "triage" => fenced(json!({"mode": "full", "reason": "it changes a file"})),
        "understand" => fenced(json!({
            "what": "a note", "how": "write it", "where": "notes.txt", "which": "plain text",
            "assumptions": [],
            "open_questions": [{"id": "q1", "question": "Short or long wording?",
                                "changes_plan": true, "choices": ["short", "long"]}],
        })),
        "resolve" => fenced(json!({"resolutions": []})),
        "define-done" => fenced(json!({"checks": [
            {"id": "c1", "description": "the note exists", "kind": "file_exists",
             "verify": "stat it", "path": "notes.txt"},
        ]})),
        "plan" => fenced(json!({
            "summary": "look, then write the note",
            "steps": [
                {"id": "s1", "title": "look", "tools": ["list_directory"]},
                {"id": "s2", "title": "write the note", "tools": ["write_file"],
                 "depends_on": ["s1"], "changing": true},
            ],
            "will_change": ["notes.txt"], "will_not_do": ["anything else"], "risks": [],
        })),
        "report" => fenced(json!({"found": "an empty workspace", "proposal": "write notes.txt"})),
        "step s2" if tool_results == 0 => (
            String::new(),
            vec![ToolCall {
                id: "call_write".into(),
                name: "write_file".into(),
                arguments: json!({"path": "notes.txt", "content": "hello"}),
                malformed: None,
            }],
        ),
        phase if phase.starts_with("step ") => fenced(json!({"status": "done", "summary": "ok"})),
        _ => ("plain".into(), Vec::new()),
    }
}

#[async_trait]
impl LlmSession for Scripted {
    async fn send(&self, messages: Vec<StandardMessage>) -> Result<LlmResponse, ConnectorError> {
        self.send_with_tools(messages, &[]).await
    }

    async fn send_with_tools(
        &self,
        messages: Vec<StandardMessage>,
        _tools: &[ToolDefinition],
    ) -> Result<LlmResponse, ConnectorError> {
        let (content, tool_calls) = reply(&messages);
        Ok(LlmResponse {
            content,
            finish_reason: Some("stop".into()),
            tokens_used: 10,
            usage: LlmUsage::reported(5, 5, 0),
            tool_calls,
            provider_metadata: None,
        })
    }

    fn enforces_max_output_tokens(&self) -> bool {
        true
    }

    fn provider_id(&self) -> &ProviderId {
        &self.0
    }

    fn model_id(&self) -> &str {
        "scripted-model"
    }
}

#[async_trait]
impl LlmProviderAdapter for Scripted {
    fn id(&self) -> &ProviderId {
        &self.0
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
        Ok(Box::new(Scripted(self.0.clone())))
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            tool_calls: true,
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

async fn orchestrator(config: HarnessConfig) -> (Orchestrator, PathBuf, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let mut kernel_config = kernel::config::Config {
        data_dir: dir.path().join("data"),
        ..kernel::config::Config::default()
    };
    // The tests are not about the rate limiter; see docs/HARNESS.md.
    kernel_config.budgets.agent_tokens_per_min = 0;
    kernel_config.budgets.tpm = 1_000_000_000;
    kernel_config.budgets.rpm = 1_000_000;
    let kernel = Arc::new(AgentKernelImpl::from_config(&kernel_config).unwrap());
    kernel
        .register_provider(Arc::new(Scripted("scripted".into())))
        .unwrap();
    let agent = kernel
        .create_agent_full(AgentConfig {
            name: "cli-agent".into(),
            task: "interactive assistant".into(),
            llm_provider: "scripted".into(),
            permission_profile: "standard".into(),
            priority: Priority::default(),
            sandbox_config: Some(kernel::SandboxConfig {
                workspace_dir: workspace.clone(),
                allowed_network_hosts: Some(Vec::new()),
                max_disk_usage_bytes: Some(100 * 1024 * 1024),
                max_memory_bytes: Some(256 * 1024 * 1024),
                isolation_level: kernel::IsolationLevel::Filesystem,
                container_image: None,
            }),
        })
        .await
        .unwrap()
        .id;
    let port = Arc::new(InProcessKernel::new(kernel));
    let orchestrator = Orchestrator::attach(port, agent, config, None)
        .await
        .unwrap();
    (orchestrator, workspace, dir)
}

fn request(text: &str) -> OrchestratorCommand {
    OrchestratorCommand::Request {
        text: text.into(),
        mode: None,
    }
}

#[tokio::test]
async fn headless_run_reports_the_plan_and_exits_needing_approval() {
    let (mut orchestrator, workspace, _dir) = orchestrator(HarnessConfig::default()).await;
    let mut out = Vec::new();
    let code = run_headless(&mut orchestrator, "add a note", &mut out)
        .await
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(code, EXIT_APPROVAL_NEEDED);
    assert!(text.contains("== Report (plan version 1) =="), "{text}");
    assert!(text.contains("[CHANGES STATE, pending] s2"));
    assert!(text.contains("Approval needed: plan version 1"));
    assert!(text.contains("Nothing was changed"));
    assert!(!workspace.join("notes.txt").exists());
}

#[tokio::test]
async fn headless_run_with_auto_approve_finishes_with_status_zero() {
    let config = HarnessConfig {
        auto_approve: AutoApprove::Always,
        ..HarnessConfig::default()
    };
    let (mut orchestrator, workspace, _dir) = orchestrator(config).await;
    let mut out = Vec::new();
    let code = run_headless(&mut orchestrator, "add a note", &mut out)
        .await
        .unwrap();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("== Final report =="));
    assert!(text.contains("Verification: verified"), "{text}");
    let done = text
        .split("Done (verified against the real state):")
        .nth(1)
        .and_then(|rest| rest.split("Failed:").next())
        .unwrap_or_default();
    assert!(done.contains("c1 — the note exists"), "{text}");
    assert_eq!(
        std::fs::read_to_string(workspace.join("notes.txt")).unwrap(),
        "hello"
    );
}

/// Run the interactive loop with these typed lines.
async fn interactive(
    orchestrator: &mut Orchestrator,
    lines: &[&str],
) -> (Outcome, String, Vec<String>) {
    let mut lines: VecDeque<String> = lines.iter().map(|line| line.to_string()).collect();
    let mut prompts = Vec::new();
    let mut read_line = |prompt: &str| {
        prompts.push(prompt.to_string());
        lines.pop_front()
    };
    let mut out = Vec::new();
    let outcome = run_interactive(
        orchestrator,
        request("add a note"),
        &mut read_line,
        &mut out,
    )
    .await
    .unwrap();
    (outcome, String::from_utf8(out).unwrap(), prompts)
}

#[tokio::test]
async fn interactive_run_asks_reports_and_waits_for_a_clear_decision() {
    let (mut orchestrator, workspace, _dir) = orchestrator(HarnessConfig::default()).await;
    // Answer the question by number, fumble the approval twice, then approve.
    let (outcome, text, prompts) = interactive(&mut orchestrator, &["1", "yes", "c", "a"]).await;
    assert!(text.contains("? Short or long wording?"));
    assert!(text.contains("1) short"));
    assert!(text.contains("== Approval needed: plan version 1 =="));
    assert!(text.contains("'yes' is ambiguous here"));
    assert!(text.contains("say what should change"));
    assert_eq!(prompts.len(), 4);
    let Outcome::Finished { report } = outcome else {
        panic!("expected the run to finish");
    };
    assert_eq!(report.result, RunResult::Completed);
    assert!(text.contains("== Final report =="));
    assert_eq!(
        std::fs::read_to_string(workspace.join("notes.txt")).unwrap(),
        "hello"
    );
}

#[tokio::test]
async fn interactive_change_request_shows_a_new_plan_and_reject_changes_nothing() {
    let (mut orchestrator, workspace, _dir) = orchestrator(HarnessConfig::default()).await;
    let (outcome, text, _) =
        interactive(&mut orchestrator, &["2", "c use a different name", "r"]).await;
    assert!(text.contains("== Report (plan version 1) =="));
    assert!(text.contains("== Report (plan version 2) =="));
    let Outcome::Finished { report } = outcome else {
        panic!("expected the run to finish");
    };
    assert_eq!(report.result, RunResult::Rejected);
    assert!(!workspace.join("notes.txt").exists());
}

#[tokio::test]
async fn end_of_input_at_the_approval_prompt_leaves_the_plan_unapproved() {
    let (mut orchestrator, workspace, _dir) = orchestrator(HarnessConfig::default()).await;
    let (outcome, text, _) = interactive(&mut orchestrator, &["short"]).await;
    assert!(matches!(outcome, Outcome::NeedsApproval { .. }));
    assert!(text.contains("the plan stays unapproved"));
    assert!(!workspace.join("notes.txt").exists());
}
