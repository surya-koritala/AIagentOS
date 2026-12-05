//! The terminal loops of `starlings` and `starlings --orchestrate`: the CLI's
//! turn front end over the in-process conversation hub, against a real
//! kernel and a scripted in-process model (no network, no live model).

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use harness::{AutoApprove, HarnessConfig};
use harness_server::{ConversationHub, HubConfig};
use kernel::connector::{
    LlmProviderAdapter, LlmResponse, LlmSession, LlmUsage, ProviderCapabilities, ProviderType,
    StandardMessage, ToolCall, ToolDefinition,
};
use kernel::conversation::{StopReason, TurnMode};
use kernel::{AgentConfig, AgentKernelImpl, ConnectorError, Priority, ProviderId};
use serde_json::{json, Value};
use starlings_cli::orchestrate::EXIT_APPROVAL_NEEDED;
use starlings_cli::session::{run_turn, Terminal, TurnReport};
use tokio::sync::Notify;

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
        "" if prompt.contains("write the draft") && tool_results == 0 => (
            String::new(),
            vec![ToolCall {
                id: "call_draft".into(),
                name: "write_file".into(),
                arguments: json!({"path": "draft.txt", "content": "draft"}),
                malformed: None,
            }],
        ),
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

struct Session {
    kernel: Arc<AgentKernelImpl>,
    hub: ConversationHub,
    thread: kernel::AgentId,
    workspace: PathBuf,
    data: PathBuf,
    _dir: Option<tempfile::TempDir>,
}

fn kernel_at(data: &std::path::Path) -> Arc<AgentKernelImpl> {
    let mut kernel_config = kernel::config::Config {
        data_dir: data.to_path_buf(),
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
    kernel
}

fn hub_on(kernel: &Arc<AgentKernelImpl>, config: HarnessConfig) -> ConversationHub {
    ConversationHub::install(
        kernel,
        HubConfig {
            default_provider: "scripted".into(),
            harness: config,
            ..HubConfig::default()
        },
    )
}

async fn session(config: HarnessConfig) -> Session {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let data = dir.path().join("data");
    let kernel = kernel_at(&data);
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
    let hub = hub_on(&kernel, config);
    hub.start_thread(Some(agent), None).await.unwrap();
    Session {
        kernel,
        hub,
        thread: agent,
        workspace,
        data,
        _dir: Some(dir),
    }
}

/// Run one headless turn (`-c` / pipe mode): nobody answers.
async fn headless(session: &Session, input: &str, mode: TurnMode) -> (TurnReport, String) {
    let (report, text, _) = headless_events(session, input, mode).await;
    (report, text)
}

/// [`headless`] with `--output json`: also the event lines written.
async fn headless_events(
    session: &Session,
    input: &str,
    mode: TurnMode,
) -> (TurnReport, String, Vec<serde_json::Value>) {
    let mut out = Vec::new();
    let mut progress = Vec::new();
    let mut events = Vec::new();
    let report = {
        let mut terminal = Terminal {
            read_line: None,
            out: &mut out,
            progress: &mut progress,
            interrupt: Arc::new(Notify::new()),
            events: Some(&mut events),
        };
        run_turn(&session.hub, session.thread, input, mode, &mut terminal)
            .await
            .unwrap()
    };
    let text = report.headless_text();
    let mut lines: Vec<serde_json::Value> = String::from_utf8(events)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).expect("every event line is JSON"))
        .collect();
    lines.push(report.result_event(session.thread));
    (report, text, lines)
}

/// Run one interactive turn with these typed lines. Returns the report, the
/// text shown, the prompts read, and the progress lines.
async fn interactive(
    session: &Session,
    input: &str,
    mode: TurnMode,
    lines: &[&str],
) -> (TurnReport, String, Vec<String>, String) {
    let mut lines: VecDeque<String> = lines.iter().map(|line| line.to_string()).collect();
    let mut prompts = Vec::new();
    let mut read_line = |prompt: &str| {
        prompts.push(prompt.to_string());
        lines.pop_front()
    };
    let mut out = Vec::new();
    let mut progress = Vec::new();
    let report = {
        let mut terminal = Terminal {
            read_line: Some(&mut read_line),
            out: &mut out,
            progress: &mut progress,
            interrupt: Arc::new(Notify::new()),
            events: None,
        };
        run_turn(&session.hub, session.thread, input, mode, &mut terminal)
            .await
            .unwrap()
    };
    let mut text = String::from_utf8(out).unwrap();
    text.push_str(&report.outcome.content);
    (report, text, prompts, String::from_utf8(progress).unwrap())
}

#[tokio::test]
async fn json_events_of_a_plan_that_needs_approval_end_with_exit_status_3() {
    let session = session(HarnessConfig::default()).await;
    let (report, _, events) = headless_events(&session, "add a note", TurnMode::Auto).await;
    assert_eq!(report.exit_code(), EXIT_APPROVAL_NEEDED);
    for event in &events {
        assert_eq!(event["schema"], starlings_cli::session::HEADLESS_SCHEMA);
    }
    let items: Vec<&str> = events
        .iter()
        .filter(|event| event["type"] == "item")
        .map(|event| event["item"]["item"].as_str().unwrap())
        .collect();
    assert_eq!(items.first(), Some(&"turn_started"), "{items:?}");
    assert_eq!(items.last(), Some(&"turn_completed"), "{items:?}");
    assert!(items.contains(&"report"), "{items:?}");
    // Sequence numbers are the wire's: consecutive from 0.
    let sequences: Vec<u64> = events
        .iter()
        .filter_map(|event| event["sequence"].as_u64())
        .collect();
    assert_eq!(sequences, (0..sequences.len() as u64).collect::<Vec<_>>());
    let result = events.last().unwrap();
    assert_eq!(result["type"], "result");
    assert_eq!(result["exit_code"], 3);
    assert_eq!(result["stop_reason"], "awaiting_approval");
    assert_eq!(result["approval_needed"]["plan_version"], 1);
    assert!(!session.workspace.join("notes.txt").exists());
}

#[tokio::test]
async fn headless_run_reports_the_plan_and_exits_needing_approval() {
    let session = session(HarnessConfig::default()).await;
    let (report, text) = headless(&session, "add a note", TurnMode::Auto).await;
    assert_eq!(report.exit_code(), EXIT_APPROVAL_NEEDED);
    assert_eq!(report.outcome.stop_reason, StopReason::AwaitingApproval);
    assert!(text.contains("== Report (plan version 1) =="), "{text}");
    assert!(text.contains("[CHANGES STATE, pending] s2"));
    assert!(text.contains("Approval needed: plan version 1"));
    assert!(text.contains("Nothing was changed"));
    assert!(!session.workspace.join("notes.txt").exists());
}

#[tokio::test]
async fn headless_run_with_auto_approve_finishes_with_status_zero() {
    let config = HarnessConfig {
        auto_approve: AutoApprove::Always,
        ..HarnessConfig::default()
    };
    let session = session(config).await;
    let (report, text) = headless(&session, "add a note", TurnMode::Auto).await;
    assert_eq!(report.exit_code(), 0, "{text}");
    assert!(text.contains("== Final report =="));
    assert!(text.contains("Verification: verified"), "{text}");
    let done = text
        .split("Done (verified against the real state):")
        .nth(1)
        .and_then(|rest| rest.split("Failed:").next())
        .unwrap_or_default();
    assert!(done.contains("c1 — the note exists"), "{text}");
    assert_eq!(
        std::fs::read_to_string(session.workspace.join("notes.txt")).unwrap(),
        "hello"
    );
}

#[tokio::test]
async fn interactive_run_asks_reports_and_waits_for_a_clear_decision() {
    let session = session(HarnessConfig::default()).await;
    // Answer the question by number, fumble the approval twice, then approve.
    let (report, text, prompts, progress) = interactive(
        &session,
        "add a note",
        TurnMode::Auto,
        &["1", "yes", "c", "a"],
    )
    .await;
    assert!(text.contains("? Short or long wording?"));
    assert!(text.contains("1) short"));
    assert!(text.contains("== Approval needed: plan version 1 =="));
    assert!(text.contains("s2 — write the note"), "{text}");
    assert!(text.contains("'yes' is ambiguous here"));
    assert!(text.contains("say what should change"));
    assert_eq!(prompts.len(), 4);
    assert_eq!(report.outcome.stop_reason, StopReason::Completed);
    assert_eq!(report.verification.as_deref(), Some("completed"));
    assert_eq!(report.exit_code(), 0);
    assert!(text.contains("== Final report =="));
    assert!(progress.contains("Plan version 1 approved."), "{progress}");
    assert_eq!(
        std::fs::read_to_string(session.workspace.join("notes.txt")).unwrap(),
        "hello"
    );
}

#[tokio::test]
async fn interactive_change_request_shows_a_new_plan_and_reject_changes_nothing() {
    let session = session(HarnessConfig::default()).await;
    let (report, text, _, _) = interactive(
        &session,
        "add a note",
        TurnMode::Auto,
        &["2", "c use a different name", "r"],
    )
    .await;
    assert!(text.contains("== Report (plan version 1) =="));
    assert!(text.contains("== Report (plan version 2) =="));
    assert_eq!(report.outcome.stop_reason, StopReason::Rejected);
    assert_eq!(report.verification.as_deref(), Some("rejected"));
    assert!(!session.workspace.join("notes.txt").exists());
}

#[tokio::test]
async fn end_of_input_at_the_approval_prompt_leaves_the_plan_unapproved() {
    let session = session(HarnessConfig::default()).await;
    let (report, text, _, _) =
        interactive(&session, "add a note", TurnMode::Auto, &["short"]).await;
    assert!(report.undecided);
    assert_eq!(report.outcome.stop_reason, StopReason::Interrupted);
    assert!(text.contains("the plan stays unapproved"));
    assert!(!session.workspace.join("notes.txt").exists());

    // `/resume` (an empty orchestrated turn) shows the same plan again, and
    // approving it then carries it out.
    let (report, text, prompts, _) = interactive(&session, "", TurnMode::Auto, &["a"]).await;
    assert!(
        text.contains("== Approval needed: plan version 1 =="),
        "{text}"
    );
    assert_eq!(prompts, ["approve/changes/reject › "]);
    assert_eq!(report.outcome.stop_reason, StopReason::Completed);
    assert_eq!(
        std::fs::read_to_string(session.workspace.join("notes.txt")).unwrap(),
        "hello"
    );
}

/// `starlings --orchestrate --conversation <ID>`: a headless run leaves a
/// plan waiting, the process exits, and a later process resumes the same
/// conversation and approves it.
#[tokio::test]
async fn an_orchestrated_conversation_resumes_in_a_new_process() {
    let mut first = session(HarnessConfig::default()).await;
    let (report, _) = headless(&first, "add a note", TurnMode::Auto).await;
    assert_eq!(report.exit_code(), EXIT_APPROVAL_NEEDED);
    let thread = first.thread;
    let workspace = first.workspace.clone();
    let data = first.data.clone();
    let dir = first._dir.take();
    first.hub.shutdown().await;
    drop(first);

    // A new kernel on the same data directory, as a new process would boot.
    let kernel = kernel_at(&data);
    let hub = hub_on(&kernel, HarnessConfig::default());
    // What `--conversation <ID>` does: attach the thread to the stored agent.
    let info = hub.start_thread(Some(thread), None).await.unwrap();
    assert_eq!(info.thread_id, thread.to_string());
    let resumed = Session {
        kernel,
        hub,
        thread,
        workspace: workspace.clone(),
        data,
        _dir: dir,
    };
    let (report, text, _, _) = interactive(&resumed, "", TurnMode::Auto, &["a"]).await;
    assert!(text.contains("== Approval needed: plan version"), "{text}");
    assert_eq!(report.outcome.stop_reason, StopReason::Completed, "{text}");
    assert_eq!(
        std::fs::read_to_string(workspace.join("notes.txt")).unwrap(),
        "hello"
    );
    assert!(resumed.kernel.get_agent_status(thread).is_ok());
}

/// The plain session is the same runtime: a direct turn through the hub.
#[tokio::test]
async fn a_plain_prompt_is_a_direct_turn_on_the_kernel_path() {
    let session = session(HarnessConfig::default()).await;
    let (report, text) = headless(&session, "say something", TurnMode::Direct).await;
    assert_eq!(report.exit_code(), 0);
    assert_eq!(text, "plain\n");
    // The kernel wrote the run receipt: this was `send_message`, not an
    // executor private to the CLI.
    assert!(report.outcome.receipt_id.is_some());
    let receipts = session
        .kernel
        .list_receipts(session.thread, &kernel::receipt::ReceiptRange::default())
        .unwrap();
    assert_eq!(receipts.len(), 1);
}

/// `--dry-run` on the hub path: the kernel judges the changing call and does
/// not run it.
#[tokio::test]
async fn a_dry_run_turn_through_the_hub_changes_nothing() {
    let session = session(HarnessConfig::default()).await;
    session.kernel.set_dry_run(session.thread, true);
    let (report, _) = headless(&session, "write the draft", TurnMode::Direct).await;
    assert_eq!(report.exit_code(), 0);
    assert!(!session.workspace.join("draft.txt").exists());

    session.kernel.set_dry_run(session.thread, false);
    let (report, _) = headless(&session, "write the draft", TurnMode::Direct).await;
    assert_eq!(report.exit_code(), 0);
    assert_eq!(
        std::fs::read_to_string(session.workspace.join("draft.txt")).unwrap(),
        "draft"
    );
}

/// What `/checkpoints` and `/undo` do in the REPL: the kernel's rewind API
/// on the conversation of the hub's own turn.
#[tokio::test]
async fn a_change_made_through_the_hub_is_checkpointed_and_undone() {
    let session = session(HarnessConfig::default()).await;
    let (report, _) = headless(&session, "write the draft", TurnMode::Direct).await;
    assert_eq!(report.exit_code(), 0);
    assert!(session.workspace.join("draft.txt").exists());

    let conversation = session
        .kernel
        .agent_conversation_id(session.thread)
        .await
        .unwrap();
    let checkpoints = session
        .kernel
        .list_checkpoints(session.thread, Some(&conversation));
    assert_eq!(checkpoints.len(), 1, "{checkpoints:?}");
    session
        .kernel
        .undo_last_step(
            session.thread,
            Some(&conversation),
            kernel::file_checkpoints::RewindOptions {
                force: false,
                preview: false,
            },
        )
        .await
        .unwrap();
    assert!(!session.workspace.join("draft.txt").exists());
}

#[test]
fn compact_command_parses_an_optional_focus() {
    use starlings_cli::session::parse_compact;
    assert_eq!(parse_compact("/compact"), Some(None));
    assert_eq!(
        parse_compact("/compact  the schema "),
        Some(Some("the schema".into()))
    );
    assert_eq!(parse_compact("/compaction"), None);
    assert_eq!(parse_compact("compact"), None);
}

#[tokio::test]
async fn compact_command_summarises_older_turns_through_the_hub() {
    use starlings_cli::session::run_compact;
    let session = session(HarnessConfig::default()).await;
    assert!(
        run_compact(&session.hub, session.thread, None)
            .await
            .contains("nothing to compact"),
        "a new thread has nothing to compact"
    );
    for turn in 0..3 {
        headless(&session, &format!("question {turn}"), TurnMode::Direct).await;
    }
    let shown = run_compact(&session.hub, session.thread, Some("the note".into())).await;
    assert!(shown.contains("summarised"), "{shown}");
    assert!(shown.contains("exact text: context_spill:"), "{shown}");
    // The next turn runs on the compacted conversation.
    let (report, _) = headless(&session, "question 3", TurnMode::Direct).await;
    assert_eq!(report.outcome.stop_reason, StopReason::Completed);
}
