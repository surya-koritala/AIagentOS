//! Operator hooks on the live tool-call path (`kernel::hooks`): a hook runs
//! between the gate's MAC stage and approval, can only deny, and every run
//! lands in the audit log and the receipt.
//!
//! The provider is a scripted in-process session and, except for the last
//! test, hooks are answered by an in-process runner so these tests run on
//! every platform. The last test runs real hook programs in the Linux
//! process sandbox and is skipped (with a `SKIP` line) where bubblewrap
//! cannot run. Nothing here was run against a live model.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use kernel::conversation::AgentInteraction;
use kernel::execution::{ToolApprovalDecision, TOOL_APPROVAL_PAUSE};
use kernel::hooks::{
    HookEvent, HookInvocation, HookManager, HookProcessOutput, HookRunner, HookSpec,
};
use kernel::observability::ObservabilityEngine;
use kernel::receipt::{verify_receipt, ReceiptRange, RunReceipt};
use kernel::tools::ApprovalPolicy;
use kernel::{AgentId, AgentKernelImpl, IsolationLevel};
use serde_json::{json, Value};

use crate::skills::{text, tool_call, ScriptedAdapter, Seen};

type Reply = dyn Fn(&Value) -> Result<HookProcessOutput, String> + Send + Sync;

/// Answers hooks in-process and records each event it was sent.
struct InProcessRunner {
    reply: Box<Reply>,
    events: Mutex<Vec<Value>>,
    runs: AtomicUsize,
}

impl InProcessRunner {
    fn new(
        reply: impl Fn(&Value) -> Result<HookProcessOutput, String> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            reply: Box::new(reply),
            events: Mutex::default(),
            runs: AtomicUsize::new(0),
        })
    }

    fn events(&self, event: &str) -> Vec<Value> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|value| value["event"] == event)
            .cloned()
            .collect()
    }
}

fn reply(value: Value) -> Result<HookProcessOutput, String> {
    Ok(HookProcessOutput {
        stdout: value.to_string(),
        exit_code: Some(0),
    })
}

#[async_trait::async_trait]
impl HookRunner for InProcessRunner {
    async fn run(&self, invocation: &HookInvocation) -> Result<HookProcessOutput, String> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        let event: Value = serde_json::from_slice(&invocation.stdin).unwrap();
        self.events.lock().unwrap().push(event.clone());
        (self.reply)(&event)
    }

    fn workspace_dir(&self, _agent_id: AgentId) -> Option<PathBuf> {
        None
    }
}

fn hook(name: &str, event: HookEvent, tool: Option<&str>) -> HookSpec {
    HookSpec {
        name: Some(name.into()),
        event,
        tool: tool.map(str::to_string),
        command: vec!["policy-hook".into()],
        timeout_ms: 2_000,
        read_only_paths: Vec::new(),
    }
}

struct Rig {
    kernel: Arc<AgentKernelImpl>,
    script: Arc<Mutex<VecDeque<kernel::connector::LlmResponse>>>,
    seen: Seen,
    workspace: PathBuf,
}

impl Rig {
    fn new(label: &str) -> Self {
        let context = Arc::new(kernel::context::SqliteContextManager::in_memory().unwrap());
        let budgets = kernel::config::BudgetConfig {
            tpm: 0,
            agent_tokens_per_min: 0,
            ..Default::default()
        };
        let kernel =
            Arc::new(AgentKernelImpl::with_context_manager(context, &budgets, false, &[]).unwrap());
        let script = Arc::new(Mutex::new(VecDeque::new()));
        let seen: Seen = Arc::default();
        kernel
            .register_provider(Arc::new(ScriptedAdapter {
                id: "hooks-provider".into(),
                script: Arc::clone(&script),
                seen: Arc::clone(&seen),
            }))
            .unwrap();
        Self {
            kernel,
            script,
            seen,
            workspace: crate::core_tools::temp_workspace(label),
        }
    }

    fn install(&self, specs: &[HookSpec], runner: Arc<InProcessRunner>) {
        let manager = HookManager::new(specs, false, runner)
            .unwrap()
            .with_audit_sink(self.kernel.observability.clone());
        self.kernel
            .tool_registry
            .set_hook_manager(Some(Arc::new(manager)));
    }

    async fn agent(&self, profile: &str, isolation: IsolationLevel) -> AgentId {
        let mut config =
            crate::core_tools::agent_config("hooked", profile, &self.workspace, isolation);
        config.llm_provider = "hooks-provider".into();
        self.kernel.create_agent_full(config).await.unwrap().id
    }

    fn queue(&self, responses: Vec<kernel::connector::LlmResponse>) {
        self.script.lock().unwrap().extend(responses);
    }

    fn tool_result(&self, call_id: &str) -> String {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .rev()
            .flat_map(|(messages, _)| messages.iter())
            .find(|message| message.tool_call_id.as_deref() == Some(call_id))
            .unwrap_or_else(|| panic!("no result for {call_id}"))
            .content
            .clone()
    }

    fn receipts(&self, agent: AgentId) -> Vec<RunReceipt> {
        let key = self.kernel.receipt_public_key().unwrap();
        self.kernel
            .list_receipts(agent, &ReceiptRange::default())
            .unwrap()
            .iter()
            .map(|entry| {
                let bytes = self.kernel.export_receipt(&entry.receipt_id).unwrap();
                verify_receipt(&bytes, std::slice::from_ref(&key))
                    .unwrap()
                    .receipt
            })
            .collect()
    }
}

/// A denying `pre_tool_use` hook stops the call before approval is asked:
/// the user is never prompted, the tool never runs, the model gets the
/// hook's reason, and the audit log and receipt record the run.
#[tokio::test]
async fn a_denying_hook_stops_the_call_before_anyone_is_asked() {
    let rig = Rig::new("hooks-deny");
    let victim = rig.workspace.join("keep.txt");
    std::fs::write(&victim, "keep").unwrap();
    let runner = InProcessRunner::new(|_| {
        reply(json!({"decision": "deny", "reason": "deleting files is blocked by policy"}))
    });
    rig.install(
        &[hook(
            "no-deletes",
            HookEvent::PreToolUse,
            Some("delete_file"),
        )],
        runner.clone(),
    );
    let agent = rig.agent("full-access", IsolationLevel::Trusted).await;
    rig.kernel.set_agent_interaction(
        agent,
        AgentInteraction {
            tool_approvals: true,
            ..AgentInteraction::default()
        },
    );
    rig.queue(vec![
        tool_call("call-1", "delete_file", json!({"path": "keep.txt"})),
        text("could not delete"),
    ]);
    let output = rig
        .kernel
        .send_message(agent, "delete keep.txt")
        .await
        .unwrap();
    assert_eq!(output.content, "could not delete");
    assert!(
        rig.kernel.pending_user_question(agent).is_none(),
        "a hook-denied call must never pause for approval"
    );
    assert!(victim.exists(), "the tool must not have run");
    let result = rig.tool_result("call-1");
    assert!(result.contains("denied by hook 'no-deletes'"), "{result}");
    assert!(
        result.contains("deleting files is blocked by policy"),
        "{result}"
    );

    let event = &runner.events("pre_tool_use")[0];
    assert_eq!(event["tool"], "delete_file");
    assert_eq!(event["arguments"]["path"], "keep.txt");
    assert_eq!(event["agent_id"], agent.to_string());
    assert_eq!(event["call_id"], "call-1");
    assert!(event["thread_id"].is_string());

    let log = rig.kernel.observability.get_activity_log(agent, None);
    assert!(
        log.iter().any(|entry| entry.action_type == "hook_deny"
            && entry.description.contains("hook:no-deletes")),
        "{log:?}"
    );
    let receipts = rig.receipts(agent);
    let call = &receipts.last().unwrap().tool_calls[0];
    assert_eq!(call.decision, "denied");
    assert!(!call.executed);
    assert_eq!(call.hooks.len(), 1);
    assert_eq!(call.hooks[0].hook, "no-deletes");
    assert_eq!(call.hooks[0].event, "pre_tool_use");
    assert_eq!(call.hooks[0].outcome, "deny");
}

/// "allow" is only "no objection": the approval stage still runs, the turn
/// still pauses to ask, and the call runs only after the user approves it.
#[tokio::test]
async fn an_allowing_hook_does_not_skip_approval() {
    let rig = Rig::new("hooks-allow");
    let victim = rig.workspace.join("old.txt");
    std::fs::write(&victim, "old").unwrap();
    let runner = InProcessRunner::new(|_| reply(json!({"decision": "allow"})));
    rig.install(
        &[hook("audit-only", HookEvent::PreToolUse, None)],
        runner.clone(),
    );
    let agent = rig.agent("full-access", IsolationLevel::Trusted).await;

    // Headless: the approval denial is reported, the file stays.
    rig.queue(vec![
        tool_call("call-1", "delete_file", json!({"path": "old.txt"})),
        text("needs approval"),
    ]);
    rig.kernel
        .send_message(agent, "delete old.txt")
        .await
        .unwrap();
    let result = rig.tool_result("call-1");
    assert!(result.contains("requires User approval"), "{result}");
    assert!(victim.exists());
    assert_eq!(runner.runs.load(Ordering::SeqCst), 1);

    // Interactive: the turn pauses for the approval after the hook allowed.
    rig.kernel.set_agent_interaction(
        agent,
        AgentInteraction {
            tool_approvals: true,
            ..AgentInteraction::default()
        },
    );
    rig.queue(vec![
        tool_call("call-2", "delete_file", json!({"path": "old.txt"})),
        text("deleted"),
    ]);
    rig.kernel
        .send_message(agent, "delete old.txt now")
        .await
        .unwrap();
    let question = rig
        .kernel
        .pending_user_question(agent)
        .expect("the turn paused for approval");
    assert_eq!(question.tool, TOOL_APPROVAL_PAUSE);
    assert!(victim.exists(), "nothing runs before the approval");
    let output = rig
        .kernel
        .answer_tool_approval(
            agent,
            &question.id,
            ToolApprovalDecision::Approved,
            ApprovalPolicy::User,
            None,
        )
        .await
        .unwrap();
    assert_eq!(output.content, "deleted");
    assert!(!victim.exists(), "the approved call ran");
    // The hook ran again for the approved call: no verdict is cached.
    assert_eq!(runner.runs.load(Ordering::SeqCst), 3);
}

/// A call an earlier gate stage refuses never reaches a hook.
#[tokio::test]
async fn hooks_do_not_run_for_calls_an_earlier_stage_denies() {
    let rig = Rig::new("hooks-earlier");
    std::fs::write(rig.workspace.join("x.txt"), "x").unwrap();
    let runner = InProcessRunner::new(|_| reply(json!({"decision": "allow"})));
    rig.install(
        &[hook("every", HookEvent::PreToolUse, None)],
        runner.clone(),
    );
    let agent = rig.agent("read-only", IsolationLevel::Trusted).await;
    rig.queue(vec![
        tool_call(
            "call-1",
            "write_file",
            json!({"path": "x.txt", "content": "y"}),
        ),
        text("refused"),
    ]);
    rig.kernel.send_message(agent, "overwrite").await.unwrap();
    let result = rig.tool_result("call-1");
    assert!(result.contains("denied by kernel"), "{result}");
    assert!(!result.contains("hook"), "{result}");
    assert!(runner.events("pre_tool_use").is_empty());
}

/// Post hooks add a bounded note marked as hook output; turn hooks are
/// listed on the run receipt.
#[tokio::test]
async fn post_and_turn_hooks_are_marked_and_listed_on_the_receipt() {
    let rig = Rig::new("hooks-post");
    std::fs::write(rig.workspace.join("notes.txt"), "hello").unwrap();
    let runner = InProcessRunner::new(|event| match event["event"].as_str() {
        Some("pre_tool_use") => reply(json!({"decision": "allow"})),
        Some("post_tool_use") => {
            reply(json!({"note": format!("checked {}; {}", event["tool"], "z".repeat(5000))}))
        }
        _ => reply(json!({})),
    });
    rig.install(
        &[
            hook("pre", HookEvent::PreToolUse, Some("read_file")),
            hook("lint", HookEvent::PostToolUse, Some("read_*")),
            HookSpec {
                command: vec!["true".into()],
                ..hook("start", HookEvent::SessionStart, None)
            },
            HookSpec {
                command: vec!["true".into()],
                ..hook("end", HookEvent::TurnEnd, None)
            },
        ],
        runner.clone(),
    );
    let agent = rig.agent("standard", IsolationLevel::Trusted).await;
    rig.queue(vec![
        tool_call("call-1", "read_file", json!({"path": "notes.txt"})),
        text("read it"),
    ]);
    rig.kernel.send_message(agent, "read notes").await.unwrap();
    let result = rig.tool_result("call-1");
    assert!(result.contains("hello"), "{result}");
    let note_at = result
        .find(kernel::hooks::HOOK_NOTE_MARKER)
        .expect("note is marked");
    assert!(result[note_at..].contains("not part of the tool output"));
    assert!(result.len() - note_at < kernel::hooks::MAX_HOOK_NOTE_BYTES + 200);
    assert_eq!(
        runner.events("post_tool_use")[0]["result"]
            .as_str()
            .map(|r| r.contains("hello")),
        Some(true)
    );

    // A second turn in the same conversation is not a new session.
    rig.queue(vec![text("again")]);
    rig.kernel.send_message(agent, "again").await.unwrap();
    assert_eq!(runner.events("session_start").len(), 1);
    assert_eq!(runner.events("turn_end").len(), 2);

    let receipts = rig.receipts(agent);
    let first = &receipts[receipts.len() - 2];
    let hooks: Vec<(&str, &str)> = first.tool_calls[0]
        .hooks
        .iter()
        .map(|run| (run.hook.as_str(), run.outcome.as_str()))
        .collect();
    assert_eq!(hooks, vec![("pre", "allow"), ("lint", "note")]);
    let turn: Vec<&str> = first.hooks.iter().map(|run| run.hook.as_str()).collect();
    assert_eq!(turn, vec!["start", "end"]);
    let second = receipts.last().unwrap();
    let turn: Vec<&str> = second.hooks.iter().map(|run| run.hook.as_str()).collect();
    assert_eq!(turn, vec!["end"]);
}

/// Real hook programs in the Linux process sandbox: a deny, a timeout, and
/// malformed output each stop the call; a hook sees the workspace read-only.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn sandboxed_hook_programs_fail_closed() {
    use kernel::process_sandbox::{availability, ProcessSandboxSettings};
    if let Err(reason) = availability(&ProcessSandboxSettings::default()) {
        println!("SKIP sandboxed_hook_programs_fail_closed: {reason}");
        return;
    }
    if !std::path::Path::new("/bin/sh").is_file() {
        println!("SKIP sandboxed_hook_programs_fail_closed: /bin/sh is missing");
        return;
    }
    let sh = |script: &str, timeout_ms: u64| HookSpec {
        name: Some("sandboxed".into()),
        event: HookEvent::PreToolUse,
        tool: Some("write_file".into()),
        command: vec!["/bin/sh".into(), "-c".into(), script.into()],
        timeout_ms,
        read_only_paths: Vec::new(),
    };
    let cases = [
        (
            // Reads the event, tries to write the read-only workspace, and
            // denies naming the tool and whether the write failed.
            sh(
                r#"read -r event; if touch /workspace/hook-was-here 2>/dev/null; then w=writable; else w=read-only; fi; case "$event" in *write_file*) printf '{"decision":"deny","reason":"workspace is %s"}' "$w";; *) echo '{"decision":"allow"}';; esac"#,
                5_000,
            ),
            "workspace is read-only",
        ),
        (sh("sleep 10", 300), "fail closed"),
        (sh("echo not-json", 5_000), "fail closed"),
        (sh("exit 3", 5_000), "fail closed"),
    ];
    for (spec, expected) in cases {
        let rig = Rig::new("hooks-sandbox");
        rig.kernel.configure_hooks(&[spec], false).unwrap();
        let agent = rig.agent("standard", IsolationLevel::Filesystem).await;
        rig.queue(vec![
            tool_call(
                "call-1",
                "write_file",
                json!({"path": "out.txt", "content": "x"}),
            ),
            text("done"),
        ]);
        rig.kernel.send_message(agent, "write").await.unwrap();
        let result = rig.tool_result("call-1");
        assert!(result.contains("denied by hook 'sandboxed'"), "{result}");
        assert!(result.contains(expected), "{expected}: {result}");
        let workspace = rig
            .kernel
            .sandbox_manager
            .workspace_dir_for_agent(agent)
            .unwrap();
        assert!(!workspace.join("out.txt").exists());
        assert!(!workspace.join("hook-was-here").exists());
    }
}
