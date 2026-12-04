//! Tool approvals of orchestrated agents: a sub-agent's call that needs
//! approval pauses in the kernel, is put to the attached approver, and the
//! answer becomes the kernel's exact, single-use grant for that call.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use harness::port::{ChildSpec, KernelPort, ToolOutcome};
use harness::state::{OrchestratorCommand, Outcome, RunResult, SubagentStatus};
use harness::{
    ApprovalDecision, HarnessConfig, OrchestratorEvent, ToolApprovalRequest, ToolApprover,
};
use kernel::tools::ApprovalPolicy;
use serde_json::{json, Value};

use crate::common::{done, drain, json_reply, main_phase, step_done, Call, Reply, Rig};

const VICTIM: &str = "victim.txt";

fn delete_plan() -> Value {
    json!([
        {"id": "s1", "title": "look", "role": "explorer", "tools": ["read_file"]},
        {"id": "s2", "title": "remove the stale file", "role": "implementer",
         "tools": ["delete_file"], "depends_on": ["s1"], "changing": true},
    ])
}

/// The done-contract of the delete plan: the file is gone.
fn delete_done() -> Value {
    json!([{"id": "c1", "description": "the stale file is gone", "kind": "file_absent",
            "verify": "stat victim.txt", "path": VICTIM}])
}

/// The main agent's replies, with `checks` as the done-contract.
fn phases(call: &Call, steps: Value, checks: Value) -> Option<Reply> {
    if call.phase == "define-done" {
        return Some(done(checks));
    }
    main_phase(call, "full", steps)
}

/// No repair rounds: a refused call fails its step once and the run ends.
fn config() -> HarnessConfig {
    HarnessConfig {
        max_repair_rounds: 0,
        ..HarnessConfig::default()
    }
}

fn blocked(summary: &str) -> Reply {
    json_reply(json!({
        "status": "blocked", "summary": summary,
        "findings": [], "files_touched": [], "open_questions": [],
    }))
}

/// The worker of step s2 deletes the file `calls` times with identical
/// arguments, then reports what the calls returned.
fn deleting(calls: usize) -> impl Fn(&Call) -> Reply + Send + Sync + 'static {
    move |call| {
        if let Some(reply) = phases(call, delete_plan(), delete_done()) {
            return reply;
        }
        match (call.phase.as_str(), call.round()) {
            ("step s1", _) => step_done("looked"),
            ("step s2", round) if round < calls => {
                Reply::Tool("delete_file", json!({"path": VICTIM}))
            }
            ("step s2", _) => {
                let results = call.tool_results.join(" | ");
                if results.contains("denied") || results.contains("requires") {
                    blocked(&format!("the delete was refused: {results}"))
                } else {
                    step_done(&format!("deleted: {results}"))
                }
            }
            _ => Reply::Text("?".into()),
        }
    }
}

type Hook = dyn Fn(&ToolApprovalRequest) + Send + Sync;

/// Answers approval requests from a list (the last answer repeats) and
/// records what it was asked.
struct Scripted {
    answers: Mutex<Vec<bool>>,
    seen: Mutex<Vec<ToolApprovalRequest>>,
    before_answer: Option<Box<Hook>>,
}

impl Scripted {
    fn new(answers: &[bool]) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.to_vec()),
            seen: Mutex::new(Vec::new()),
            before_answer: None,
        })
    }

    fn seen(&self) -> Vec<ToolApprovalRequest> {
        self.seen.lock().unwrap().clone()
    }
}

#[async_trait]
impl ToolApprover for Scripted {
    async fn decide(&self, request: &ToolApprovalRequest) -> ApprovalDecision {
        self.seen.lock().unwrap().push(request.clone());
        if let Some(hook) = &self.before_answer {
            hook(request);
        }
        let approve = {
            let mut answers = self.answers.lock().unwrap();
            if answers.len() > 1 {
                answers.remove(0)
            } else {
                answers.first().copied().unwrap_or(false)
            }
        };
        if approve {
            ApprovalDecision::Approved {
                level: ApprovalPolicy::User,
            }
        } else {
            ApprovalDecision::Denied {
                reason: "the user said no".into(),
            }
        }
    }
}

async fn rig(calls: usize) -> Rig {
    let rig = Rig::with_profile(
        "elevated",
        kernel::IsolationLevel::Filesystem,
        deleting(calls),
    )
    .await;
    std::fs::write(rig.workspace.join(VICTIM), "precious").unwrap();
    rig
}

/// Run the request to its final report, approving the plan.
async fn run(
    rig: &Rig,
    approver: Option<Arc<dyn ToolApprover>>,
) -> (harness::state::FinalReport, Vec<OrchestratorEvent>) {
    let (mut orchestrator, mut events) = rig.orchestrator(config()).await;
    orchestrator.set_tool_approver(approver);
    let outcome = orchestrator.handle_request("clean up").await.unwrap();
    assert!(
        matches!(outcome, Outcome::NeedsApproval { .. }),
        "{outcome:?}"
    );
    assert!(rig.workspace.join(VICTIM).exists(), "nothing ran yet");
    let outcome = orchestrator
        .handle(OrchestratorCommand::Approve)
        .await
        .unwrap();
    let Outcome::Finished { report } = outcome else {
        panic!("expected the run to finish, got {outcome:?}");
    };
    (report, drain(&mut events))
}

/// The run did not pass: the refused step and the unmet contract show.
fn assert_failed(report: &harness::state::FinalReport) {
    assert!(
        matches!(
            report.result,
            RunResult::Failed | RunResult::CompletedWithFailures
        ),
        "{report:#?}"
    );
    assert!(!report.problems.is_empty(), "{report:#?}");
}

/// How the last sub-agent of step `id` ended.
fn step(events: &[OrchestratorEvent], id: &str) -> harness::state::SubagentResult {
    events
        .iter()
        .rev()
        .find_map(|event| match event {
            OrchestratorEvent::SubagentFinished { result } if result.step_id == id => {
                Some(result.clone())
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("no sub-agent finished step {id}: {events:#?}"))
}

#[tokio::test]
async fn a_sub_agents_approval_reaches_the_approver_and_the_approved_call_runs_once() {
    let rig = rig(1).await;
    let approver = Scripted::new(&[true]);
    let (report, events) = run(&rig, Some(approver.clone())).await;

    let seen = approver.seen();
    assert_eq!(seen.len(), 1, "{seen:#?}");
    assert_eq!(seen[0].tool, "delete_file");
    assert_eq!(seen[0].step_id, "s2");
    assert_eq!(seen[0].role, "implementer");
    assert_eq!(seen[0].policy, ApprovalPolicy::User);
    assert!(seen[0].arguments.contains(VICTIM), "{}", seen[0].arguments);
    assert_ne!(seen[0].agent, rig.agent, "the sub-agent asks, not the main");

    assert!(
        !rig.workspace.join(VICTIM).exists(),
        "the approved call ran"
    );
    assert_eq!(step(&events, "s2").status, SubagentStatus::Done);
    assert_eq!(report.result, RunResult::Completed, "{report:#?}");
    assert!(events.iter().any(|event| matches!(
        event,
        OrchestratorEvent::ToolApprovalDecided { step_id, tool, approved: true, .. }
            if step_id == "s2" && tool == "delete_file"
    )));
    assert!(!events
        .iter()
        .any(|event| matches!(event, OrchestratorEvent::ToolDenied { .. })));
}

#[tokio::test]
async fn an_identical_second_call_asks_again_and_a_denial_does_not_run_it() {
    let rig = rig(2).await;
    let victim = rig.workspace.join(VICTIM);
    // Put the file back as soon as the second request arrives: only a
    // second execution could remove it again.
    let replant = victim.clone();
    let approver = Arc::new(Scripted {
        answers: Mutex::new(vec![true, false]),
        seen: Mutex::new(Vec::new()),
        before_answer: Some(Box::new(move |_| {
            if !replant.exists() {
                std::fs::write(&replant, "precious again").unwrap();
            }
        })),
    });
    let (report, events) = run(&rig, Some(approver.clone())).await;

    let seen = approver.seen();
    // The blocked step is retried once with a narrowed brief, which asks
    // (and is denied) again; what matters is that the second identical call
    // of the first attempt asked at all.
    assert!(seen.len() >= 2, "the grant was single-use: {seen:#?}");
    assert_eq!(seen[0].agent, seen[1].agent);
    assert_eq!(seen[0].arguments, seen[1].arguments);
    assert_ne!(seen[0].call_id, seen[1].call_id);
    assert!(victim.exists(), "the denied call did not run");
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious again");
    // The denial is reported and the step does not pass.
    let result = step(&events, "s2");
    assert_eq!(result.status, SubagentStatus::Blocked, "{result:#?}");
    assert_ne!(report.result, RunResult::Completed, "{report:#?}");
    assert!(events.iter().any(|event| matches!(
        event,
        OrchestratorEvent::ToolDenied { tool, reason, .. }
            if tool == "delete_file" && reason.contains("the user said no")
    )));
}

#[tokio::test]
async fn a_denied_call_fails_the_step_honestly() {
    let rig = rig(1).await;
    let approver = Scripted::new(&[false]);
    let (report, events) = run(&rig, Some(approver.clone())).await;
    assert!(!approver.seen().is_empty());
    assert!(rig.workspace.join(VICTIM).exists());
    let result = step(&events, "s2");
    assert_eq!(result.status, SubagentStatus::Blocked, "{result:#?}");
    assert!(
        result
            .denied_tools
            .iter()
            .any(|denied| denied.contains("delete_file")),
        "{result:#?}"
    );
    assert_failed(&report);
    assert!(events.iter().any(|event| matches!(
        event,
        OrchestratorEvent::ToolApprovalDecided {
            approved: false,
            ..
        }
    )));
}

#[tokio::test]
async fn without_an_approver_the_call_is_refused_and_nobody_is_asked() {
    let rig = rig(1).await;
    let (report, events) = run(&rig, None).await;
    assert!(rig.workspace.join(VICTIM).exists(), "nothing was deleted");
    let result = step(&events, "s2");
    assert_eq!(result.status, SubagentStatus::Blocked, "{result:#?}");
    assert_failed(&report);
    assert!(events.iter().any(|event| matches!(
        event,
        OrchestratorEvent::ToolDenied { tool, reason, .. }
            if tool == "delete_file" && reason.contains("approval")
    )));
    assert!(!events
        .iter()
        .any(|event| matches!(event, OrchestratorEvent::ToolApprovalDecided { .. })));
    // The refusal is in the report the user reads.
    let rendered = harness::render::render_final(&report);
    assert!(rendered.contains("delete_file"), "{rendered}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approval_for_one_sub_agent_cannot_be_used_by_a_sibling_or_the_parent() {
    let rig = rig(1).await;
    let victim = rig.workspace.join(VICTIM);
    let (port, kernel, parent) = (rig.port.clone(), rig.kernel.clone(), rig.agent);
    let outcomes: Arc<Mutex<Vec<(String, ToolOutcome)>>> = Arc::default();
    let record = outcomes.clone();
    let handle = tokio::runtime::Handle::current();
    let approver = Arc::new(Scripted {
        answers: Mutex::new(vec![true]),
        seen: Mutex::new(Vec::new()),
        before_answer: Some(Box::new(move |request| {
            // While sub-agent A's call is paused, give A the very grant an
            // approval produces, then have a sibling with the same step
            // delegation and the parent make the identical call.
            let arguments: Value = serde_json::from_str(&request.arguments).unwrap();
            let (port, kernel, record) = (port.clone(), kernel.clone(), record.clone());
            let (agent, step_id) = (request.agent, request.step_id.clone());
            tokio::task::block_in_place(|| {
                handle.block_on(async {
                    kernel
                        .approve_tool_call(agent, "delete_file", &arguments, ApprovalPolicy::User)
                        .unwrap();
                    let sibling = port
                        .spawn_child(
                            parent,
                            ChildSpec {
                                name: "sibling".into(),
                                task: "sibling".into(),
                                read_only: false,
                                max_steps: 4,
                                max_tool_calls: 4,
                                turn_deadline: std::time::Duration::from_secs(30),
                                tools: None,
                            },
                        )
                        .await
                        .unwrap();
                    port.delegate_step(parent, sibling, &step_id).unwrap();
                    for (who, id) in [("sibling", sibling), ("parent", parent)] {
                        let outcome = port
                            .call_tool(id, "delete_file", arguments.clone())
                            .await
                            .unwrap();
                        record.lock().unwrap().push((who.to_string(), outcome));
                    }
                    port.retire(sibling).await;
                })
            });
        })),
    });
    let (_report, events) = run(&rig, Some(approver.clone())).await;
    let outcomes = outcomes.lock().unwrap().clone();
    assert_eq!(outcomes.len(), 2, "{outcomes:?}");
    for (who, outcome) in &outcomes {
        assert!(
            matches!(outcome, ToolOutcome::Denied(reason) if reason.contains("approval")),
            "{who} used another agent's approval: {outcome:?}"
        );
    }
    // Only A's own call ran, once.
    assert!(!victim.exists());
    assert_eq!(step(&events, "s2").status, SubagentStatus::Done);
    assert_eq!(approver.seen().len(), 1);
}

#[tokio::test]
async fn detaching_the_approver_returns_to_refusal() {
    let rig = rig(1).await;
    let (mut orchestrator, mut events) = rig.orchestrator(config()).await;
    let approver = Scripted::new(&[true]);
    orchestrator.set_tool_approver(Some(approver.clone()));
    orchestrator.set_tool_approver(None);
    orchestrator.handle_request("clean up").await.unwrap();
    let outcome = orchestrator
        .handle(OrchestratorCommand::Approve)
        .await
        .unwrap();
    assert!(matches!(outcome, Outcome::Finished { .. }), "{outcome:?}");
    assert!(approver.seen().is_empty());
    assert!(rig.workspace.join(VICTIM).exists());
    assert!(drain(&mut events)
        .iter()
        .any(|event| matches!(event, OrchestratorEvent::ToolDenied { .. })));
}

/// A plan step given to a `verifier` worker runs a command. Commands run
/// only inside the native process sandbox, which exists on Linux alone.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_verifier_steps_command_is_approved_and_runs() {
    let plan = || {
        json!([
            {"id": "s1", "title": "write", "role": "implementer", "tools": ["write_file"],
             "changing": true},
            {"id": "s2", "title": "run the tests", "role": "verifier",
             "tools": ["run_command"], "depends_on": ["s1"], "changing": true},
        ])
    };
    let rig = Rig::with_isolation(kernel::IsolationLevel::Process, move |call| {
        if let Some(reply) = main_phase(call, "full", plan()) {
            return reply;
        }
        match (call.phase.as_str(), call.round()) {
            ("step s1", 0) => Reply::Tool(
                "write_file",
                json!({"path": "notes.txt", "content": "hello"}),
            ),
            ("step s1", _) => step_done("wrote it"),
            ("step s2", 0) => Reply::Tool(
                "run_command",
                json!({"command": "sh", "args": ["-c", "cat notes.txt && echo ran > ran.txt"]}),
            ),
            ("step s2", _) => {
                let results = call.tool_results.join(" | ");
                if results.contains("hello") {
                    step_done("the command printed hello")
                } else {
                    blocked(&format!("the command did not run: {results}"))
                }
            }
            _ => Reply::Text("?".into()),
        }
    })
    .await;
    let approver = Scripted::new(&[true]);
    let (report, events) = run_plain(&rig, approver.clone()).await;
    let seen = approver.seen();
    if seen.is_empty() {
        // No usable process sandbox on this host (no bubblewrap): the call
        // was refused before the approval stage. Nothing ran unsandboxed.
        assert!(!rig.workspace.join("ran.txt").exists());
        eprintln!("no process sandbox here; the command approval was not exercised: {events:#?}");
        return;
    }
    assert_eq!(seen.len(), 1, "{seen:#?}");
    assert_eq!(seen[0].tool, "run_command");
    assert_eq!(seen[0].role, "verifier");
    assert!(seen[0].arguments.contains("cat notes.txt"));
    let result = step(&events, "s2");
    assert_eq!(
        result.status,
        SubagentStatus::Done,
        "{result:#?} {events:#?}"
    );
    assert!(rig.workspace.join("ran.txt").exists(), "the command ran");
    assert_eq!(report.result, RunResult::Completed, "{report:#?}");
}

#[cfg(target_os = "linux")]
async fn run_plain(
    rig: &Rig,
    approver: Arc<Scripted>,
) -> (harness::state::FinalReport, Vec<OrchestratorEvent>) {
    let (mut orchestrator, mut events) = rig.orchestrator(config()).await;
    orchestrator.set_tool_approver(Some(approver));
    orchestrator.handle_request("add a note").await.unwrap();
    let outcome = orchestrator
        .handle(OrchestratorCommand::Approve)
        .await
        .unwrap();
    let Outcome::Finished { report } = outcome else {
        panic!("expected the run to finish, got {outcome:?}");
    };
    (report, drain(&mut events))
}
