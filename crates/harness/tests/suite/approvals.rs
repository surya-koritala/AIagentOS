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

// ─── Calls listed in the approved plan ───────────────────────────────────────

const OTHER: &str = "other.txt";

/// The delete plan, with `calls` listed on step s2 and an optional step s3
/// that deletes too but lists nothing.
fn listed_plan(calls: Value, with_s3: bool) -> Value {
    let mut steps = vec![
        json!({"id": "s1", "title": "look", "role": "explorer", "tools": ["read_file"]}),
        json!({"id": "s2", "title": "remove the stale file", "role": "implementer",
               "tools": ["delete_file", "spawn_agent"], "depends_on": ["s1"], "changing": true,
               "calls": calls}),
    ];
    if with_s3 {
        steps.push(
            json!({"id": "s3", "title": "remove it again", "role": "implementer",
                          "tools": ["delete_file"], "depends_on": ["s2"], "changing": true}),
        );
    }
    Value::Array(steps)
}

fn delete_victim() -> Value {
    json!([{"tool": "delete_file", "arguments": {"path": VICTIM}}])
}

/// What each step's worker does: the replies of its rounds, in order; after
/// them it reports what its calls returned.
type Rounds = Vec<(&'static str, Vec<Reply>)>;

fn workers(
    plan: Value,
    rounds: impl Fn() -> Rounds + Send + Sync + 'static,
) -> impl Fn(&Call) -> Reply + Send + Sync + 'static {
    move |call| {
        if let Some(reply) = phases(call, plan.clone(), delete_done()) {
            return reply;
        }
        if call.phase == "step s1" {
            return step_done("looked");
        }
        let script = rounds();
        let Some((_, mut replies)) = script
            .into_iter()
            .find(|(phase, _)| call.phase == format!("step {phase}"))
        else {
            return step_done("nothing to do");
        };
        if call.round() < replies.len() {
            return replies.remove(call.round());
        }
        let results = call.tool_results.join(" | ");
        if results.contains("denied") || results.contains("requires") || results.contains("refused")
        {
            blocked(&format!("refused: {results}"))
        } else {
            step_done(&format!("done: {results}"))
        }
    }
}

fn delete(path: &str) -> Reply {
    Reply::Tool("delete_file", json!({"path": path}))
}

async fn listed_rig(plan: Value, rounds: impl Fn() -> Rounds + Send + Sync + 'static) -> Rig {
    let rig = Rig::with_profile(
        "elevated",
        kernel::IsolationLevel::Filesystem,
        workers(plan, rounds),
    )
    .await;
    std::fs::write(rig.workspace.join(VICTIM), "precious").unwrap();
    std::fs::write(rig.workspace.join(OTHER), "keep me").unwrap();
    rig
}

/// The decisions taken from the plan, by step.
fn plan_decisions(events: &[OrchestratorEvent]) -> Vec<(String, u64)> {
    events
        .iter()
        .filter_map(|event| match event {
            OrchestratorEvent::ToolApprovalDecided {
                step_id,
                approved: true,
                plan_version: Some(version),
                ..
            } => Some((step_id.clone(), *version)),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_call_the_approved_plan_lists_runs_without_asking_and_the_receipt_says_so() {
    let rig = listed_rig(listed_plan(delete_victim(), false), || {
        vec![("s2", vec![delete(VICTIM)])]
    })
    .await;
    let (mut orchestrator, mut events) = rig.orchestrator(config()).await;
    // Anyone asked would say no.
    let approver = Scripted::new(&[false]);
    orchestrator.set_tool_approver(Some(approver.clone()));
    let outcome = orchestrator.handle_request("clean up").await.unwrap();
    let Outcome::NeedsApproval { request, .. } = outcome else {
        panic!("expected an approval request, got {outcome:?}");
    };
    // The user sees the call they approve with the plan.
    let shown = harness::render::render_approval_request(&request);
    assert!(
        shown.contains("delete_file") && shown.contains(VICTIM),
        "{shown}"
    );
    let plan_text = orchestrator
        .workspace()
        .read_markdown(harness::docs::SessionFile::Plan)
        .unwrap()
        .unwrap();
    assert!(plan_text.contains("Approved with the plan"), "{plan_text}");
    let outcome = orchestrator
        .handle(OrchestratorCommand::Approve)
        .await
        .unwrap();
    let Outcome::Finished { report } = outcome else {
        panic!("expected the run to finish, got {outcome:?}");
    };
    let events = drain(&mut events);

    assert!(approver.seen().is_empty(), "{:#?}", approver.seen());
    assert!(!rig.workspace.join(VICTIM).exists(), "the listed call ran");
    assert_eq!(report.result, RunResult::Completed, "{report:#?}");
    assert_eq!(plan_decisions(&events), vec![("s2".to_string(), 1)]);

    // The worker's signed receipt names the plan approval it used.
    let worker = events
        .iter()
        .find_map(|event| match event {
            OrchestratorEvent::ToolApprovalDecided { agent, .. } => Some(*agent),
            _ => None,
        })
        .unwrap();
    let receipts = rig.kernel.verify_stored_receipt_chain(worker).unwrap();
    let call = receipts
        .iter()
        .flat_map(|verified| verified.receipt.tool_calls.iter())
        .find(|call| call.name == "delete_file" && call.executed)
        .expect("the delete is receipted");
    assert_eq!(call.approval_used.as_deref(), Some("user"));
    let source = call.approval_source.as_deref().unwrap_or_default();
    assert!(
        source.starts_with("plan:v1:sha256:") && source.ends_with(":s2"),
        "{source}"
    );
}

#[tokio::test]
async fn other_arguments_and_uses_beyond_the_listed_count_still_ask() {
    // Listed with the arguments as JSON text, the form a schema-constrained
    // plan reply uses.
    let listed = json!([{"tool": "delete_file", "arguments": format!("{{\"path\": \"{VICTIM}\"}}"), "uses": 1}]);
    let rig = listed_rig(listed_plan(listed, false), || {
        vec![("s2", vec![delete(OTHER), delete(VICTIM), delete(VICTIM)])]
    })
    .await;
    let approver = Scripted::new(&[false]);
    let (_report, events) = run(&rig, Some(approver.clone())).await;
    let seen = approver.seen();
    let asked: Vec<&str> = seen
        .iter()
        .map(|request| request.arguments.as_str())
        .collect();
    // The unlisted path asked; the listed call ran once; its repeat asked.
    assert!(
        asked.iter().any(|arguments| arguments.contains(OTHER)),
        "{asked:?}"
    );
    assert!(
        asked.iter().any(|arguments| arguments.contains(VICTIM)),
        "{asked:?}"
    );
    assert!(
        rig.workspace.join(OTHER).exists(),
        "the denied call did not run"
    );
    assert!(!rig.workspace.join(VICTIM).exists());
    assert_eq!(plan_decisions(&events), vec![("s2".to_string(), 1)]);
}

#[tokio::test]
async fn a_listed_call_is_not_answered_for_another_step_or_a_helper() {
    let rig = listed_rig(listed_plan(delete_victim(), true), || {
        vec![
            // s2's worker hands the listed call to a helper instead.
            (
                "s2",
                vec![Reply::Tool(
                    "spawn_agent",
                    json!({"task": "delete victim.txt", "role": "helper", "read_only": false}),
                )],
            ),
            ("s2.d1", vec![delete(VICTIM)]),
            // s3 lists nothing.
            ("s3", vec![delete(VICTIM)]),
        ]
    })
    .await;
    let approver = Scripted::new(&[false]);
    let (_report, events) = run(&rig, Some(approver.clone())).await;
    let steps: Vec<String> = approver
        .seen()
        .iter()
        .map(|request| request.step_id.clone())
        .collect();
    assert!(steps.iter().any(|step| step == "s2.d1"), "{steps:?}");
    assert!(
        rig.workspace.join(VICTIM).exists(),
        "nobody was let through"
    );
    assert!(plan_decisions(&events).is_empty(), "{events:#?}");
}

#[tokio::test]
async fn a_listed_call_in_another_step_asks() {
    let rig = listed_rig(listed_plan(delete_victim(), true), || {
        vec![("s2", Vec::new()), ("s3", vec![delete(VICTIM)])]
    })
    .await;
    let approver = Scripted::new(&[false]);
    let (_report, events) = run(&rig, Some(approver.clone())).await;
    let seen = approver.seen();
    assert_eq!(seen.len(), 2, "s3 asked, and again on its retry: {seen:#?}");
    assert!(seen.iter().all(|request| request.step_id == "s3"));
    assert!(rig.workspace.join(VICTIM).exists());
    assert!(plan_decisions(&events).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plan_recorded_after_the_approval_voids_the_listed_calls() {
    let rig = listed_rig(listed_plan(delete_victim(), false), || {
        vec![("s2", vec![delete(OTHER), delete(VICTIM)])]
    })
    .await;
    let (kernel, agent) = (rig.kernel.clone(), rig.agent);
    let conversation: Arc<Mutex<String>> = Arc::default();
    let seen_conversation = conversation.clone();
    // While the first (unlisted) call waits, a revised plan is recorded: the
    // kernel drops the approval of version 1.
    let approver = Arc::new(Scripted {
        answers: Mutex::new(vec![false]),
        seen: Mutex::new(Vec::new()),
        before_answer: Some(Box::new(move |_| {
            let conversation = seen_conversation.lock().unwrap().clone();
            kernel
                .record_plan(agent, &conversation, 2, "sha256:revised")
                .unwrap();
        })),
    });
    let (mut orchestrator, mut events) = rig.orchestrator(config()).await;
    *conversation.lock().unwrap() = orchestrator.workspace().conversation().to_string();
    orchestrator.set_tool_approver(Some(approver.clone()));
    orchestrator.handle_request("clean up").await.unwrap();
    let _ = orchestrator.handle(OrchestratorCommand::Approve).await;
    let events = drain(&mut events);
    assert!(
        rig.workspace.join(VICTIM).exists(),
        "the listed call did not run"
    );
    assert!(plan_decisions(&events).is_empty(), "{events:#?}");
}

#[tokio::test]
async fn without_an_approver_only_the_listed_calls_run() {
    let rig = listed_rig(listed_plan(delete_victim(), false), || {
        vec![("s2", vec![delete(OTHER), delete(VICTIM)])]
    })
    .await;
    let (_report, events) = run(&rig, None).await;
    assert!(!rig.workspace.join(VICTIM).exists(), "the listed call ran");
    assert!(
        rig.workspace.join(OTHER).exists(),
        "the unlisted call was refused"
    );
    assert_eq!(plan_decisions(&events), vec![("s2".to_string(), 1)]);
    assert!(events.iter().any(|event| matches!(
        event,
        OrchestratorEvent::ToolApprovalDecided {
            approved: false,
            plan_version: None,
            ..
        }
    )));
}

#[tokio::test]
async fn a_plan_approved_by_configuration_approves_no_listed_call() {
    let rig = listed_rig(listed_plan(delete_victim(), false), || {
        vec![("s2", vec![delete(VICTIM)])]
    })
    .await;
    let config = HarnessConfig {
        auto_approve: harness::AutoApprove::Always,
        ..config()
    };
    let (mut orchestrator, mut events) = rig.orchestrator(config).await;
    let outcome = orchestrator.handle_request("clean up").await.unwrap();
    assert!(matches!(outcome, Outcome::Finished { .. }), "{outcome:?}");
    assert!(rig.workspace.join(VICTIM).exists());
    assert!(plan_decisions(&drain(&mut events)).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_voids_the_listed_calls() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let stall = Arc::new(AtomicBool::new(true));
    let first = stall.clone();
    let plan = json!([
        {"id": "s1", "title": "write a note", "role": "implementer", "tools": ["write_file"],
         "changing": true},
        {"id": "s2", "title": "remove the stale file", "role": "implementer",
         "tools": ["delete_file"], "depends_on": ["s1"], "changing": true,
         "calls": delete_victim()},
    ]);
    let script = workers(plan, || vec![("s2", vec![delete(VICTIM)])]);
    let rig = Rig::with_profile(
        "elevated",
        kernel::IsolationLevel::Filesystem,
        move |call| {
            if call.phase == "step s1" && first.swap(false, Ordering::SeqCst) {
                // The process stops while the first step runs.
                return Reply::After(
                    std::time::Duration::from_secs(30),
                    Box::new(step_done("late")),
                );
            }
            if call.phase == "step s1" {
                return step_done("wrote it");
            }
            script(call)
        },
    )
    .await;
    std::fs::write(rig.workspace.join(VICTIM), "precious").unwrap();
    {
        let (mut orchestrator, _events) = rig.orchestrator(config()).await;
        orchestrator.handle_request("clean up").await.unwrap();
        let interrupted = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            orchestrator.handle(OrchestratorCommand::Approve),
        )
        .await;
        assert!(interrupted.is_err(), "the run was cut off mid-step");
    }
    assert!(!stall.load(Ordering::SeqCst));
    // After the restart nothing the old approval listed is usable: the run
    // asks for the plan again before anything else changes.
    let (mut orchestrator, mut events) = rig.orchestrator(config()).await;
    let approver = Scripted::new(&[false]);
    orchestrator.set_tool_approver(Some(approver.clone()));
    let outcome = orchestrator
        .handle(OrchestratorCommand::Resume)
        .await
        .unwrap();
    assert!(
        matches!(outcome, Outcome::NeedsApproval { .. }),
        "{outcome:?}"
    );
    assert!(rig.workspace.join(VICTIM).exists());
    assert!(plan_decisions(&drain(&mut events)).is_empty());
    // A new approval lists the call again, once.
    let outcome = orchestrator
        .handle(OrchestratorCommand::Approve)
        .await
        .unwrap();
    assert!(matches!(outcome, Outcome::Finished { .. }), "{outcome:?}");
    assert!(approver.seen().is_empty(), "{:#?}", approver.seen());
    assert!(!rig.workspace.join(VICTIM).exists());
    assert_eq!(
        plan_decisions(&drain(&mut events)),
        vec![("s2".to_string(), 1)]
    );
}
