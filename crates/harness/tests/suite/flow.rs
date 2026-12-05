//! #472 and #475: triage, understand, define done, plan, report, the approval
//! boundary, verification and resuming.

use std::sync::Arc;

use harness::docs::{
    Brief, CheckStatus, DecisionKind, Decisions, DoneContract, Plan, QuestionStatus, StepKind,
    StepStatus,
};
use harness::port::InProcessKernel;
use harness::state::{Mode, OrchestratorCommand, Outcome, Phase, RunResult, SubagentStatus};
use harness::{AutoApprove, HarnessConfig, Orchestrator, OrchestratorEvent};
use serde_json::json;

use crate::common::{
    drain, json_reply, kernel_at, main_config, main_phase, register, step_done, triage, understand,
    Call, Reply, Rig,
};

fn two_steps() -> serde_json::Value {
    json!([
        {"id": "s1", "title": "look at the workspace", "detail": "list it", "role": "explorer",
         "tools": ["list_directory"], "changing": false},
        {"id": "s2", "title": "write the note", "detail": "write notes.txt", "role": "writer",
         "tools": ["write_file"], "depends_on": ["s1"], "changing": true},
    ])
}

/// A model that plans "look, then write notes.txt" and carries it out.
fn note_script(mode: &'static str) -> impl Fn(&Call) -> Reply + Send + Sync + 'static {
    move |call| {
        if let Some(reply) = main_phase(call, mode, two_steps()) {
            return reply;
        }
        match (call.phase.as_str(), call.round()) {
            ("step s1", _) => step_done("the workspace is empty"),
            ("step s2", 0) => Reply::Tool(
                "write_file",
                json!({"path": "notes.txt", "content": "hello"}),
            ),
            ("step s2", _) => json_reply(json!({
                "status": "done", "summary": "wrote the note",
                "findings": [], "files_touched": ["notes.txt"], "open_questions": [],
            })),
            _ => Reply::Text("plain answer".into()),
        }
    }
}

fn approval(outcome: Outcome) -> (harness::state::Report, harness::state::ApprovalRequest) {
    match outcome {
        Outcome::NeedsApproval { report, request } => (report, request),
        other => panic!("expected an approval request, got {other:?}"),
    }
}

fn finished(outcome: Outcome) -> harness::state::FinalReport {
    match outcome {
        Outcome::Finished { report } => report,
        other => panic!("expected the run to finish, got {other:?}"),
    }
}

#[tokio::test]
async fn a_question_is_answered_directly_and_says_so() {
    let rig = Rig::new(|call| match call.phase.as_str() {
        "triage" => triage("direct"),
        _ => Reply::Text("Paris.".into()),
    })
    .await;
    let (mut orchestrator, mut events) = rig.orchestrator(HarnessConfig::default()).await;
    let report = finished(
        orchestrator
            .handle_request("What is the capital of France?")
            .await
            .unwrap(),
    );
    assert_eq!(report.mode, Mode::Direct);
    assert_eq!(report.result, RunResult::Answered);
    assert_eq!(report.summary, "Paris.");
    assert!(!report.mode_reason.is_empty());
    assert!(orchestrator.files_written().unwrap().is_empty());
    let events = drain(&mut events);
    assert!(events.iter().any(|event| matches!(
        event,
        OrchestratorEvent::ModeChosen {
            mode: Mode::Direct,
            ..
        }
    )));
    // No planning phases ran.
    assert_eq!(rig.recorder.count("understand"), 0);
    assert_eq!(rig.recorder.count("plan"), 0);
}

#[tokio::test]
async fn triage_chooses_light_and_full_and_guards_direct() {
    // The model says "light".
    let rig = Rig::new(note_script("light")).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    orchestrator.handle_request("add a note").await.unwrap();
    assert_eq!(orchestrator.state().mode, Some(Mode::Light));

    // The model says "full".
    let rig = Rig::new(note_script("full")).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    orchestrator.handle_request("add a note").await.unwrap();
    assert_eq!(orchestrator.state().mode, Some(Mode::Full));

    // The model says "direct" for a request that asks for a change: it is
    // planned anyway.
    let rig = Rig::new(note_script("direct")).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    orchestrator
        .handle_request("Delete the old notes file and write a new one")
        .await
        .unwrap();
    assert_eq!(orchestrator.state().mode, Some(Mode::Light));
    assert!(orchestrator
        .state()
        .mode_reason
        .contains("asks for a change"));

    // Unreadable triage output (twice: the reply and its repair): heuristics.
    let rig = Rig::new(|call| match call.phase.as_str() {
        "triage" | "repair" => Reply::Text("no idea".into()),
        _ => note_script("full")(call),
    })
    .await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    orchestrator
        .handle_request("Refactor the parser, update the docs and fix the flaky test")
        .await
        .unwrap();
    assert_eq!(orchestrator.state().mode, Some(Mode::Full));
    assert!(orchestrator.state().mode_reason.contains("heuristics"));

    // A forced mode skips the triage call.
    let rig = Rig::new(note_script("direct")).await;
    let config = HarnessConfig {
        force_mode: Some(Mode::Full),
        ..HarnessConfig::default()
    };
    let (mut orchestrator, _events) = rig.orchestrator(config).await;
    orchestrator.handle_request("add a note").await.unwrap();
    assert_eq!(orchestrator.state().mode, Some(Mode::Full));
    assert_eq!(rig.recorder.count("triage"), 0);
}

#[tokio::test]
async fn research_runs_and_changes_wait_for_approval() {
    let rig = Rig::new(note_script("full")).await;
    let (mut orchestrator, mut events) = rig.orchestrator(HarnessConfig::default()).await;
    let note = rig.workspace.join("notes.txt");

    let (report, request) = approval(orchestrator.handle_request("add a note").await.unwrap());
    assert_eq!(orchestrator.phase(), Phase::AwaitApproval);
    assert!(!note.exists(), "nothing changes before approval");
    // Research ran; the changing step did not.
    let plan = orchestrator.workspace().read::<Plan>().unwrap().unwrap();
    assert_eq!(plan.step("s1").unwrap().kind, StepKind::ReadOnly);
    assert_eq!(plan.step("s1").unwrap().status, StepStatus::Done);
    assert_eq!(plan.step("s2").unwrap().kind, StepKind::Changing);
    assert_eq!(plan.step("s2").unwrap().status, StepStatus::Pending);
    assert_eq!(rig.recorder.count("step s2"), 0);
    // The report says what was found, what will be done, what will change and
    // what will not.
    assert_eq!(report.plan_version, 1);
    assert_eq!(report.found, "what research found");
    assert_eq!(report.proposal, "what we will do");
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.will_change, vec!["notes.txt"]);
    assert_eq!(report.will_not_do, vec!["anything outside the workspace"]);
    assert_eq!(report.open_risks, vec!["the note may already exist"]);
    assert_eq!(request.plan_version, 1);
    assert_eq!(request.digest, plan.approval_digest());
    assert_eq!(request.changing_steps.len(), 1);
    assert!(request.prompt.contains("changes to this plan"));
    // The kernel holds the agent in research mode with this plan unapproved.
    let status = rig.kernel.run_mode(rig.agent).unwrap();
    assert!(!status.approved);
    assert_eq!(status.plan.unwrap().digest, request.digest);
    // Every document exists by now.
    assert_eq!(
        orchestrator.files_written().unwrap(),
        [
            "brief.md",
            "done.md",
            "plan.md",
            "findings.md",
            "decisions.md",
            "log.md"
        ]
    );

    let report = finished(
        orchestrator
            .handle(OrchestratorCommand::Approve)
            .await
            .unwrap(),
    );
    assert_eq!(report.result, RunResult::Completed);
    assert_eq!(std::fs::read_to_string(&note).unwrap(), "hello");
    assert_eq!(report.files_touched, vec!["notes.txt"]);
    assert!(report
        .steps
        .iter()
        .all(|step| step.status == StepStatus::Done));
    // The final report separates what was verified from what was not.
    assert_eq!(report.verified.len(), 1);
    assert_eq!(report.verified[0].id, "c1");
    assert_eq!(report.verified[0].status, CheckStatus::Passed);
    // A manual check is listed for the user and never passed.
    assert!(report.failed.is_empty() && report.not_verified.is_empty());
    assert_eq!(report.manual_checks.len(), 1);
    assert_eq!(report.manual_checks[0].id, "c2");
    assert_eq!(report.manual_checks[0].status, CheckStatus::NotVerified);
    let done = orchestrator
        .workspace()
        .read::<DoneContract>()
        .unwrap()
        .unwrap();
    assert_eq!(done.checks[0].status, CheckStatus::Passed);
    assert_eq!(done.checks[1].status, CheckStatus::NotVerified);
    // The approval ended with the run.
    assert!(!rig.kernel.run_mode(rig.agent).unwrap().approved);
    let decisions = orchestrator
        .workspace()
        .read::<Decisions>()
        .unwrap()
        .unwrap();
    assert!(decisions
        .items
        .iter()
        .any(|decision| decision.kind == DecisionKind::Approval));

    let events = drain(&mut events);
    let phases: Vec<Phase> = events
        .iter()
        .filter_map(|event| match event {
            OrchestratorEvent::PhaseChanged { to, .. } => Some(*to),
            _ => None,
        })
        .collect();
    assert_eq!(
        phases,
        [
            Phase::Triage,
            Phase::Understand,
            Phase::DefineDone,
            Phase::Plan,
            Phase::Research,
            Phase::Report,
            Phase::AwaitApproval,
            Phase::Execute,
            Phase::Verify,
            Phase::Final,
        ]
    );
    assert!(events.iter().any(|event| matches!(
        event,
        OrchestratorEvent::PlanApproved {
            plan_version: 1,
            automatic: false
        }
    )));
}

#[tokio::test]
async fn a_changing_tool_is_refused_before_approval_for_main_and_sub_agents() {
    // The main agent tries to write while "understanding"; the research
    // sub-agent tries to write during its read-only step.
    let rig = Rig::new(|call| match (call.phase.as_str(), call.round()) {
        ("understand", 0) => Reply::Tool(
            "write_file",
            json!({"path": "early.txt", "content": "too early"}),
        ),
        ("step s1", 0) => Reply::Tool(
            "write_file",
            json!({"path": "sneaky.txt", "content": "from research"}),
        ),
        ("step s1", 1) => Reply::Tool("run_command", json!({"command": "touch", "args": ["x"]})),
        _ => note_script("full")(call),
    })
    .await;
    let (mut orchestrator, mut events) = rig.orchestrator(HarnessConfig::default()).await;
    approval(orchestrator.handle_request("add a note").await.unwrap());

    assert!(!rig.workspace.join("early.txt").exists());
    assert!(!rig.workspace.join("sneaky.txt").exists());
    assert!(!rig.workspace.join("x").exists());
    let denied: Vec<(String, String)> = drain(&mut events)
        .into_iter()
        .filter_map(|event| match event {
            OrchestratorEvent::ToolDenied { tool, reason, .. } => Some((tool, reason)),
            _ => None,
        })
        .collect();
    assert_eq!(denied.len(), 3, "{denied:?}");
    for (tool, reason) in &denied {
        assert!(
            reason.contains("plan has not been approved"),
            "{tool} was refused for another reason: {reason}"
        );
    }
    let result = &orchestrator.state().results[0];
    assert_eq!(result.denied_tools.len(), 2);
    // The refusals are visible in the report's problems.
    let report = orchestrator.state().report.clone().unwrap();
    assert!(report
        .problems
        .iter()
        .any(|problem| problem.contains("write_file")));
}

#[tokio::test]
async fn requesting_changes_makes_a_new_plan_version_and_drops_the_approval() {
    let rig = Rig::new(note_script("full")).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let (_, first) = approval(orchestrator.handle_request("add a note").await.unwrap());

    let (report, second) = approval(
        orchestrator
            .handle(OrchestratorCommand::RequestChanges {
                feedback: "call the file notes.txt, not note.txt".into(),
            })
            .await
            .unwrap(),
    );
    assert_eq!(report.plan_version, 2);
    assert_eq!(second.plan_version, 2);
    assert_ne!(second.digest, first.digest);
    assert_eq!(rig.recorder.count("plan"), 2);
    // The second planning prompt carried the feedback and the old plan.
    let prompts = rig.recorder.prompts.lock().unwrap().clone();
    let replanned = prompts
        .iter()
        .filter(|prompt| prompt.starts_with("[orchestrator phase: plan]"))
        .nth(1)
        .unwrap();
    assert!(replanned.contains("call the file notes.txt, not note.txt"));
    assert!(replanned.contains("plan version 1"));
    // What the user changed may change what "done" means, so the contract
    // was written again first, from the feedback and the checks so far.
    assert_eq!(rig.recorder.count("define-done"), 2);
    let redefined = prompts
        .iter()
        .filter(|prompt| prompt.starts_with("[orchestrator phase: define-done]"))
        .nth(1)
        .unwrap();
    assert!(redefined.contains("call the file notes.txt, not note.txt"));
    assert!(redefined.contains("The checks so far:"));
    assert!(redefined.contains("the note exists"));
    let first_definition = prompts
        .iter()
        .find(|prompt| prompt.starts_with("[orchestrator phase: define-done]"))
        .unwrap();
    assert!(!first_definition.contains("The checks so far:"));
    assert!(!first_definition.contains("{{feedback}}"));
    assert!(!rig.workspace.join("notes.txt").exists());

    // The old plan can no longer be approved at the kernel.
    let conversation = orchestrator.workspace().conversation().to_string();
    assert!(rig
        .kernel
        .approve_plan(rig.agent, &conversation, first.plan_version, &first.digest)
        .is_err());
    assert!(!rig.kernel.run_mode(rig.agent).unwrap().approved);
    let decisions = orchestrator
        .workspace()
        .read::<Decisions>()
        .unwrap()
        .unwrap();
    assert!(decisions
        .items
        .iter()
        .any(|decision| decision.kind == DecisionKind::ChangeRequest));

    let report = finished(
        orchestrator
            .handle(OrchestratorCommand::Approve)
            .await
            .unwrap(),
    );
    assert_eq!(report.result, RunResult::Completed);
    assert!(rig.workspace.join("notes.txt").exists());
}

#[tokio::test]
async fn rejecting_a_plan_changes_nothing() {
    let rig = Rig::new(note_script("full")).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    approval(orchestrator.handle_request("add a note").await.unwrap());
    let report = finished(
        orchestrator
            .handle(OrchestratorCommand::Reject)
            .await
            .unwrap(),
    );
    assert_eq!(report.result, RunResult::Rejected);
    assert!(report.summary.contains("Nothing was changed"));
    assert!(!rig.workspace.join("notes.txt").exists());
    assert_eq!(rig.recorder.count("step s2"), 0);
    let plan = orchestrator.workspace().read::<Plan>().unwrap().unwrap();
    assert_eq!(plan.step("s2").unwrap().status, StepStatus::Skipped);
    // Commands that do not fit the state are refused.
    assert!(orchestrator
        .handle(OrchestratorCommand::Approve)
        .await
        .is_err());
}

#[tokio::test]
async fn questions_are_resolved_from_files_first_and_asked_in_one_batch() {
    let rig = Rig::new(|call| match call.phase.as_str() {
        "understand" => understand(json!([
            {"id": "q1", "question": "Which file holds the notes?", "changes_plan": true},
            {"id": "q2", "question": "Short or long wording?", "changes_plan": true,
             "choices": ["short", "long"]},
            {"id": "q3", "question": "Which editor does the user like?", "changes_plan": false},
            {"id": "q4", "question": "Overwrite an existing note?", "changes_plan": true},
        ])),
        "resolve" => json_reply(json!({"resolutions": [
            {"id": "q1", "resolved": true, "answer": "notes.txt", "source": "README.md"},
            {"id": "q2", "resolved": false},
            {"id": "q4", "resolved": false},
        ]})),
        _ => note_script("full")(call),
    })
    .await;
    let (mut orchestrator, mut events) = rig.orchestrator(HarnessConfig::default()).await;
    let Outcome::NeedsAnswers { questions } =
        orchestrator.handle_request("add a note").await.unwrap()
    else {
        panic!("expected questions");
    };
    // Only what files could not settle and what changes the plan is asked.
    let asked: Vec<&str> = questions
        .iter()
        .map(|question| question.id.as_str())
        .collect();
    assert_eq!(asked, ["q2", "q4"]);
    assert_eq!(questions[0].choices, ["short", "long"]);
    assert_eq!(orchestrator.phase(), Phase::AskUser);
    let brief = orchestrator.workspace().read::<Brief>().unwrap().unwrap();
    let status = |id: &str| {
        brief
            .open_questions
            .iter()
            .find(|question| question.id == id)
            .unwrap()
            .clone()
    };
    assert_eq!(status("q1").status, QuestionStatus::Resolved);
    assert_eq!(status("q1").source.as_deref(), Some("README.md"));
    assert_eq!(status("q2").status, QuestionStatus::Open);
    assert_eq!(status("q3").status, QuestionStatus::Assumed);
    assert!(brief
        .assumptions
        .iter()
        .any(|assumption| assumption.contains("Which editor")));

    // One answer given, one left out: the run goes on, with the gap stated.
    let outcome = orchestrator
        .handle(OrchestratorCommand::Answer {
            answers: vec![("q2".into(), "short".into())],
        })
        .await
        .unwrap();
    approval(outcome);
    let brief = orchestrator.workspace().read::<Brief>().unwrap().unwrap();
    let q2 = brief.open_questions.iter().find(|q| q.id == "q2").unwrap();
    assert_eq!(q2.status, QuestionStatus::Answered);
    assert_eq!(q2.answer.as_deref(), Some("short"));
    let q4 = brief.open_questions.iter().find(|q| q.id == "q4").unwrap();
    assert_eq!(q4.status, QuestionStatus::Assumed);
    // Exactly one round of questions reached the user.
    let rounds = drain(&mut events)
        .into_iter()
        .filter(|event| matches!(event, OrchestratorEvent::Questions { .. }))
        .count();
    assert_eq!(rounds, 1);
    // The plan was written with the answers in the brief.
    let plan_prompt = rig.recorder.prompt_for("plan").unwrap();
    assert!(plan_prompt.contains("short"));
}

#[tokio::test]
async fn auto_approve_always_runs_the_plan_and_records_it() {
    let rig = Rig::new(note_script("full")).await;
    let config = HarnessConfig {
        auto_approve: AutoApprove::Always,
        ..HarnessConfig::default()
    };
    let (mut orchestrator, mut events) = rig.orchestrator(config).await;
    let report = finished(orchestrator.handle_request("add a note").await.unwrap());
    assert_eq!(report.result, RunResult::Completed);
    assert!(rig.workspace.join("notes.txt").exists());
    assert!(drain(&mut events).iter().any(|event| matches!(
        event,
        OrchestratorEvent::PlanApproved {
            automatic: true,
            ..
        }
    )));
    let decisions = orchestrator
        .workspace()
        .read::<Decisions>()
        .unwrap()
        .unwrap();
    assert!(decisions
        .items
        .iter()
        .any(|decision| decision.text.contains("auto_approve")));
}

#[tokio::test]
async fn a_plan_of_read_only_steps_needs_no_approval() {
    let rig = Rig::new(|call| {
        let steps = json!([
            {"id": "s1", "title": "look", "tools": ["list_directory"], "changing": false},
            {"id": "s2", "title": "read", "tools": ["read_file"], "depends_on": ["s1"]},
        ]);
        main_phase(call, "full", steps).unwrap_or_else(|| step_done("looked"))
    })
    .await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let report = finished(
        orchestrator
            .handle_request("what is in here")
            .await
            .unwrap(),
    );
    assert_eq!(report.result, RunResult::Completed);
    assert_eq!(report.steps.len(), 2);
    assert!(orchestrator.state().approval_request.is_none());
}

#[tokio::test]
async fn a_step_is_changing_if_any_of_its_tools_is_whatever_the_model_says() {
    let rig = Rig::new(|call| {
        let steps = json!([
            // Claimed read-only, but names a writing tool.
            {"id": "s1", "title": "tidy", "tools": ["read_file", "delete_file"], "changing": false},
            // Unknown tools are not assumed to be harmless.
            {"id": "s2", "title": "magic", "tools": ["no_such_tool"], "changing": false},
            {"id": "s3", "title": "look", "tools": ["read_file"], "changing": false,
             "depends_on": ["s9", "s1"]},
        ]);
        main_phase(call, "full", steps).unwrap_or_else(|| step_done("ok"))
    })
    .await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let (_, request) = approval(orchestrator.handle_request("tidy up").await.unwrap());
    let plan = orchestrator.workspace().read::<Plan>().unwrap().unwrap();
    assert_eq!(plan.step("s1").unwrap().kind, StepKind::Changing);
    assert_eq!(plan.step("s2").unwrap().kind, StepKind::Changing);
    assert_eq!(plan.step("s3").unwrap().kind, StepKind::ReadOnly);
    // A dependency on a step that does not exist is dropped; a read-only step
    // behind a changing one waits with it.
    assert_eq!(plan.step("s3").unwrap().depends_on, ["s1"]);
    assert_eq!(plan.step("s3").unwrap().status, StepStatus::Pending);
    assert_eq!(request.changing_steps.len(), 2);
    assert_eq!(rig.recorder.count("step s3"), 0);
}

#[tokio::test]
async fn a_failed_check_is_reported_as_failed_not_hidden() {
    // The changing step claims success but writes nothing.
    let rig = Rig::new(|call| match call.phase.as_str() {
        "step s2" => step_done("pretended to write the note"),
        _ => note_script("full")(call),
    })
    .await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    approval(orchestrator.handle_request("add a note").await.unwrap());
    let report = finished(
        orchestrator
            .handle(OrchestratorCommand::Approve)
            .await
            .unwrap(),
    );
    assert_eq!(report.result, RunResult::Failed);
    assert!(report.verified.is_empty());
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.failed[0].status, CheckStatus::Failed);
    let text = harness::render::render_final(&report);
    assert!(text.contains("Result: FAILED verification"));
    assert!(text.contains("Failed:\n  - c1"));
    assert!(text.contains("Not verified:"));
}

#[tokio::test]
async fn a_run_waiting_for_approval_resumes_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("data");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();

    let (agent, digest) = {
        let kernel = kernel_at(&database);
        register(&kernel, note_script("full"));
        let agent = kernel
            .create_agent_full(main_config(workspace.clone()))
            .await
            .unwrap()
            .id;
        let port = Arc::new(InProcessKernel::new(kernel));
        let mut orchestrator = Orchestrator::attach(port, agent, HarnessConfig::default(), None)
            .await
            .unwrap();
        let (_, request) = approval(orchestrator.handle_request("add a note").await.unwrap());
        (agent, request.digest)
    };

    // A new process: a new kernel on the same database.
    let kernel = kernel_at(&database);
    let recorder = register(&kernel, note_script("full"));
    // Before anything is attached the agent is already held in research mode.
    let status = kernel
        .run_mode(agent)
        .expect("the lockdown survives a restart");
    assert!(!status.approved);
    let port = Arc::new(InProcessKernel::new(Arc::clone(&kernel)));
    let mut orchestrator = Orchestrator::attach(port, agent, HarnessConfig::default(), None)
        .await
        .unwrap();
    assert_eq!(orchestrator.phase(), Phase::AwaitApproval);
    let (report, request) = approval(
        orchestrator
            .handle(OrchestratorCommand::Resume)
            .await
            .unwrap(),
    );
    assert_eq!(request.digest, digest);
    assert_eq!(report.plan_version, 1);
    assert_eq!(
        recorder.phases.lock().unwrap().len(),
        0,
        "resuming re-ran nothing"
    );
    assert!(!workspace.join("notes.txt").exists());

    let report = finished(
        orchestrator
            .handle(OrchestratorCommand::Approve)
            .await
            .unwrap(),
    );
    assert_eq!(report.result, RunResult::Completed);
    assert_eq!(
        std::fs::read_to_string(workspace.join("notes.txt")).unwrap(),
        "hello"
    );
    // Research was not repeated: only the changing step ran.
    assert_eq!(recorder.count("step s1"), 0);
    assert!(recorder.count("step s2") > 0);
    assert!(orchestrator
        .state()
        .results
        .iter()
        .all(|result| result.status == SubagentStatus::Done));
}

#[tokio::test]
async fn an_approval_does_not_survive_a_restart_mid_execution() {
    let rig = Rig::new(note_script("full")).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let (_, request) = approval(orchestrator.handle_request("add a note").await.unwrap());
    // Simulate the kernel losing the approval (what a restart does) while the
    // orchestrator's saved state still says "approved".
    let conversation = orchestrator.workspace().conversation().to_string();
    rig.kernel
        .approve_plan(
            rig.agent,
            &conversation,
            request.plan_version,
            &request.digest,
        )
        .unwrap();
    rig.kernel.revoke_plan_approval(rig.agent);
    drop(orchestrator);

    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let outcome = orchestrator
        .handle(OrchestratorCommand::Resume)
        .await
        .unwrap();
    approval(outcome);
    assert!(!rig.workspace.join("notes.txt").exists());
}

#[tokio::test]
async fn a_new_request_starts_a_new_plan_and_cannot_reuse_an_old_approval() {
    let rig = Rig::new(note_script("full")).await;
    let config = HarnessConfig {
        auto_approve: AutoApprove::Always,
        ..HarnessConfig::default()
    };
    let (mut orchestrator, _events) = rig.orchestrator(config).await;
    finished(orchestrator.handle_request("add a note").await.unwrap());
    drop(orchestrator);
    std::fs::remove_file(rig.workspace.join("notes.txt")).unwrap();

    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let (report, _) = approval(
        orchestrator
            .handle_request("add the note again")
            .await
            .unwrap(),
    );
    assert_eq!(report.plan_version, 2, "plan versions are not reused");
    assert_eq!(
        report.findings.len(),
        1,
        "the first request's findings are gone"
    );
    assert!(!rig.workspace.join("notes.txt").exists());
    assert!(!rig.kernel.run_mode(rig.agent).unwrap().approved);
}

#[tokio::test]
async fn triage_runs_on_the_auxiliary_model_when_one_is_configured() {
    // The main model would say "full"; the auxiliary one says "light".
    let rig = Rig::new(note_script("full")).await;
    let auxiliary = crate::common::register_as(
        &rig.kernel,
        "auxiliary",
        "small-model",
        false,
        |call| match call.phase.as_str() {
            "triage" => triage("light"),
            other => panic!("the auxiliary model was asked for {other:?}"),
        },
    );
    let config = HarnessConfig {
        auxiliary_provider: Some("auxiliary".into()),
        ..HarnessConfig::default()
    };
    let (mut orchestrator, _events) = rig.orchestrator(config).await;
    orchestrator.handle_request("add a note").await.unwrap();
    assert_eq!(orchestrator.state().mode, Some(Mode::Light));
    assert_eq!(auxiliary.count("triage"), 1);
    assert_eq!(
        rig.recorder.count("triage"),
        0,
        "the main model did not triage"
    );
    // The auxiliary agent was offered no tools.
    assert!(auxiliary.tools_for("triage")[0].is_empty());

    // An auxiliary provider that is not registered: the main model triages.
    let rig = Rig::new(note_script("full")).await;
    let config = HarnessConfig {
        auxiliary_provider: Some("missing".into()),
        ..HarnessConfig::default()
    };
    let (mut orchestrator, _events) = rig.orchestrator(config).await;
    orchestrator.handle_request("add a note").await.unwrap();
    assert_eq!(orchestrator.state().mode, Some(Mode::Full));
    assert_eq!(rig.recorder.count("triage"), 1);
}
