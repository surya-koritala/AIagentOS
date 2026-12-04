//! #474: sub-agent delegation with two-way questions.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use harness::docs::{DecisionKind, Decisions, Findings, Plan, StepStatus};
use harness::port::{KernelPort, ToolOutcome};
use harness::state::{
    Mode, OrchestratorCommand, Outcome, Phase, QuestionOrigin, RunResult, SubagentStatus,
};
use harness::{ChildBudget, HarnessConfig, OrchestratorEvent};
use serde_json::json;

use crate::common::{drain, json_reply, main_phase, step_done, Call, Reply, Rig};

fn research_only(steps: usize) -> serde_json::Value {
    json!((1..=steps)
        .map(|index| json!({
            "id": format!("s{index}"), "title": format!("look {index}"),
            "role": "explorer", "tools": ["read_file"], "changing": false,
        }))
        .collect::<Vec<_>>())
}

fn look_then_write() -> serde_json::Value {
    json!([
        {"id": "s1", "title": "look", "role": "explorer", "tools": ["read_file"]},
        {"id": "s2", "title": "write", "role": "writer", "tools": ["write_file"],
         "depends_on": ["s1"], "changing": true},
    ])
}

fn started(events: &[OrchestratorEvent], step: &str) -> Vec<kernel::AgentId> {
    events
        .iter()
        .filter_map(|event| match event {
            OrchestratorEvent::SubagentStarted { step_id, agent, .. } if step_id == step => {
                Some(*agent)
            }
            _ => None,
        })
        .collect()
}

fn finished(outcome: Outcome) -> harness::state::FinalReport {
    match outcome {
        Outcome::Finished { report } => report,
        other => panic!("expected the run to finish, got {other:?}"),
    }
}

#[tokio::test]
async fn a_sub_agent_asks_its_parent_and_continues_with_the_answer() {
    let rig = Rig::new(|call| {
        if let Some(reply) = main_phase(call, "full", research_only(1)) {
            return reply;
        }
        match (call.phase.as_str(), call.round()) {
            ("step s1", 0) => Reply::Tool(
                "ask_parent",
                json!({"question": "Which file holds the notes?", "context": "I see two candidates"}),
            ),
            ("step s1", _) => step_done(&format!("the parent said: {}", call.tool_results[0])),
            ("answer-child", _) => {
                assert!(call.prompt.contains("Which file holds the notes?"));
                assert!(call.prompt.contains("I see two candidates"));
                json_reply(json!({"can_answer": true, "answer": "notes.txt"}))
            }
            _ => Reply::Text("?".into()),
        }
    })
    .await;
    let (mut orchestrator, mut events) = rig.orchestrator(HarnessConfig::default()).await;
    let report = finished(orchestrator.handle_request("find the notes").await.unwrap());
    assert_eq!(report.result, RunResult::Completed);

    let result = &orchestrator.state().results[0];
    assert_eq!(result.status, SubagentStatus::Done);
    assert_eq!(result.question_rounds, 1);
    assert!(result.summary.contains("notes.txt"), "{}", result.summary);
    let events = drain(&mut events);
    assert!(events.iter().any(|event| matches!(
        event,
        OrchestratorEvent::SubagentQuestion { step_id, answer: Some(answer), .. }
            if step_id == "s1" && answer == "notes.txt"
    )));
    // The exchange is on record, and the finding reached findings.md.
    let decisions = orchestrator
        .workspace()
        .read::<Decisions>()
        .unwrap()
        .unwrap();
    assert!(decisions.items.iter().any(
        |decision| decision.kind == DecisionKind::ParentAnswer && decision.text == "notes.txt"
    ));
    let findings = orchestrator
        .workspace()
        .read::<Findings>()
        .unwrap()
        .unwrap();
    assert_eq!(findings.items[0].step_id, "s1");
    assert_eq!(findings.items[0].source, "explorer");
    // The sub-agent got a page, not the conversation.
    let page = rig.recorder.prompt_for("step s1").unwrap();
    assert!(page.contains("the task"), "the brief is on the page");
    assert!(page.contains("look 1"));
    assert!(!page.contains("[orchestrator phase: plan]"));
}

#[tokio::test]
async fn a_question_the_parent_cannot_answer_goes_to_the_user() {
    let rig = Rig::new(|call| {
        if let Some(reply) = main_phase(call, "full", research_only(1)) {
            return reply;
        }
        match (call.phase.as_str(), call.round()) {
            ("step s1", 0) => {
                Reply::Tool("ask_parent", json!({"question": "Short or long wording?"}))
            }
            ("step s1", _) => step_done(&format!("the user said: {}", call.tool_results[0])),
            ("answer-child", _) => json_reply(json!({"can_answer": false, "answer": ""})),
            _ => Reply::Text("?".into()),
        }
    })
    .await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let Outcome::NeedsAnswers { questions } =
        orchestrator.handle_request("write the note").await.unwrap()
    else {
        panic!("expected the sub-agent's question to reach the user");
    };
    assert_eq!(questions.len(), 1);
    assert_eq!(questions[0].question, "Short or long wording?");
    assert!(matches!(
        &questions[0].origin,
        QuestionOrigin::Child { step_id, .. } if step_id == "s1"
    ));
    assert_eq!(orchestrator.phase(), Phase::AskUser);
    let plan = orchestrator.workspace().read::<Plan>().unwrap().unwrap();
    assert_eq!(plan.step("s1").unwrap().status, StepStatus::Running);

    let report = finished(
        orchestrator
            .handle(OrchestratorCommand::Answer {
                answers: vec![(questions[0].id.clone(), "short".into())],
            })
            .await
            .unwrap(),
    );
    assert_eq!(report.result, RunResult::Completed);
    assert!(orchestrator.state().results[0].summary.contains("short"));
    // The step ran once: the sub-agent was resumed, not restarted.
    assert_eq!(
        rig.recorder
            .prompts
            .lock()
            .unwrap()
            .iter()
            .filter(|prompt| prompt.starts_with("[orchestrator phase: step s1]"))
            .count(),
        2,
        "one request before the question and one after"
    );
}

#[tokio::test]
async fn question_rounds_are_bounded() {
    let rig = Rig::new(|call| {
        if let Some(reply) = main_phase(call, "full", research_only(1)) {
            return reply;
        }
        match call.phase.as_str() {
            "step s1" => match call.tool_results.last() {
                Some(last) if last.contains("question limit") => step_done("gave up asking"),
                _ => Reply::Tool("ask_parent", json!({"question": "And another thing?"})),
            },
            "answer-child" => json_reply(json!({"can_answer": true, "answer": "yes"})),
            _ => Reply::Text("?".into()),
        }
    })
    .await;
    let config = HarnessConfig {
        max_question_rounds: 2,
        ..HarnessConfig::default()
    };
    let (mut orchestrator, _events) = rig.orchestrator(config).await;
    finished(orchestrator.handle_request("look around").await.unwrap());
    assert_eq!(rig.recorder.count("answer-child"), 2);
    let result = &orchestrator.state().results[0];
    assert_eq!(result.status, SubagentStatus::Done);
    assert_eq!(result.summary, "gave up asking");
}

#[tokio::test]
async fn sub_agents_are_attenuated_and_inherit_approval_only_for_their_step() {
    // The changing step asks the user something, which holds the run in the
    // middle of Execute with both sub-agents alive.
    let rig = Rig::new(|call| {
        if let Some(reply) = main_phase(call, "full", look_then_write()) {
            return reply;
        }
        match (call.phase.as_str(), call.round()) {
            ("step s1", _) => step_done("looked"),
            ("step s2", 0) => Reply::Tool("ask_parent", json!({"question": "Overwrite?"})),
            ("step s2", 1) => Reply::Tool(
                "write_file",
                json!({"path": "notes.txt", "content": "hello"}),
            ),
            ("step s2", _) => step_done("wrote it"),
            ("answer-child", _) => json_reply(json!({"can_answer": false})),
            _ => Reply::Text("?".into()),
        }
    })
    .await;
    let (mut orchestrator, mut events) = rig.orchestrator(HarnessConfig::default()).await;
    orchestrator.handle_request("add a note").await.unwrap();
    let researcher = started(&drain(&mut events), "s1")[0];

    // Before approval: the research sub-agent is locked down like its parent,
    // in its own cgroup, with no more than a read-only profile.
    let write = |path: &'static str| json!({"path": path, "content": "x"});
    let status = rig.kernel.run_mode(researcher).unwrap();
    assert!(!status.approved);
    let refused = rig
        .port
        .call_tool(researcher, "write_file", write("a.txt"))
        .await
        .unwrap();
    assert!(matches!(refused, ToolOutcome::Denied(_)), "{refused:?}");
    let parent_info = rig.kernel.syscall_gate.agent_info(rig.agent).unwrap();
    let child_info = rig.kernel.syscall_gate.agent_info(researcher).unwrap();
    assert_ne!(parent_info.cgroup, child_info.cgroup, "its own cgroup");
    let parent_caps: std::collections::BTreeSet<String> =
        parent_info.capabilities.into_iter().collect();
    let child_caps: std::collections::BTreeSet<String> =
        child_info.capabilities.into_iter().collect();
    assert!(
        child_caps.is_subset(&parent_caps),
        "a sub-agent holds nothing its parent does not: {child_caps:?} vs {parent_caps:?}"
    );
    assert!(
        child_caps.len() < parent_caps.len(),
        "a research sub-agent holds less"
    );

    let Outcome::NeedsAnswers { questions } = orchestrator
        .handle(OrchestratorCommand::Approve)
        .await
        .unwrap()
    else {
        panic!("expected the writer's question");
    };
    let writer = started(&drain(&mut events), "s2")[0];
    // Mid-execution: the plan is approved for the main agent and delegated to
    // the writer for its step. The researcher's step is over; the approval
    // was never its.
    assert!(rig.kernel.run_mode(rig.agent).unwrap().approved);
    let delegated = rig.kernel.run_mode(writer).unwrap();
    assert_eq!(
        delegated.delegated_from,
        Some((rig.agent, "s2".to_string()))
    );
    let refused = rig
        .port
        .call_tool(researcher, "write_file", write("b.txt"))
        .await
        .unwrap();
    assert!(matches!(refused, ToolOutcome::Denied(_)), "{refused:?}");
    assert!(!rig.workspace.join("b.txt").exists());

    let report = finished(
        orchestrator
            .handle(OrchestratorCommand::Answer {
                answers: vec![(questions[0].id.clone(), "yes".into())],
            })
            .await
            .unwrap(),
    );
    assert_eq!(report.result, RunResult::Completed);
    assert!(rig.workspace.join("notes.txt").exists());
    // When the run is over nobody holds the approval, and the sub-agents are
    // gone.
    assert!(!rig.kernel.run_mode(rig.agent).unwrap().approved);
    assert!(rig.kernel.run_mode(writer).is_none());
    assert!(rig.kernel.run_mode(researcher).is_none());
}

#[tokio::test]
async fn a_failed_sub_agent_is_retried_once_with_a_narrowed_brief() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&attempts);
    let rig = Rig::new(move |call| {
        if let Some(reply) = main_phase(call, "full", research_only(1)) {
            return reply;
        }
        match call.phase.as_str() {
            "step s1" => {
                if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                    json_reply(json!({"status": "failed", "summary": "the tree is too large"}))
                } else {
                    assert!(call.prompt.contains("the tree is too large"));
                    step_done("looked at one directory")
                }
            }
            _ => Reply::Text("?".into()),
        }
    })
    .await;
    let (mut orchestrator, mut events) = rig.orchestrator(HarnessConfig::default()).await;
    let report = finished(orchestrator.handle_request("look around").await.unwrap());
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    let result = &orchestrator.state().results[0];
    assert_eq!(result.status, SubagentStatus::Done);
    assert_eq!(result.attempts, 2);
    assert!(result
        .first_attempt
        .as_deref()
        .unwrap()
        .starts_with("Failed"));
    // Both attempts were announced, and the retry is in the final report.
    let events = drain(&mut events);
    assert_eq!(started(&events, "s1").len(), 2);
    assert!(report
        .problems
        .iter()
        .any(|problem| problem.contains("retried once")));
}

#[tokio::test]
async fn a_sub_agent_that_keeps_failing_is_reported_not_retried_forever() {
    let rig = Rig::new(|call| {
        if let Some(reply) = main_phase(call, "full", look_then_write()) {
            return reply;
        }
        match call.phase.as_str() {
            "step s1" => json_reply(json!({"status": "blocked", "summary": "no access"})),
            _ => Reply::Text("?".into()),
        }
    })
    .await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let report = finished(orchestrator.handle_request("add a note").await.unwrap());
    assert_eq!(rig.recorder.count("step s1"), 2, "one retry, no more");
    // The note was never written, so the done-contract fails; a plan that
    // was not carried out is not sent for repair.
    assert_eq!(report.result, RunResult::Failed);
    assert_eq!(rig.recorder.count("plan"), 1);
    assert_eq!(report.failed.len(), 1);
    let step = |id: &str| {
        report
            .steps
            .iter()
            .find(|step| step.id == id)
            .unwrap()
            .status
    };
    assert_eq!(step("s1"), StepStatus::Failed);
    // The step that depended on it did not run, and no approval was asked for
    // a plan that cannot be carried out as written.
    assert_eq!(step("s2"), StepStatus::Skipped);
    assert_eq!(rig.recorder.count("step s2"), 0);
    assert!(report
        .problems
        .iter()
        .any(|problem| problem.contains("Blocked")));
    assert!(report
        .problems
        .iter()
        .any(|problem| problem.contains("skipped")));
}

#[tokio::test]
async fn a_sub_agent_out_of_steps_is_reported_as_budget_exhausted() {
    let rig = Rig::new(|call| {
        if let Some(reply) = main_phase(call, "full", research_only(1)) {
            return reply;
        }
        match call.phase.as_str() {
            // Never finishes: one more tool call every round.
            "step s1" => Reply::Tool("list_directory", json!({"path": "."})),
            _ => Reply::Text("?".into()),
        }
    })
    .await;
    let config = HarnessConfig {
        child_budget: ChildBudget {
            max_steps: 3,
            ..ChildBudget::default()
        },
        ..HarnessConfig::default()
    };
    let (mut orchestrator, _events) = rig.orchestrator(config).await;
    let report = finished(orchestrator.handle_request("look around").await.unwrap());
    let result = &orchestrator.state().results[0];
    assert_eq!(result.status, SubagentStatus::BudgetExhausted, "{result:?}");
    assert_eq!(result.attempts, 2);
    assert_eq!(report.result, RunResult::CompletedWithFailures);
    assert!(report
        .problems
        .iter()
        .any(|problem| problem.contains("BudgetExhausted")));
}

#[tokio::test]
async fn a_sub_agent_over_its_token_budget_is_reported_as_budget_exhausted() {
    let rig = Rig::new(|call| {
        if let Some(reply) = main_phase(call, "full", research_only(1)) {
            return reply;
        }
        match call.phase.as_str() {
            "step s1" => Reply::Costing(5_000_000, Box::new(step_done("expensive"))),
            _ => Reply::Text("?".into()),
        }
    })
    .await;
    let config = HarnessConfig {
        child_budget: ChildBudget {
            max_tokens: 1_000_000,
            ..ChildBudget::default()
        },
        ..HarnessConfig::default()
    };
    let (mut orchestrator, _events) = rig.orchestrator(config).await;
    finished(orchestrator.handle_request("look around").await.unwrap());
    let result = &orchestrator.state().results[0];
    assert_eq!(result.status, SubagentStatus::BudgetExhausted, "{result:?}");
    assert!(result.summary.contains("token budget"));
}

#[tokio::test]
async fn a_sub_agent_that_runs_out_of_time_is_reported_as_timed_out() {
    let rig = Rig::new(|call| {
        if let Some(reply) = main_phase(call, "full", research_only(1)) {
            return reply;
        }
        match call.phase.as_str() {
            "step s1" => Reply::After(Duration::from_secs(30), Box::new(step_done("too late"))),
            _ => Reply::Text("?".into()),
        }
    })
    .await;
    let config = HarnessConfig {
        child_budget: ChildBudget {
            wall_time: Duration::from_millis(400),
            ..ChildBudget::default()
        },
        ..HarnessConfig::default()
    };
    let (mut orchestrator, _events) = rig.orchestrator(config).await;
    let begun = Instant::now();
    let report = finished(orchestrator.handle_request("look around").await.unwrap());
    assert!(
        begun.elapsed() < Duration::from_secs(20),
        "the run waited for the sub-agent"
    );
    let result = &orchestrator.state().results[0];
    assert!(
        matches!(result.status, SubagentStatus::Timeout),
        "{result:?}"
    );
    assert_eq!(result.attempts, 2);
    assert_eq!(report.result, RunResult::CompletedWithFailures);
}

#[tokio::test]
async fn read_only_steps_run_in_parallel() {
    let rig = Rig::new(|call| {
        if let Some(reply) = main_phase(call, "full", research_only(3)) {
            return reply;
        }
        if call.phase.starts_with("step ") {
            return Reply::After(
                Duration::from_millis(600),
                Box::new(step_done(&format!("result of {}", call.phase))),
            );
        }
        Reply::Text("?".into())
    })
    .await;
    let (mut orchestrator, mut events) = rig.orchestrator(HarnessConfig::default()).await;
    let report = finished(orchestrator.handle_request("look around").await.unwrap());
    assert_eq!(report.result, RunResult::Completed);
    assert!(
        rig.recorder.peak.load(Ordering::SeqCst) >= 2,
        "the research steps did not overlap"
    );
    // Every step has its own sub-agent, and each result is filed under its
    // own step.
    let events = drain(&mut events);
    let agents: Vec<_> = ["s1", "s2", "s3"]
        .iter()
        .map(|step| started(&events, step)[0])
        .collect();
    assert!(agents[0] != agents[1] && agents[1] != agents[2] && agents[0] != agents[2]);
    let findings = orchestrator
        .workspace()
        .read::<Findings>()
        .unwrap()
        .unwrap();
    for step in ["s1", "s2", "s3"] {
        let finding = findings
            .items
            .iter()
            .find(|finding| finding.step_id == step)
            .unwrap();
        assert_eq!(finding.summary, format!("result of step {step}"));
    }
}

#[tokio::test]
async fn fan_out_bounds_how_many_steps_run_at_once() {
    let rig = Rig::new(|call| {
        if let Some(reply) = main_phase(call, "full", research_only(4)) {
            return reply;
        }
        if call.phase.starts_with("step ") {
            return Reply::After(Duration::from_millis(300), Box::new(step_done("ok")));
        }
        Reply::Text("?".into())
    })
    .await;
    let config = HarnessConfig {
        max_fan_out: 1,
        ..HarnessConfig::default()
    };
    let (mut orchestrator, _events) = rig.orchestrator(config).await;
    finished(orchestrator.handle_request("look around").await.unwrap());
    assert_eq!(rig.recorder.peak.load(Ordering::SeqCst), 1);
    assert_eq!(orchestrator.state().results.len(), 4);
}

#[tokio::test]
async fn sub_agents_can_delegate_within_the_depth_and_fan_out_limits() {
    let rig = Rig::new(|call| {
        if let Some(reply) = main_phase(call, "full", research_only(1)) {
            return reply;
        }
        let spawn = |task: &str| {
            Reply::Tool(
                "spawn_agent",
                json!({"task": task, "role": "helper", "read_only": true}),
            )
        };
        match (call.phase.as_str(), call.round()) {
            // Depth 1: delegates twice; the second is over the fan-out limit.
            ("step s1", 0) => spawn("count the files"),
            ("step s1", 1) => spawn("count them again"),
            ("step s1", _) => json_reply(json!({
                "status": "done",
                "summary": format!("first: {} second: {}", call.tool_results[0], call.tool_results[1]),
            })),
            // Depth 2: tries to delegate further, which is over the depth limit.
            ("step s1.d1", 0) => spawn("go deeper"),
            ("step s1.d1", _) => json_reply(json!({
                "status": "done",
                "summary": format!("helper heard: {}", call.tool_results[0]),
            })),
            _ => Reply::Text("?".into()),
        }
    })
    .await;
    let config = HarnessConfig {
        max_depth: 2,
        max_fan_out: 1,
        ..HarnessConfig::default()
    };
    let (mut orchestrator, mut events) = rig.orchestrator(config).await;
    finished(
        orchestrator
            .handle_request("count the files")
            .await
            .unwrap(),
    );
    let summary = &orchestrator.state().results[0].summary;
    assert!(summary.contains("depth limit"), "{summary}");
    assert!(summary.contains("fan-out limit"), "{summary}");
    assert_eq!(rig.recorder.count("step s1.d1"), 2, "the helper ran");
    assert_eq!(
        rig.recorder.count("step s1.d1.d1"),
        0,
        "nothing ran below the limit"
    );
    let events = drain(&mut events);
    assert_eq!(started(&events, "s1.d1").len(), 1);
    // The helper is gone once it has reported.
    let helper = started(&events, "s1.d1")[0];
    assert!(rig.kernel.run_mode(helper).is_none());
}

#[tokio::test]
async fn a_finished_sub_agent_can_be_asked_a_follow_up_question() {
    let rig = Rig::new(|call| {
        if let Some(reply) = main_phase(call, "full", look_then_write()) {
            return reply;
        }
        match call.phase.as_str() {
            "step s1" => step_done("there are two candidate files"),
            _ if call.prompt.contains("Which two?") => Reply::Text("a.txt and b.txt".into()),
            _ => Reply::Text("?".into()),
        }
    })
    .await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    orchestrator.handle_request("add a note").await.unwrap();
    assert_eq!(orchestrator.phase(), Phase::AwaitApproval);
    let answer = orchestrator.ask_child("s1", "Which two?").await.unwrap();
    assert_eq!(answer, "a.txt and b.txt");
    assert!(orchestrator.ask_child("s2", "Anything?").await.is_err());
}

#[tokio::test]
async fn light_mode_runs_the_steps_on_the_main_agent_under_the_same_boundary() {
    let rig = Rig::new(|call: &Call| {
        if let Some(reply) = main_phase(call, "light", look_then_write()) {
            return reply;
        }
        match (call.phase.as_str(), call.round()) {
            ("step s1", _) => step_done("looked"),
            ("step s2", 0) => Reply::Tool(
                "write_file",
                json!({"path": "notes.txt", "content": "hello"}),
            ),
            ("step s2", _) => step_done("wrote it"),
            _ => Reply::Text("?".into()),
        }
    })
    .await;
    let (mut orchestrator, mut events) = rig.orchestrator(HarnessConfig::default()).await;
    let outcome = orchestrator.handle_request("add a note").await.unwrap();
    assert!(matches!(outcome, Outcome::NeedsApproval { .. }));
    assert_eq!(orchestrator.state().mode, Some(Mode::Light));
    assert!(!rig.workspace.join("notes.txt").exists());
    let report = finished(
        orchestrator
            .handle(OrchestratorCommand::Approve)
            .await
            .unwrap(),
    );
    assert_eq!(report.result, RunResult::Completed);
    assert!(rig.workspace.join("notes.txt").exists());
    assert_eq!(report.files_touched, ["notes.txt"]);
    let events = drain(&mut events);
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, OrchestratorEvent::SubagentStarted { .. })),
        "light mode starts no sub-agents"
    );
}
