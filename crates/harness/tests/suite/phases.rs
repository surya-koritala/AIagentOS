//! Phase replies from an imperfect model: what the first live-model runs
//! produced, replayed by a scripted model. A reply that parses but cannot be
//! used is asked for again, a bounded number of times, with what was wrong.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use harness::docs::{Brief, DoneContract, Plan};
use harness::state::{Outcome, QuestionOrigin};
use harness::{HarnessConfig, OrchestratorCommand, OrchestratorError};
use serde_json::json;

use crate::common::*;

fn steps() -> serde_json::Value {
    json!([
        {"id": "s1", "title": "look at the workspace", "detail": "list it", "role": "explorer",
         "tools": ["list_directory"], "depends_on": [], "changing": false},
        {"id": "s2", "title": "write the note", "detail": "write notes.txt", "role": "writer",
         "tools": ["write_file"], "depends_on": ["s1"], "changing": true},
    ])
}

fn empty_plan() -> Reply {
    // Literally what a constrained decoder returned in the first live run.
    Reply::Text(r#"{"steps":[],"summary":""}"#.into())
}

/// A model that answers `phase` badly `bad` times (with `wrong`) before it
/// answers properly, counting every request made for that phase or to
/// repair it.
fn flaky(
    phase: &'static str,
    bad: usize,
    wrong: impl Fn() -> Reply + Send + Sync + 'static,
) -> (
    impl Fn(&Call) -> Reply + Send + Sync + 'static,
    Arc<AtomicUsize>,
) {
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = asked.clone();
    // The phase being repaired is the one that was asked last.
    let current = Arc::new(std::sync::Mutex::new(String::new()));
    let script = move |call: &Call| {
        let mut current = current.lock().unwrap();
        if call.phase != "repair" {
            *current = call.phase.clone();
        }
        if *current == phase {
            if counter.fetch_add(1, Ordering::SeqCst) < bad {
                return wrong();
            }
            // The repaired answer to `phase`.
            let fixed = Call {
                phase: phase.to_string(),
                prompt: call.prompt.clone(),
                tool_results: Vec::new(),
            };
            return main_phase(&fixed, "full", steps()).unwrap();
        }
        main_phase(call, "full", steps()).unwrap_or_else(|| step_done("ok"))
    };
    (script, asked)
}

fn model_error(error: OrchestratorError) -> (&'static str, String) {
    match error {
        OrchestratorError::Model { phase, error } => (phase, error),
        other => panic!("expected a model error, got {other:?}"),
    }
}

#[tokio::test]
async fn a_plan_without_steps_is_asked_for_again_with_the_reason() {
    for structured in [true, false] {
        let (script, asked) = flaky("plan", 1, empty_plan);
        let rig = Rig::with_model(structured, script).await;
        let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
        let outcome = orchestrator.handle_request("add a note").await.unwrap();
        assert!(
            matches!(outcome, Outcome::NeedsApproval { .. }),
            "{outcome:?}"
        );
        assert_eq!(asked.load(Ordering::SeqCst), 2, "one corrective retry");
        let plan = orchestrator.workspace().read::<Plan>().unwrap().unwrap();
        assert_eq!(plan.steps.len(), 2);
        // The model was told exactly what was wrong.
        let repair = rig.recorder.prompt_for("repair").unwrap();
        assert!(repair.contains("the plan has no steps"), "{repair}");
        // On the constrained path the retry is constrained too.
        let schema = structured.then(|| "plan".to_string());
        assert_eq!(rig.recorder.schemas_for("repair"), [schema]);
        assert_eq!(repair.contains("```json fenced block"), !structured);
    }
}

#[tokio::test]
async fn two_failures_on_the_constrained_path_fall_back_to_fenced_json_once() {
    let (script, asked) = flaky("plan", 2, empty_plan);
    let rig = Rig::with_model(true, script).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let outcome = orchestrator.handle_request("add a note").await.unwrap();
    assert!(
        matches!(outcome, Outcome::NeedsApproval { .. }),
        "{outcome:?}"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 3);
    // Constrained, constrained again, then fenced with no schema.
    assert_eq!(rig.recorder.schemas_for("plan"), [Some("plan".to_string())]);
    assert_eq!(
        rig.recorder.schemas_for("repair"),
        [Some("plan".to_string()), None]
    );
    let repairs = rig.recorder.tools_for("repair");
    assert!(repairs.iter().all(Vec::is_empty), "no tools in a repair");
}

#[tokio::test]
async fn a_phase_that_never_produces_a_usable_reply_fails_clearly_and_is_bounded() {
    for (structured, attempts) in [(true, 3), (false, 2)] {
        let (script, asked) = flaky("plan", usize::MAX, empty_plan);
        let rig = Rig::with_model(structured, script).await;
        let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
        let (phase, error) =
            model_error(orchestrator.handle_request("add a note").await.unwrap_err());
        assert_eq!(phase, "plan");
        assert!(error.contains("the plan has no steps"), "{error}");
        assert_eq!(asked.load(Ordering::SeqCst), attempts, "bounded");
        assert!(orchestrator.workspace().read::<Plan>().unwrap().is_none());
    }
}

#[tokio::test]
async fn a_brief_without_the_outcome_is_asked_for_again() {
    // The live reply had `what` and `which` only; here even `what` is gone.
    let (script, asked) = flaky("understand", 1, || {
        Reply::Text(r#"{"which": "read literally", "what": "  "}"#.into())
    });
    let rig = Rig::with_model(true, script).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    orchestrator.handle_request("add a note").await.unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 2);
    let repair = rig.recorder.prompt_for("repair").unwrap();
    assert!(repair.contains("`what` is empty"), "{repair}");
    let brief = orchestrator.workspace().read::<Brief>().unwrap().unwrap();
    assert_eq!(brief.what, "the task");
    assert_eq!(brief.how, "carefully");
}

#[tokio::test]
async fn a_check_without_the_fields_its_kind_needs_is_asked_for_again() {
    // From the live run: a `file_contains` check with neither path nor
    // pattern.
    let (script, asked) = flaky("define-done", 1, || {
        done(json!([
            {"id": "c1", "kind": "file_contains", "args": [],
             "description": "scratch.txt holds the word draft",
             "verify": "read scratch.txt"},
        ]))
    });
    let rig = Rig::with_model(true, script).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    orchestrator.handle_request("add a note").await.unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 2);
    let repair = rig.recorder.prompt_for("repair").unwrap();
    assert!(
        repair.contains("check `c1` is a `file_contains` check but has no `path` and `pattern`"),
        "{repair}"
    );
    let done = orchestrator
        .workspace()
        .read::<DoneContract>()
        .unwrap()
        .unwrap();
    assert!(done.checks.iter().any(|check| check.is_runnable()));
}

#[tokio::test]
async fn a_check_that_stays_incomplete_becomes_manual_instead_of_failing_the_run() {
    let (script, asked) = flaky("define-done", usize::MAX, || {
        done(json!([
            {"id": "c1", "kind": "file_exists", "description": "the note exists",
             "verify": "stat it", "path": "notes.txt"},
            {"id": "c2", "kind": "command_succeeds", "description": "it deploys",
             "verify": "deploy it"},
        ]))
    });
    let rig = Rig::with_model(false, script).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    orchestrator.handle_request("add a note").await.unwrap();
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "asked once more, then used"
    );
    let done = orchestrator
        .workspace()
        .read::<DoneContract>()
        .unwrap()
        .unwrap();
    assert!(done.checks[0].is_runnable());
    assert!(
        done.checks[1].manual,
        "explicitly manual, never auto-passed"
    );
}

#[tokio::test]
async fn a_contract_with_no_checks_fails_the_phase() {
    let (script, _) = flaky("define-done", usize::MAX, || done(json!([])));
    let rig = Rig::with_model(true, script).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let (phase, error) = model_error(orchestrator.handle_request("add a note").await.unwrap_err());
    assert_eq!(phase, "define-done");
    assert!(error.contains("`checks` is empty"), "{error}");
}

#[tokio::test]
async fn a_reply_cut_off_at_the_output_limit_is_retried_and_named() {
    // Cut off mid-object: the text is not usable even where it happens to
    // parse, and the model is told why.
    let (script, asked) = flaky("plan", 1, || {
        Reply::Truncated(
            r#"{"summary": "write the note", "steps": [{"id": "s1", "title": "lo"#.into(),
        )
    });
    let rig = Rig::with_model(true, script).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    orchestrator.handle_request("add a note").await.unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 2);
    let repair = rig.recorder.prompt_for("repair").unwrap();
    assert!(
        repair.contains("cut off at the output-token limit"),
        "{repair}"
    );

    // A complete-looking object that was cut off is not trusted either.
    let (script, _) = flaky("plan", usize::MAX, || {
        Reply::Truncated(
            json!({"summary": "s", "steps": [{"id": "s1", "title": "look", "detail": "x"}]})
                .to_string(),
        )
    });
    let rig = Rig::with_model(false, script).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let (phase, error) = model_error(orchestrator.handle_request("add a note").await.unwrap_err());
    assert_eq!(phase, "plan");
    assert!(error.contains("finish reason: length"), "{error}");
    assert!(error.contains("max_output_tokens_per_request"), "{error}");
}

#[tokio::test]
async fn text_after_the_first_complete_object_is_ignored() {
    // From the live run: a valid object followed by a hallucinated turn.
    let (script, asked) = flaky("define-done", 1, || {
        Reply::Text(
            r#"{"checks":[{"id":"c1","kind":"file_exists","description":"the note exists","path":"notes.txt","verify":"stat it"}]}Human: Thanks. Now put {"checks": []} on a single line }"#
                .into(),
        )
    });
    let rig = Rig::with_model(true, script).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    orchestrator.handle_request("add a note").await.unwrap();
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "the first reply was usable"
    );
    let done = orchestrator
        .workspace()
        .read::<DoneContract>()
        .unwrap()
        .unwrap();
    assert_eq!(done.checks.len(), 1);
    assert_eq!(done.checks[0].path.as_deref(), Some("notes.txt"));
    assert!(!done.checks[0].verify.contains("Human:"));
}

#[tokio::test]
async fn a_runaway_field_is_sent_back() {
    let (script, asked) = flaky("define-done", 1, || {
        done(json!([
            {"id": "c1", "kind": "state_assertion", "description": "the note is right",
             "verify": format!("read it.\"}}]}}Human: {}", "and so on. ".repeat(500))},
        ]))
    });
    let rig = Rig::with_model(true, script).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    orchestrator.handle_request("add a note").await.unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 2);
    let repair = rig.recorder.prompt_for("repair").unwrap();
    assert!(repair.contains("`verify` is"), "{repair}");
    assert!(repair.contains("characters long"), "{repair}");
}

#[tokio::test]
async fn the_plan_prompt_lists_only_tools_the_agent_is_offered() {
    let rig =
        Rig::new(|call| main_phase(call, "full", steps()).unwrap_or_else(|| step_done("ok"))).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    orchestrator.handle_request("add a note").await.unwrap();
    let prompt = rig.recorder.prompt_for("plan").unwrap();
    let listed: Vec<&str> = prompt
        .lines()
        .filter_map(|line| line.strip_prefix("- "))
        .map(|line| line.trim_end_matches(" (read-only)"))
        .map(|line| line.trim_end_matches(" (each call needs approval)"))
        .filter(|line| !line.contains(' '))
        .collect();
    assert!(listed.contains(&"read_file"), "{listed:?}");
    // Tools that ask for every call are marked, so the plan can list the
    // exact calls it needs.
    assert!(
        prompt.contains("- run_command (each call needs approval)"),
        "{prompt}"
    );
    assert!(listed.contains(&"write_file"), "{listed:?}");
    // No browser driver is attached, so the kernel offers no browser tool.
    assert!(
        !listed.iter().any(|tool| tool.starts_with("browser_")),
        "{listed:?}"
    );
    // Calls to a supervisor or the user are not work a step is made of.
    for tool in ["ask_user", "ask_parent", "spawn_agent"] {
        assert!(!listed.contains(&tool), "{tool} in {listed:?}");
    }
    // Exactly what the executor offers the agent, minus those calls.
    let offered: Vec<String> = rig
        .kernel
        .agent_offered_tool_names(rig.agent)
        .await
        .unwrap()
        .into_iter()
        .filter(|tool| !["ask_user", "ask_parent", "spawn_agent"].contains(&tool.as_str()))
        .collect();
    assert_eq!(listed, offered);
}

#[tokio::test]
async fn the_orchestrator_agent_is_given_its_own_system_prompt() {
    let rig =
        Rig::new(|call| main_phase(call, "full", steps()).unwrap_or_else(|| step_done("ok"))).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    orchestrator.handle_request("add a note").await.unwrap();
    for phase in ["triage", "understand", "define-done", "plan", "report"] {
        let transcript = &rig.recorder.transcripts_for(phase)[0];
        assert!(
            transcript.starts_with("[system] You are the orchestrator of a working session."),
            "{phase}: {}",
            &transcript[..transcript.len().min(200)]
        );
        assert!(
            !transcript.contains("You are a helpful AI assistant"),
            "{phase}"
        );
    }
    // A sub-agent is not the orchestrator and keeps its own prompt.
    let child = &rig.recorder.transcripts_for("step s1")[0];
    assert!(!child.contains("You are the orchestrator"));
}

#[tokio::test]
async fn a_sub_agent_that_asks_the_user_is_served_by_the_orchestrator() {
    // In the live run a sub-agent called `ask_user`, was told nobody was
    // there, and guessed. Its question now goes the way `ask_parent` does:
    // to the orchestrator, and on to the user when it cannot answer.
    let research = json!([
        {"id": "s1", "title": "find out the language", "detail": "ask", "role": "researcher",
         "tools": [], "depends_on": [], "changing": false},
    ]);
    let rig = Rig::new(move |call| {
        if let Some(reply) = main_phase(call, "full", research.clone()) {
            return reply;
        }
        match (call.phase.as_str(), call.round()) {
            ("step s1", 0) => Reply::Tool("ask_user", json!({"question": "Which language?"})),
            ("step s1", _) => step_done(&format!("the answer was: {}", call.tool_results[0])),
            ("answer-child", _) => json_reply(json!({"can_answer": false, "answer": ""})),
            _ => Reply::Text("?".into()),
        }
    })
    .await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let Outcome::NeedsAnswers { questions } = orchestrator
        .handle_request("write a greeting")
        .await
        .unwrap()
    else {
        panic!("expected the sub-agent's question to reach the user");
    };
    assert_eq!(questions[0].question, "Which language?");
    assert!(matches!(&questions[0].origin, QuestionOrigin::Child { .. }));
    orchestrator
        .handle(OrchestratorCommand::Answer {
            answers: vec![(questions[0].id.clone(), "Spanish".into())],
        })
        .await
        .unwrap();
    let summary = &orchestrator.state().results[0].summary;
    assert!(summary.contains("Spanish"), "{summary}");
    assert!(!summary.contains("no_user_available"), "{summary}");
}

#[tokio::test]
async fn a_plan_step_is_not_left_with_only_a_question_tool() {
    // From the live run: a step whose only tool was `ask_user`.
    let asking = json!([
        {"id": "s1", "title": "ask the user for the language", "detail": "ask", "role": "researcher",
         "tools": ["ask_user", "no_such_tool"], "depends_on": [], "changing": false},
    ]);
    let rig = Rig::new(move |call| {
        main_phase(call, "full", asking.clone()).unwrap_or_else(|| step_done("ok"))
    })
    .await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let outcome = orchestrator.handle_request("write a greeting").await;
    // The unknown tool makes the step a changing one, so it waits for
    // approval; either way the plan was written.
    assert!(outcome.is_ok(), "{outcome:?}");
    let plan = orchestrator.workspace().read::<Plan>().unwrap().unwrap();
    assert!(
        plan.step("s1").unwrap().tools.is_empty(),
        "{:?}",
        plan.steps
    );
}
