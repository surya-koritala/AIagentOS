//! How model turns are shaped: phases that need no tools get none, replies
//! are schema-constrained when the model can do it, and a rate limit is
//! waited out instead of ending the run.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use harness::port::InProcessKernel;
use harness::state::{OrchestratorCommand, Outcome, Phase};
use harness::{HarnessConfig, Orchestrator, OrchestratorEvent};
use kernel::quota_clock::ManualQuotaClock;
use kernel::AgentKernelImpl;
use serde_json::json;

use crate::common::{json_reply, main_config, main_phase, register, step_done, Call, Reply, Rig};

fn steps() -> serde_json::Value {
    json!([
        {"id": "s1", "title": "look at the workspace", "detail": "list it", "role": "explorer",
         "tools": ["list_directory"], "changing": false},
        {"id": "s2", "title": "read around", "detail": "read what is there", "role": "reader",
         "changing": false},
        {"id": "s3", "title": "write the note", "detail": "write notes.txt", "role": "writer",
         "tools": ["write_file"], "depends_on": ["s1"], "changing": true},
    ])
}

fn script(call: &Call) -> Reply {
    if let Some(reply) = main_phase(call, "full", steps()) {
        return reply;
    }
    match (call.phase.as_str(), call.round()) {
        ("step s3", 0) => Reply::Tool(
            "write_file",
            json!({"path": "notes.txt", "content": "hello"}),
        ),
        ("step s3", _) => json_reply(json!({
            "status": "done", "summary": "wrote the note",
            "findings": [], "files_touched": ["notes.txt"], "open_questions": [],
        })),
        _ => step_done("looked"),
    }
}

const PLAIN_PHASES: [&str; 5] = ["triage", "understand", "define-done", "plan", "report"];

#[tokio::test]
async fn phases_that_only_think_are_sent_no_tool_definitions() {
    let rig = Rig::new(script).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let outcome = orchestrator.handle_request("add a note").await.unwrap();
    assert!(matches!(outcome, Outcome::NeedsApproval { .. }));
    for phase in PLAIN_PHASES {
        let offered = rig.recorder.tools_for(phase);
        assert_eq!(offered.len(), 1, "{phase}");
        assert!(
            offered[0].is_empty(),
            "{phase} was offered {:?}",
            offered[0]
        );
    }
    // A step is offered the tools the plan names for it, the read-only
    // tools (a step that edits has to be able to read) and, where the kernel
    // offers them to that agent, the two calls to its supervisor. Nothing
    // else that changes state is offered.
    let only = |offered: &[String], named: &str| {
        offered.contains(&named.to_string())
            && offered.contains(&"read_file".to_string())
            && offered.iter().all(|tool| {
                [named, "ask_parent", "spawn_agent"].contains(&tool.as_str())
                    || rig.port_read_only(tool)
            })
    };
    let looker = &rig.recorder.tools_for("step s1")[0];
    assert!(only(looker, "list_directory"), "{looker:?}");
    // A read-only step that names none is offered the read-only tools only.
    let reader = &rig.recorder.tools_for("step s2")[0];
    assert!(reader.contains(&"read_file".to_string()));
    assert!(!reader.contains(&"write_file".to_string()));
    assert!(!reader.contains(&"run_command".to_string()));
    assert!(reader
        .iter()
        .filter(|tool| !["ask_parent", "spawn_agent"].contains(&tool.as_str()))
        .all(|tool| rig.port_read_only(tool)));

    let outcome = orchestrator
        .handle(OrchestratorCommand::Approve)
        .await
        .unwrap();
    assert!(matches!(outcome, Outcome::Finished { .. }), "{outcome:?}");
    for offered in rig.recorder.tools_for("step s3") {
        assert!(only(&offered, "write_file"), "{offered:?}");
    }
}

#[tokio::test]
async fn replies_are_schema_constrained_when_the_model_reports_it() {
    let rig = Rig::with_model(true, script).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let outcome = orchestrator.handle_request("add a note").await.unwrap();
    let Outcome::NeedsApproval { report, request } = outcome else {
        panic!("expected an approval request");
    };
    // The same plan comes out as on the fenced path.
    assert_eq!(request.plan_version, 1);
    assert_eq!(report.steps.len(), 3);
    assert_eq!(report.proposal, "what we will do");
    for (phase, schema) in [
        ("triage", "triage"),
        ("understand", "understand"),
        ("define-done", "define_done"),
        ("plan", "plan"),
        ("report", "report"),
    ] {
        assert_eq!(
            rig.recorder.schemas_for(phase),
            [Some(schema.to_string())],
            "{phase}"
        );
        assert!(rig.recorder.tools_for(phase)[0].is_empty());
    }
    // Turns that use tools are not schema-constrained.
    assert_eq!(rig.recorder.schemas_for("step s1"), [None]);
    // A structured turn goes through the same accounting and receipt path
    // as any other: the main agent has a signed receipt naming the model.
    let receipts = rig
        .kernel
        .list_receipts(rig.agent, &kernel::receipt::ReceiptRange::default())
        .unwrap();
    assert_eq!(receipts.len(), 5, "one signed receipt per structured turn");
    let key = rig.kernel.receipt_public_key().unwrap();
    for entry in receipts {
        let bytes = rig.kernel.export_receipt(&entry.receipt_id).unwrap();
        let receipt = kernel::receipt::verify_receipt(&bytes, std::slice::from_ref(&key))
            .unwrap()
            .receipt;
        assert_eq!(receipt.model_id, "scripted-model");
        assert!(receipt.tool_calls.is_empty());
    }
}

#[tokio::test]
async fn replies_fall_back_to_fenced_json_when_the_model_does_not() {
    let rig = Rig::with_model(false, script).await;
    let (mut orchestrator, _events) = rig.orchestrator(HarnessConfig::default()).await;
    let outcome = orchestrator.handle_request("add a note").await.unwrap();
    let Outcome::NeedsApproval { report, .. } = outcome else {
        panic!("expected an approval request");
    };
    assert_eq!(report.steps.len(), 3);
    assert!(rig
        .recorder
        .schemas
        .lock()
        .unwrap()
        .iter()
        .all(Option::is_none));
    // The prompt still asks for the fenced object.
    assert!(rig.recorder.prompt_for("plan").unwrap().contains("```json"));
}

// ─── Rate limits ─────────────────────────────────────────────────────────────

struct Limited {
    kernel: Arc<AgentKernelImpl>,
    clock: Arc<ManualQuotaClock>,
    orchestrator: Orchestrator,
    events: tokio::sync::mpsc::UnboundedReceiver<OrchestratorEvent>,
    _dir: tempfile::TempDir,
}

/// A kernel that admits `rpm` model requests a minute, on a clock the test
/// moves.
async fn limited(rpm: u32, max_wait: Duration) -> Limited {
    let dir = tempfile::tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let defaults = kernel::config::Config::default();
    let mut budgets = defaults.budgets.clone();
    budgets.rpm = rpm;
    budgets.tpm = 1_000_000_000;
    budgets.agent_tokens_per_min = 0;
    budgets.max_concurrent = 8;
    let clock = Arc::new(ManualQuotaClock::new(1_800_000_000_000));
    let kernel = Arc::new(
        AgentKernelImpl::with_context_manager_and_clock(
            Arc::new(kernel::context::SqliteContextManager::in_memory().unwrap()),
            &budgets,
            defaults.mac_enforcing,
            &defaults.mac_rules,
            clock.clone(),
        )
        .unwrap(),
    );
    register(&kernel, script);
    let agent = kernel
        .create_agent_full(main_config(workspace))
        .await
        .unwrap()
        .id;
    let (sender, events) = tokio::sync::mpsc::unbounded_channel();
    let config = HarnessConfig {
        max_rate_limit_wait: max_wait,
        ..HarnessConfig::default()
    };
    let orchestrator = Orchestrator::attach(
        Arc::new(InProcessKernel::new(kernel.clone())),
        agent,
        config,
        Some(sender),
    )
    .await
    .unwrap();
    Limited {
        kernel,
        clock,
        orchestrator,
        events,
        _dir: dir,
    }
}

#[tokio::test(start_paused = true)]
async fn a_rate_limit_is_waited_out_and_the_run_continues() {
    let Limited {
        kernel: _kernel,
        clock,
        mut orchestrator,
        mut events,
        _dir,
    } = limited(3, Duration::from_secs(120)).await;
    // Whoever watches the events sees the wait; here it also stands in for
    // the passing of time on the quota clock.
    let waits = Arc::new(AtomicUsize::new(0));
    let seen = waits.clone();
    let watcher = tokio::spawn(async move {
        let mut reasons = Vec::new();
        while let Some(event) = events.recv().await {
            if let OrchestratorEvent::Waiting { reason, until } = event {
                assert!(
                    chrono::DateTime::parse_from_rfc3339(&until).is_ok(),
                    "{until}"
                );
                reasons.push(reason);
                seen.fetch_add(1, Ordering::SeqCst);
                clock.advance(61_000);
            }
        }
        reasons
    });
    let begun = tokio::time::Instant::now();
    // Triage, understand, define done, plan, two steps, report: more than
    // three requests, so the run must wait at least once to get here.
    let outcome = orchestrator.handle_request("add a note").await.unwrap();
    assert!(
        matches!(outcome, Outcome::NeedsApproval { .. }),
        "{outcome:?}"
    );
    assert!(waits.load(Ordering::SeqCst) >= 1, "the run never waited");
    // It really waited for the window (on the paused clock), each time.
    let waited = begun.elapsed();
    assert!(
        waited >= Duration::from_secs(30) * waits.load(Ordering::SeqCst) as u32,
        "{waited:?} for {} wait(s)",
        waits.load(Ordering::SeqCst)
    );
    drop(orchestrator);
    let reasons = watcher.await.unwrap();
    assert!(
        reasons
            .iter()
            .all(|reason| reason.contains("quota exhausted")),
        "{reasons:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_wait_longer_than_the_maximum_fails_clearly_and_can_be_resumed() {
    let Limited {
        kernel: _kernel,
        clock,
        mut orchestrator,
        mut events,
        _dir,
    } = limited(3, Duration::from_secs(5)).await;
    let error = orchestrator
        .handle_request("add a note")
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("quota exhausted"), "{error}");
    assert!(
        error.contains("more than the orchestrator may wait (5 s configured"),
        "{error}"
    );
    assert!(error.contains("max_rate_limit_wait_secs"), "{error}");
    // Nothing was waited for, and no wait was announced.
    let mut announced = 0;
    while let Ok(event) = events.try_recv() {
        announced += usize::from(matches!(event, OrchestratorEvent::Waiting { .. }));
    }
    assert_eq!(announced, 0);
    // The run stopped where it was and continues once the window has passed.
    let stopped = orchestrator.phase();
    assert!(
        !matches!(stopped, Phase::Idle | Phase::Final),
        "{stopped:?}"
    );
    let mut outcome = None;
    for _ in 0..8 {
        clock.advance(61_000);
        match orchestrator.handle(OrchestratorCommand::Resume).await {
            Ok(next) => {
                outcome = Some(next);
                break;
            }
            Err(error) => assert!(error.to_string().contains("quota exhausted"), "{error}"),
        }
    }
    assert!(
        matches!(outcome, Some(Outcome::NeedsApproval { .. })),
        "{outcome:?}"
    );
}
