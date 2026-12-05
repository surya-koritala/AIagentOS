//! #473: the session workspace files.

use std::sync::Arc;

use harness::docs::{
    parse, render, Brief, Check, CheckKind, CheckStatus, Decision, DecisionKind, Decisions,
    DoneContract, Finding, Findings, Log, LogEntry, OpenQuestion, Plan, PlanStep, QuestionStatus,
    SessionFile, StepKind, StepStatus,
};
use harness::port::{InProcessKernel, KernelPort, ToolOutcome};
use harness::SessionWorkspace;
use proptest::prelude::*;
use serde_json::json;

use crate::common::{kernel_at, main_config, register, Reply, Rig};

fn brief() -> Brief {
    Brief {
        request: "add a note".into(),
        what: "a note file".into(),
        how: "write it".into(),
        r#where: "notes.txt".into(),
        which: "the short version".into(),
        assumptions: vec!["plain text".into()],
        open_questions: vec![OpenQuestion {
            id: "q1".into(),
            question: "Which wording?".into(),
            changes_plan: true,
            choices: vec!["short".into(), "long".into()],
            status: QuestionStatus::Answered,
            answer: Some("short".into()),
            source: Some("user".into()),
        }],
    }
}

fn step(id: &str, kind: StepKind, depends_on: &[&str]) -> PlanStep {
    PlanStep {
        id: id.into(),
        title: format!("step {id}"),
        detail: "do it".into(),
        kind,
        role: "worker".into(),
        tools: vec!["read_file".into()],
        depends_on: depends_on.iter().map(|id| id.to_string()).collect(),
        status: StepStatus::Pending,
        approved_calls: Vec::new(),
    }
}

fn plan() -> Plan {
    Plan {
        plan_version: 1,
        summary: "look, then write".into(),
        steps: vec![
            step("s1", StepKind::ReadOnly, &[]),
            step("s2", StepKind::ReadOnly, &[]),
            step("s3", StepKind::Changing, &["s1"]),
        ],
        will_change: vec!["notes.txt".into()],
        will_not_do: vec!["anything else".into()],
        risks: vec![],
        done_digest: None,
    }
}

fn done() -> DoneContract {
    DoneContract {
        checks: vec![Check {
            id: "c1".into(),
            description: "the note exists".into(),
            kind: CheckKind::FileExists,
            verify: "stat it".into(),
            manual: false,
            command: None,
            args: vec![],
            path: Some("notes.txt".into()),
            pattern: None,
            regex: false,
            baseline: None,
            status: CheckStatus::Pending,
            evidence: None,
        }],
    }
}

fn finding(step_id: &str, summary: &str) -> Finding {
    Finding {
        step_id: step_id.into(),
        source: "worker".into(),
        summary: summary.into(),
        evidence: vec!["notes.txt:1".into()],
        at: "2026-01-01T00:00:00Z".into(),
    }
}

async fn rig() -> Rig {
    Rig::new(|_| Reply::Text("unused".into())).await
}

fn workspace(rig: &Rig) -> SessionWorkspace {
    SessionWorkspace::open(rig.port.clone(), rig.agent, "conv-1")
}

#[tokio::test]
async fn every_document_is_stored_versioned_and_mirrored() {
    let rig = rig().await;
    let session = workspace(&rig);
    assert!(session.read::<Brief>().unwrap().is_none());

    let first = session.write(&brief()).await.unwrap();
    assert_eq!(first.version, 1);
    assert!(first.digest.starts_with("sha256:"));
    session.write(&done()).await.unwrap();
    session.write(&plan()).await.unwrap();
    session
        .add_findings(vec![finding("s1", "found it")])
        .await
        .unwrap();
    session
        .decide(DecisionKind::UserAnswer, "Which wording?", "short")
        .await
        .unwrap();
    session.log("phase", "Idle -> Triage").await.unwrap();

    let manifest = session.manifest().unwrap();
    for file in SessionFile::ALL {
        let version = manifest
            .files
            .get(file.file_name())
            .unwrap_or_else(|| panic!("{} is not in the manifest", file.file_name()));
        let markdown = session.read_markdown(file).unwrap().unwrap();
        assert_eq!(version.digest, harness::digest(markdown.as_bytes()));
        // Mirrored into the workspace for people to read.
        let mirrored = rig
            .workspace
            .join(".starlings/session")
            .join(file.file_name());
        assert_eq!(std::fs::read_to_string(&mirrored).unwrap(), markdown);
    }
    assert_eq!(session.read::<Brief>().unwrap().unwrap(), brief());
    assert_eq!(session.read::<Plan>().unwrap().unwrap(), plan());
    assert_eq!(session.read::<DoneContract>().unwrap().unwrap(), done());
}

#[tokio::test]
async fn the_version_moves_only_when_the_content_changes() {
    let rig = rig().await;
    let session = workspace(&rig);
    let first = session.write(&plan()).await.unwrap();
    let again = session.write(&plan()).await.unwrap();
    assert_eq!(first, again, "an identical write is not a new version");

    let mut edited = plan();
    edited.steps[0].status = StepStatus::Done;
    let second = session.write(&edited).await.unwrap();
    assert_eq!(second.version, 2);
    assert_ne!(second.digest, first.digest);
    assert_eq!(
        edited.approval_digest(),
        plan().approval_digest(),
        "progress does not change what an approval covers"
    );
    edited.steps[2].detail = "do something else".into();
    assert_ne!(edited.approval_digest(), plan().approval_digest());
}

#[test]
fn listed_calls_are_covered_by_the_approval_digest() {
    use harness::docs::{canonical_arguments, PlannedCall, SessionDoc};
    let call = |arguments: serde_json::Value, uses| PlannedCall {
        tool: "run_command".into(),
        arguments,
        uses,
    };
    // A plan without listed calls keeps the digest it always had.
    let pinned = plan().approval_digest();
    let mut listed = plan();
    listed.steps[2].approved_calls = vec![call(json!({"command": "pytest", "args": ["-q"]}), 1)];
    let with_call = listed.approval_digest();
    assert_ne!(with_call, pinned, "listing a call changes what is approved");
    // Key order and absent-vs-null do not change it; arguments and uses do.
    listed.steps[2].approved_calls = vec![call(
        json!({"args": ["-q"], "timeout_secs": null, "command": "pytest"}),
        1,
    )];
    assert_eq!(listed.approval_digest(), with_call);
    listed.steps[2].approved_calls = vec![call(json!({"command": "pytest", "args": ["-x"]}), 1)];
    assert_ne!(listed.approval_digest(), with_call);
    listed.steps[2].approved_calls = vec![call(json!({"command": "pytest", "args": ["-q"]}), 2)];
    assert_ne!(listed.approval_digest(), with_call);

    // Matching is exact on the canonical form.
    let listed = call(json!({"command": "pytest", "args": ["-q"]}), 1);
    assert!(listed.matches("run_command", &json!({"args": ["-q"], "command": "pytest"})));
    assert!(listed.matches(
        "run_command",
        &json!({"command": "pytest", "args": ["-q"], "escalation": null})
    ));
    assert!(!listed.matches(
        "run_command",
        &json!({"command": "pytest", "args": ["-q", "-x"]})
    ));
    assert!(!listed.matches("run_command", &json!({"command": "pytest"})));
    assert!(!listed.matches(
        "run_command",
        &json!({"command": "pytest", "args": ["-q"], "timeout_secs": 5})
    ));
    assert!(!listed.matches("delete_file", &json!({"command": "pytest", "args": ["-q"]})));
    assert_eq!(
        canonical_arguments(&json!({"b": [], "a": {"z": null, "y": 1}})),
        json!({"a": {"y": 1}})
    );
    // The plan document shows the call.
    let mut shown = plan();
    shown.steps[2].approved_calls = vec![listed];
    assert!(shown
        .body()
        .contains("Approved with the plan: `run_command"));
}

#[tokio::test]
async fn findings_decisions_and_log_append() {
    let rig = rig().await;
    let session = workspace(&rig);
    session
        .add_findings(vec![finding("s1", "one")])
        .await
        .unwrap();
    session
        .add_findings(vec![finding("s2", "two")])
        .await
        .unwrap();
    session.add_findings(Vec::new()).await.unwrap();
    let findings = session.read::<Findings>().unwrap().unwrap();
    assert_eq!(findings.items.len(), 2);
    assert_eq!(
        session
            .version(SessionFile::Findings)
            .unwrap()
            .unwrap()
            .version,
        2
    );

    session
        .decide(DecisionKind::Mode, "full", "several parts")
        .await
        .unwrap();
    session
        .decide(DecisionKind::Approval, "plan version 1", "approved")
        .await
        .unwrap();
    let decisions = session.read::<Decisions>().unwrap().unwrap();
    assert_eq!(decisions.items.len(), 2);
    assert_eq!(decisions.items[1].kind, DecisionKind::Approval);

    session.log("a", "first").await.unwrap();
    session.log("b", "second").await.unwrap();
    assert_eq!(session.read::<Log>().unwrap().unwrap().entries.len(), 2);
}

#[tokio::test]
async fn a_step_packet_holds_the_brief_the_contract_and_one_step() {
    let rig = rig().await;
    let session = workspace(&rig);
    session.write(&brief()).await.unwrap();
    session.write(&done()).await.unwrap();
    session.write(&plan()).await.unwrap();
    session
        .add_findings(vec![finding("s1", "from s1"), finding("s2", "from s2")])
        .await
        .unwrap();

    let packet = session.step_packet("s3").unwrap().unwrap();
    assert_eq!(packet.step.id, "s3");
    assert!(packet.brief.contains("add a note"));
    assert!(packet.done.contains("the note exists"));
    assert_eq!(packet.findings.len(), 1, "only the findings it depends on");
    assert_eq!(packet.findings[0].summary, "from s1");
    assert!(session.step_packet("nope").unwrap().is_none());
}

#[tokio::test]
async fn sessions_are_kept_apart_by_conversation() {
    let rig = rig().await;
    let one = workspace(&rig);
    let two = SessionWorkspace::open(rig.port.clone(), rig.agent, "conv-2");
    one.write(&brief()).await.unwrap();
    assert!(two.read::<Brief>().unwrap().is_none());
    assert!(two.manifest().unwrap().files.is_empty());
}

#[tokio::test]
async fn an_agent_cannot_write_session_files_with_its_own_tools() {
    let rig = rig().await;
    let session = workspace(&rig);
    session.write(&plan()).await.unwrap();
    let outcome = rig
        .port
        .call_tool(
            rig.agent,
            "kv_put",
            json!({"key": session.key("plan.md"), "value": "forged"}),
        )
        .await
        .unwrap();
    assert!(
        !matches!(outcome, ToolOutcome::Success(_)),
        "an agent overwrote its own plan: {outcome:?}"
    );
    assert_eq!(session.read::<Plan>().unwrap().unwrap(), plan());
}

#[tokio::test]
async fn session_files_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("data");
    let workspace_dir = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace_dir).unwrap();

    let (agent, before) = {
        let kernel = kernel_at(&database);
        register(&kernel, |_| Reply::Text("unused".into()));
        let agent = kernel
            .create_agent_full(main_config(workspace_dir.clone()))
            .await
            .unwrap()
            .id;
        let port = Arc::new(InProcessKernel::new(kernel));
        let session = SessionWorkspace::open(port, agent, "conv-1");
        session.write(&brief()).await.unwrap();
        session.write(&plan()).await.unwrap();
        let mut edited = plan();
        edited.steps[0].status = StepStatus::Done;
        session.write(&edited).await.unwrap();
        (agent, session.manifest().unwrap())
    };

    let kernel = kernel_at(&database);
    let port = Arc::new(InProcessKernel::new(kernel));
    let session = SessionWorkspace::open(port, agent, "conv-1");
    assert_eq!(session.manifest().unwrap(), before);
    assert_eq!(session.read::<Brief>().unwrap().unwrap(), brief());
    let restored = session.read::<Plan>().unwrap().unwrap();
    assert_eq!(restored.steps[0].status, StepStatus::Done);
    assert_eq!(
        session.version(SessionFile::Plan).unwrap().unwrap().version,
        2
    );
}

#[tokio::test]
async fn forking_a_session_copies_its_files() {
    let rig = rig().await;
    let session = workspace(&rig);
    session.write(&brief()).await.unwrap();
    session.write(&plan()).await.unwrap();

    let fork = session.fork_to(rig.agent, "conv-fork").unwrap();
    assert_eq!(fork.manifest().unwrap(), session.manifest().unwrap());
    assert_eq!(fork.read::<Plan>().unwrap().unwrap(), plan());

    // The two diverge from here.
    let mut edited = plan();
    edited.summary = "a different approach".into();
    fork.write(&edited).await.unwrap();
    assert_eq!(session.read::<Plan>().unwrap().unwrap(), plan());
    assert_eq!(fork.version(SessionFile::Plan).unwrap().unwrap().version, 2);
}

#[tokio::test]
async fn cloning_an_agent_forks_its_session_files() {
    let rig = rig().await;
    // A fork copies the conversation, so there has to be one.
    rig.port.turn(rig.agent, "hello").await.unwrap();
    let conversation = rig.port.conversation_id(rig.agent).await.unwrap();
    let session = SessionWorkspace::open(rig.port.clone(), rig.agent, conversation);
    session.write(&brief()).await.unwrap();
    session.write(&plan()).await.unwrap();

    let child = uuid_like();
    rig.kernel
        .clone_agent(rig.agent, child, "fork".into(), Vec::new())
        .await
        .unwrap();
    let forked = SessionWorkspace::open(rig.port.clone(), child, format!("clone:{child}"));
    assert_eq!(forked.read::<Brief>().unwrap().unwrap(), brief());
    assert_eq!(forked.read::<Plan>().unwrap().unwrap(), plan());
    assert_eq!(forked.manifest().unwrap(), session.manifest().unwrap());
}

fn uuid_like() -> kernel::AgentId {
    kernel::AgentId::new_v4()
}

#[test]
fn a_document_is_readable_markdown_with_a_data_block() {
    let markdown = render(&plan());
    assert!(markdown.starts_with("# Plan"));
    assert!(markdown.contains("s3"));
    assert!(markdown.contains("<!-- starlings:data"));
    assert_eq!(parse::<Plan>(&markdown).unwrap(), plan());
    assert!(parse::<Plan>("# Plan\n\njust prose").is_err());
    // The data block of one document is not accepted as another.
    assert!(
        parse::<DoneContract>(&render(&brief())).is_err() || {
            // `DoneContract` has only defaulted fields; what matters is that the
            // brief does not come back as checks.
            parse::<DoneContract>(&render(&brief()))
                .unwrap()
                .checks
                .is_empty()
        }
    );
}

fn text() -> impl Strategy<Value = String> {
    // Includes the characters that could break a fenced block or the marker.
    proptest::string::string_regex("[ -~\n`#<>!-]{0,40}").unwrap()
}

fn question_strategy() -> impl Strategy<Value = OpenQuestion> {
    (
        text(),
        text(),
        any::<bool>(),
        prop::collection::vec(text(), 0..3),
        0..4u8,
        prop::option::of(text()),
    )
        .prop_map(
            |(id, question, changes_plan, choices, status, answer)| OpenQuestion {
                id,
                question,
                changes_plan,
                choices,
                status: match status {
                    0 => QuestionStatus::Open,
                    1 => QuestionStatus::Resolved,
                    2 => QuestionStatus::Answered,
                    _ => QuestionStatus::Assumed,
                },
                answer,
                source: None,
            },
        )
}

fn step_strategy() -> impl Strategy<Value = PlanStep> {
    (
        text(),
        text(),
        text(),
        any::<bool>(),
        prop::collection::vec(text(), 0..3),
        0..5u8,
    )
        .prop_map(|(id, title, detail, changing, tools, status)| PlanStep {
            id,
            title: title.clone(),
            detail: detail.clone(),
            kind: if changing {
                StepKind::Changing
            } else {
                StepKind::ReadOnly
            },
            role: "worker".into(),
            tools,
            depends_on: Vec::new(),
            status: match status {
                0 => StepStatus::Pending,
                1 => StepStatus::Running,
                2 => StepStatus::Done,
                3 => StepStatus::Failed,
                _ => StepStatus::Skipped,
            },
            approved_calls: if changing {
                vec![harness::docs::PlannedCall {
                    tool: "run_command".into(),
                    arguments: serde_json::json!({"command": detail.clone(), "args": [title.clone()]}),
                    uses: 1 + u32::from(status),
                }]
            } else {
                Vec::new()
            },
        })
}

proptest! {
    #[test]
    fn brief_round_trips_through_markdown(
        request in text(), what in text(), how in text(),
        assumptions in prop::collection::vec(text(), 0..4),
        open_questions in prop::collection::vec(question_strategy(), 0..4),
    ) {
        let brief = Brief {
            request, what, how, r#where: "here".into(), which: "this".into(),
            assumptions, open_questions,
        };
        prop_assert_eq!(parse::<Brief>(&render(&brief)).unwrap(), brief);
    }

    #[test]
    fn plan_round_trips_through_markdown(
        plan_version in 1..1000u64, summary in text(),
        steps in prop::collection::vec(step_strategy(), 0..5),
        will_change in prop::collection::vec(text(), 0..3),
    ) {
        let plan = Plan {
            plan_version, summary, steps, will_change,
            will_not_do: Vec::new(), risks: Vec::new(), done_digest: None,
        };
        prop_assert_eq!(parse::<Plan>(&render(&plan)).unwrap(), plan);
    }

    #[test]
    fn the_other_documents_round_trip_through_markdown(
        summary in text(), evidence in prop::collection::vec(text(), 0..3),
        subject in text(), detail in text(), pattern in prop::option::of(text()),
    ) {
        let findings = Findings { items: vec![Finding {
            step_id: "s1".into(), source: "worker".into(), summary: summary.clone(),
            evidence, at: "2026-01-01T00:00:00Z".into(),
        }]};
        prop_assert_eq!(parse::<Findings>(&render(&findings)).unwrap(), findings);
        let decisions = Decisions { items: vec![Decision {
            at: "2026-01-01T00:00:00Z".into(), kind: DecisionKind::Assumption,
            subject: subject.clone(), text: detail.clone(),
        }]};
        prop_assert_eq!(parse::<Decisions>(&render(&decisions)).unwrap(), decisions);
        let log = Log { entries: vec![LogEntry {
            at: "2026-01-01T00:00:00Z".into(), event: subject, detail,
        }]};
        prop_assert_eq!(parse::<Log>(&render(&log)).unwrap(), log);
        let done = DoneContract { checks: vec![Check {
            id: "c1".into(), description: summary, kind: CheckKind::FileContains,
            verify: "grep".into(), manual: false, command: None, args: vec![],
            path: Some("a.txt".into()), pattern, regex: false, baseline: None, status: CheckStatus::Passed,
            evidence: Some("seen".into()),
        }]};
        prop_assert_eq!(parse::<DoneContract>(&render(&done)).unwrap(), done);
    }
}
