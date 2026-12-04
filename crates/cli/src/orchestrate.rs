//! Terminal front end for the orchestrator (`starlings --orchestrate`).
//!
//! The orchestrator itself lives in the `harness` crate and is driven by
//! commands and events; this module only turns its outcomes into text and
//! the user's lines into commands. Nothing here decides what may run: the
//! kernel holds the agent in research mode until a plan is approved.

use std::io::Write;

use harness::render::{render_approval_request, render_final, render_mode, render_report};
use harness::state::{OrchestratorCommand, Outcome, RunResult, UserQuestionItem};
use harness::{Orchestrator, OrchestratorError, OrchestratorEvent};
use kernel::execution::UserQuestion;

use crate::questions::{render_question, resolve_answer};

/// Exit status of a headless run that stopped at an approval request:
/// nothing was changed, and the plan needs a person.
pub const EXIT_APPROVAL_NEEDED: i32 = 3;

/// What the user decided about a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalInput {
    /// Carry the plan out.
    Approve,
    /// Plan again with this feedback.
    Changes(String),
    /// Drop the plan; nothing is changed.
    Reject,
}

/// Read one line typed at the approval prompt.
///
/// `a`/`approve`, `r`/`reject`, or `c <text>`/`changes <text>`. A bare "yes"
/// or "no" is refused: the prompt asks whether changes are needed, so either
/// word could mean the opposite of what was intended.
pub fn parse_approval(line: &str) -> Result<ApprovalInput, String> {
    let line = line.trim();
    let (word, rest) = match line.split_once(char::is_whitespace) {
        Some((word, rest)) => (word, rest.trim()),
        None => (line, ""),
    };
    match word.to_ascii_lowercase().as_str() {
        "a" | "approve" if rest.is_empty() => Ok(ApprovalInput::Approve),
        "r" | "reject" if rest.is_empty() => Ok(ApprovalInput::Reject),
        "c" | "change" | "changes" if !rest.is_empty() => {
            Ok(ApprovalInput::Changes(rest.to_string()))
        }
        "c" | "change" | "changes" => {
            Err("say what should change, for example: c keep the old file as a backup".into())
        }
        "" => Err("type a to approve, c <what to change>, or r to reject".into()),
        "y" | "yes" | "n" | "no" | "ok" => Err(format!(
            "'{line}' is ambiguous here; type a to approve, c <what to change>, or r to reject"
        )),
        _ => Err(format!(
            "not understood: '{line}'; type a to approve, c <what to change>, or r to reject"
        )),
    }
}

/// An orchestrator question in the shape the interactive session already
/// renders and answers (`ask_user`).
pub fn question_for_terminal(item: &UserQuestionItem) -> UserQuestion {
    UserQuestion {
        id: item.id.clone(),
        question: item.question.clone(),
        choices: item.choices.clone(),
        ..UserQuestion::default()
    }
}

/// One line of progress for an event, or `None` for events that are shown
/// as part of an outcome (reports, questions) or not at all.
pub fn render_event(event: &OrchestratorEvent) -> Option<String> {
    Some(match event {
        OrchestratorEvent::ModeChosen { mode, reason } => {
            render_mode(*mode, reason).trim_end().to_string()
        }
        OrchestratorEvent::PhaseChanged { to, .. } => format!("· {to:?}"),
        OrchestratorEvent::SubagentStarted {
            step_id,
            role,
            read_only,
            ..
        } => format!(
            "  ↳ {role} started on step {step_id} ({})",
            if *read_only {
                "read-only"
            } else {
                "may change state"
            }
        ),
        OrchestratorEvent::SubagentQuestion {
            step_id,
            question,
            answer,
        } => match answer {
            Some(_) => {
                format!("  ↳ step {step_id} asked: {question} (answered by the orchestrator)")
            }
            None => format!("  ↳ step {step_id} asked: {question} (needs you)"),
        },
        OrchestratorEvent::SubagentFinished { result } => {
            format!("  ↳ step {} ended: {:?}", result.step_id, result.status)
        }
        OrchestratorEvent::ToolDenied { tool, reason, .. } => {
            format!("  ✗ {tool} refused by the kernel: {reason}")
        }
        OrchestratorEvent::PlanApproved {
            plan_version,
            automatic,
        } => format!(
            "Plan version {plan_version} approved{}.",
            if *automatic { " by configuration" } else { "" }
        ),
        OrchestratorEvent::Waiting { reason, until } => {
            format!("  … rate limited, waiting until {until}: {reason}")
        }
        OrchestratorEvent::VerifierStarted { round, .. } => {
            if *round == 0 {
                "  ↳ independent verifier started".to_string()
            } else {
                format!("  ↳ independent verifier started (after repair round {round})")
            }
        }
        OrchestratorEvent::Verified { verdict, checks } => format!(
            "  ↳ verification: {} ({} check(s))",
            verdict.as_str(),
            checks.len()
        ),
        OrchestratorEvent::RepairStarted { round, failing } => format!(
            "  ↳ repair round {round}: {} failing check(s) sent back",
            failing.len()
        ),
        _ => return None,
    })
}

/// Process exit status for the point a headless run stopped at.
pub fn exit_code(outcome: &Outcome) -> i32 {
    match outcome {
        Outcome::NeedsApproval { .. } | Outcome::NeedsAnswers { .. } => EXIT_APPROVAL_NEEDED,
        Outcome::Finished { report } => match report.result {
            RunResult::Answered | RunResult::Completed => 0,
            RunResult::CompletedWithFailures | RunResult::Failed | RunResult::Rejected => 1,
        },
    }
}

/// Run one request with nobody to ask.
///
/// Questions go unanswered (the brief records the assumption instead). A
/// plan that needs approval is reported and left waiting: the run ends with
/// [`EXIT_APPROVAL_NEEDED`] and nothing changed.
pub async fn run_headless(
    orchestrator: &mut Orchestrator,
    request: &str,
    out: &mut dyn Write,
) -> Result<i32, OrchestratorError> {
    let mut outcome = orchestrator.handle_request(request).await?;
    loop {
        match &outcome {
            Outcome::NeedsAnswers { .. } => {
                outcome = orchestrator
                    .handle(OrchestratorCommand::Answer {
                        answers: Vec::new(),
                    })
                    .await?;
            }
            Outcome::NeedsApproval { report, request } => {
                let _ = writeln!(out, "{}", render_report(report));
                let _ = writeln!(
                    out,
                    "Approval needed: plan version {} has {} step(s) that change state. Nothing was changed.\nRun interactively to approve it, or set auto_approve in [orchestrator].",
                    request.plan_version,
                    request.changing_steps.len()
                );
                return Ok(exit_code(&outcome));
            }
            Outcome::Finished { report } => {
                let _ = write!(out, "{}", render_final(report));
                return Ok(exit_code(&outcome));
            }
        }
    }
}

/// Run one request with a user at the terminal: ask the batched questions,
/// show the report, and prompt for approve / changes / reject until the run
/// is over. `read_line` returns `None` at end of input, which leaves the run
/// where it is (a waiting plan stays unapproved).
pub async fn run_interactive(
    orchestrator: &mut Orchestrator,
    command: OrchestratorCommand,
    read_line: &mut dyn FnMut(&str) -> Option<String>,
    out: &mut dyn Write,
) -> Result<Outcome, OrchestratorError> {
    let mut outcome = orchestrator.handle(command).await?;
    loop {
        let next = match &outcome {
            Outcome::Finished { report } => {
                let _ = write!(out, "{}", render_final(report));
                return Ok(outcome);
            }
            Outcome::NeedsAnswers { questions } => {
                let _ = writeln!(
                    out,
                    "{} question(s) before going on (an empty line skips one):",
                    questions.len()
                );
                let mut answers = Vec::new();
                for item in questions {
                    let question = question_for_terminal(item);
                    let _ = write!(out, "{}", render_question(&question));
                    let Some(line) = read_line("› ") else {
                        break;
                    };
                    if let Some(answer) = resolve_answer(&question, &line) {
                        answers.push((item.id.clone(), answer));
                    }
                }
                OrchestratorCommand::Answer { answers }
            }
            Outcome::NeedsApproval { report, request } => {
                let _ = writeln!(out, "{}", render_report(report));
                let _ = write!(out, "{}", render_approval_request(request));
                loop {
                    let Some(line) = read_line("approve/changes/reject › ") else {
                        let _ = writeln!(out, "No decision: the plan stays unapproved.");
                        return Ok(outcome);
                    };
                    match parse_approval(&line) {
                        Ok(ApprovalInput::Approve) => break OrchestratorCommand::Approve,
                        Ok(ApprovalInput::Reject) => break OrchestratorCommand::Reject,
                        Ok(ApprovalInput::Changes(feedback)) => {
                            break OrchestratorCommand::RequestChanges { feedback }
                        }
                        Err(hint) => {
                            let _ = writeln!(out, "{hint}");
                        }
                    }
                }
            }
        };
        outcome = orchestrator.handle(next).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness::docs::{CheckKind, CheckStatus, StepKind, StepStatus};
    use harness::state::{
        ApprovalRequest, CheckResult, FinalReport, Mode, QuestionOrigin, Report, StepSummary,
    };

    #[test]
    fn approval_lines_are_parsed_strictly() {
        assert_eq!(parse_approval("a"), Ok(ApprovalInput::Approve));
        assert_eq!(parse_approval("  Approve \n"), Ok(ApprovalInput::Approve));
        assert_eq!(parse_approval("r"), Ok(ApprovalInput::Reject));
        assert_eq!(parse_approval("REJECT"), Ok(ApprovalInput::Reject));
        assert_eq!(
            parse_approval("c keep a backup first"),
            Ok(ApprovalInput::Changes("keep a backup first".into()))
        );
        assert_eq!(
            parse_approval("changes   use notes.txt  "),
            Ok(ApprovalInput::Changes("use notes.txt".into()))
        );
        // Nothing is approved by accident.
        for line in [
            "",
            "   ",
            "yes",
            "no",
            "y",
            "ok",
            "c",
            "changes",
            "approve it all",
            "a b",
            "sure",
        ] {
            assert!(parse_approval(line).is_err(), "'{line}' was accepted");
        }
        assert!(parse_approval("no").unwrap_err().contains("ambiguous"));
    }

    #[test]
    fn orchestrator_questions_reuse_the_ask_user_rendering() {
        let item = UserQuestionItem {
            id: "q2".into(),
            question: "Short or long wording?".into(),
            choices: vec!["short".into(), "long".into()],
            origin: QuestionOrigin::Brief {
                question_id: "q2".into(),
            },
        };
        let question = question_for_terminal(&item);
        let text = render_question(&question);
        assert!(text.contains("? Short or long wording?"));
        assert!(text.contains("1) short"));
        assert_eq!(resolve_answer(&question, "2").as_deref(), Some("long"));
        assert_eq!(
            resolve_answer(&question, "medium").as_deref(),
            Some("medium")
        );
        assert_eq!(resolve_answer(&question, " "), None);
    }

    fn step(id: &str, kind: StepKind, status: StepStatus) -> harness::docs::PlanStep {
        harness::docs::PlanStep {
            id: id.into(),
            title: format!("title of {id}"),
            detail: String::new(),
            kind,
            role: "worker".into(),
            tools: Vec::new(),
            depends_on: Vec::new(),
            status,
        }
    }

    fn report() -> Report {
        Report {
            plan_version: 2,
            found: "two candidate files".into(),
            proposal: "write notes.txt".into(),
            findings: Vec::new(),
            steps: vec![
                step("s1", StepKind::ReadOnly, StepStatus::Done),
                step("s2", StepKind::Changing, StepStatus::Pending),
            ],
            will_change: vec!["notes.txt".into()],
            will_not_do: vec!["touch anything else".into()],
            open_risks: vec!["the file may exist".into()],
            problems: Vec::new(),
        }
    }

    #[test]
    fn the_report_and_approval_prompt_say_what_changes_and_what_waits() {
        let text = render_report(&report());
        assert!(text.contains("plan version 2"));
        assert!(text.contains("What we found:\n  two candidate files"));
        assert!(text.contains("What we are going to do:\n  write notes.txt"));
        assert!(text.contains("[read-only, done] s1"));
        assert!(text.contains("[CHANGES STATE, pending] s2"));
        assert!(text.contains("What will change:\n  - notes.txt"));
        assert!(text.contains("What will not be done:\n  - touch anything else"));
        assert!(text.contains("Open risks:\n  - the file may exist"));

        let request = ApprovalRequest {
            plan_version: 2,
            digest: "sha256:abc".into(),
            changing_steps: vec![step("s2", StepKind::Changing, StepStatus::Pending)],
            prompt: "Do you need any changes to this plan before it is carried out?".into(),
        };
        let text = render_approval_request(&request);
        assert!(text.contains("plan version 2"));
        assert!(text.contains("s2 — title of s2"));
        assert!(text.contains("Do you need any changes"));
        assert!(text.contains("[a]pprove"));
    }

    fn final_report(result: RunResult) -> FinalReport {
        FinalReport {
            mode: Mode::Full,
            mode_reason: "several parts".into(),
            result,
            summary: "Plan version 1: 2 of 2 steps done.".into(),
            steps: vec![StepSummary {
                id: "s2".into(),
                title: "write".into(),
                kind: StepKind::Changing,
                status: StepStatus::Done,
                summary: "wrote it".into(),
            }],
            verified: vec![CheckResult {
                id: "c1".into(),
                description: "the note exists".into(),
                status: CheckStatus::Passed,
                evidence: "notes.txt exists".into(),
                kind: CheckKind::FileExists,
                manual: false,
                refs: Vec::new(),
            }],
            failed: vec![CheckResult {
                id: "c3".into(),
                description: "the note says hello".into(),
                status: CheckStatus::Failed,
                evidence: "notes.txt does not contain the text".into(),
                kind: CheckKind::FileContains,
                manual: false,
                refs: Vec::new(),
            }],
            not_verified: vec![CheckResult {
                id: "c2".into(),
                description: "the tests pass".into(),
                status: CheckStatus::NotVerified,
                evidence: "commands are not allowed for the verifier".into(),
                kind: CheckKind::TestsPass,
                manual: false,
                refs: Vec::new(),
            }],
            manual_checks: vec![CheckResult {
                id: "c4".into(),
                description: "the wording reads well".into(),
                status: CheckStatus::NotVerified,
                evidence: "manual check: left to the user".into(),
                kind: CheckKind::StateAssertion,
                manual: true,
                refs: Vec::new(),
            }],
            verification: None,
            files_touched: vec!["notes.txt".into()],
            problems: Vec::new(),
        }
    }

    #[test]
    fn the_final_report_separates_verified_from_not_verified() {
        let text = render_final(&final_report(RunResult::Completed));
        let done = text
            .find("Done (verified against the real state):")
            .unwrap();
        let failed = text.find("Failed:").unwrap();
        let not_verified = text.find("Not verified:").unwrap();
        let manual = text.find("Manual checks").unwrap();
        let changed = text.find("What changed:").unwrap();
        assert!(done < failed && failed < not_verified);
        assert!(not_verified < manual && manual < changed);
        assert!(text[done..failed].contains("c1 — the note exists"));
        assert!(text[failed..not_verified].contains("c3 — the note says hello"));
        assert!(text[not_verified..manual].contains("c2 — the tests pass"));
        assert!(text[manual..changed].contains("c4 — the wording reads well"));
        assert!(text[changed..].contains("  - notes.txt"));

        // A direct answer is just the answer.
        let mut direct = final_report(RunResult::Answered);
        direct.summary = "Paris.".into();
        assert_eq!(render_final(&direct), "Paris.\n");
    }

    #[test]
    fn exit_status_tells_a_script_what_happened() {
        let finished = |result| Outcome::Finished {
            report: final_report(result),
        };
        assert_eq!(exit_code(&finished(RunResult::Completed)), 0);
        assert_eq!(exit_code(&finished(RunResult::Answered)), 0);
        assert_eq!(exit_code(&finished(RunResult::CompletedWithFailures)), 1);
        assert_eq!(exit_code(&finished(RunResult::Rejected)), 1);
        assert_eq!(exit_code(&finished(RunResult::Failed)), 1);
        let waiting = Outcome::NeedsApproval {
            report: report(),
            request: ApprovalRequest {
                plan_version: 2,
                digest: "sha256:abc".into(),
                changing_steps: Vec::new(),
                prompt: String::new(),
            },
        };
        assert_eq!(exit_code(&waiting), EXIT_APPROVAL_NEEDED);
        assert_ne!(EXIT_APPROVAL_NEEDED, 0);
        assert_ne!(EXIT_APPROVAL_NEEDED, 1);
    }

    #[test]
    fn progress_events_render_as_single_lines() {
        let line = render_event(&OrchestratorEvent::ModeChosen {
            mode: Mode::Light,
            reason: "one small task".into(),
        })
        .unwrap();
        assert_eq!(line, "Mode: light — one small task");
        let line = render_event(&OrchestratorEvent::ToolDenied {
            agent: uuid::Uuid::nil(),
            tool: "write_file".into(),
            reason: "the plan has not been approved".into(),
        })
        .unwrap();
        assert!(line.contains("write_file refused by the kernel"));
        assert!(render_event(&OrchestratorEvent::Report { report: report() }).is_none());
    }
}
