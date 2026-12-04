//! Plain-text rendering of reports, approval requests and questions, for
//! terminals and logs.

use crate::docs::{CheckStatus, StepKind, StepStatus};
use crate::state::{ApprovalRequest, FinalReport, Mode, Report, RunResult, UserQuestionItem};

fn section(text: &mut String, title: &str, items: &[String], empty: &str) {
    text.push_str(&format!("{title}:\n"));
    if items.is_empty() {
        text.push_str(&format!("  ({empty})\n"));
    }
    for item in items {
        text.push_str(&format!("  - {item}\n"));
    }
}

/// The line that tells the user which mode was chosen.
pub fn render_mode(mode: Mode, reason: &str) -> String {
    format!("Mode: {mode} — {reason}\n")
}

/// "This is what we found, this is what we are going to do."
pub fn render_report(report: &Report) -> String {
    let mut text = format!("== Report (plan version {}) ==\n\n", report.plan_version);
    text.push_str(&format!("What we found:\n  {}\n\n", report.found.trim()));
    text.push_str(&format!(
        "What we are going to do:\n  {}\n\n",
        report.proposal.trim()
    ));
    text.push_str("Steps:\n");
    for (index, step) in report.steps.iter().enumerate() {
        let kind = match step.kind {
            StepKind::ReadOnly => "read-only",
            StepKind::Changing => "CHANGES STATE",
        };
        let status = match step.status {
            StepStatus::Pending => "pending",
            StepStatus::Running => "running",
            StepStatus::Done => "done",
            StepStatus::Failed => "failed",
            StepStatus::Skipped => "skipped",
        };
        text.push_str(&format!(
            "  {}. [{kind}, {status}] {} — {}\n",
            index + 1,
            step.id,
            step.title
        ));
    }
    text.push('\n');
    section(
        &mut text,
        "What will change",
        &report.will_change,
        "nothing",
    );
    section(
        &mut text,
        "What will not be done",
        &report.will_not_do,
        "nothing stated",
    );
    section(
        &mut text,
        "Open risks",
        &report.open_risks,
        "none identified",
    );
    if !report.problems.is_empty() {
        section(&mut text, "Problems so far", &report.problems, "none");
    }
    text
}

/// The approval prompt.
pub fn render_approval_request(request: &ApprovalRequest) -> String {
    let mut text = format!(
        "== Approval needed: plan version {} ==\n",
        request.plan_version
    );
    text.push_str(&format!(
        "{} step(s) change state and are waiting:\n",
        request.changing_steps.len()
    ));
    for step in &request.changing_steps {
        text.push_str(&format!("  - {} — {}\n", step.id, step.title));
    }
    text.push_str(&format!("\n{}\n", request.prompt));
    text.push_str("  [a]pprove   [c]hanges <what to change>   [r]eject\n");
    text
}

/// A batch of questions.
pub fn render_questions(questions: &[UserQuestionItem]) -> String {
    let mut text = format!(
        "== {} question(s) whose answer changes the plan ==\n",
        questions.len()
    );
    for (index, question) in questions.iter().enumerate() {
        text.push_str(&format!("{}. {}\n", index + 1, question.question));
        for (choice_index, choice) in question.choices.iter().enumerate() {
            text.push_str(&format!("     {}) {choice}\n", choice_index + 1));
        }
    }
    text
}

/// The final report: what was done, what was verified and what was not.
pub fn render_final(report: &FinalReport) -> String {
    if report.result == RunResult::Answered {
        return format!("{}\n", report.summary.trim_end());
    }
    let mut text = String::from("== Final report ==\n\n");
    let result = match report.result {
        RunResult::Answered => "answered",
        RunResult::Completed => "completed",
        RunResult::CompletedWithFailures => "completed with failures",
        RunResult::Rejected => "rejected",
    };
    text.push_str(&format!("Result: {result}\n{}\n\n", report.summary.trim()));
    if !report.steps.is_empty() {
        text.push_str("Steps:\n");
        for step in &report.steps {
            let status = match step.status {
                StepStatus::Pending => "not run",
                StepStatus::Running => "interrupted",
                StepStatus::Done => "done",
                StepStatus::Failed => "FAILED",
                StepStatus::Skipped => "skipped",
            };
            text.push_str(&format!("  - [{status}] {} — {}\n", step.id, step.title));
            if !step.summary.trim().is_empty() {
                text.push_str(&format!("      {}\n", step.summary.trim()));
            }
        }
        text.push('\n');
    }
    text.push_str("Verified:\n");
    if report.verified.is_empty() {
        text.push_str("  (nothing was verified)\n");
    }
    for check in &report.verified {
        let verdict = if check.status == CheckStatus::Passed {
            "passed"
        } else {
            "FAILED"
        };
        text.push_str(&format!(
            "  - [{verdict}] {} — {} ({})\n",
            check.id, check.description, check.evidence
        ));
    }
    text.push_str("Not verified:\n");
    if report.not_verified.is_empty() {
        text.push_str("  (nothing)\n");
    }
    for check in &report.not_verified {
        text.push_str(&format!(
            "  - {} — {} ({})\n",
            check.id, check.description, check.evidence
        ));
    }
    if !report.files_touched.is_empty() {
        section(&mut text, "\nFiles changed", &report.files_touched, "none");
    }
    if !report.problems.is_empty() {
        section(&mut text, "\nProblems", &report.problems, "none");
    }
    text
}
