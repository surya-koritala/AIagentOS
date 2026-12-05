//! Terminal front end of a conversation thread.
//!
//! The `starlings` binary owns no agent loop of its own: every prompt is a
//! turn on the in-process [`ConversationHub`](harness_server::ConversationHub), the same runtime
//! `starlings-server` serves to wire clients. This module turns a turn's
//! items into terminal text and the user's lines into answers to its server
//! requests (questions, tool approvals, plan approvals).

use std::io::Write;
use std::sync::Arc;

use harness::docs::{StepKind, StepStatus};
use harness::render::render_report;
use harness::state::Report;
use harness_server::{ConversationHub, LocalEvent, LocalOutcome};
use kernel::conversation::{
    ClientCapabilities, ConversationError, ServerRequest, ServerRequestAnswer, ServerRequestBody,
    StopReason, TurnItem, TurnMode,
};
use kernel::execution::UserQuestion;
use kernel::syscall_gate::{SessionRuleOffer, SessionRuleRequest};
use kernel::AgentId;
use tokio::sync::Notify;

use crate::orchestrate::{parse_approval, ApprovalInput, EXIT_APPROVAL_NEEDED};
use crate::questions::{render_question, resolve_answer};

/// What the user is told when input ends at a question.
pub const NO_ANSWER: &str = "(the user gave no answer)";

/// The prompt of a headless run (`-c`, a bare prompt argument, or piped
/// input), or `None` for an interactive session.
///
/// `args` is the whole command line; `piped` is what a non-terminal
/// standard input held, if it was read. `-c CMD` is the prompt, with piped
/// input appended when there was any; otherwise the first argument that is
/// not an option (`starlings "prompt"`) is the prompt, with or without
/// piped input; piped input alone is processed with a default instruction.
pub fn headless_prompt(args: &[String], piped: Option<&str>) -> Option<String> {
    let mut command = None;
    let mut positional = None;
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "-c" => {
                command = args.get(index + 1).cloned();
                index += 1;
            }
            "--conversation" | "--output" | "--reasoning-effort" => index += 1,
            "--" => {
                if positional.is_none() {
                    positional = args.get(index + 1).cloned();
                }
                break;
            }
            argument if !argument.starts_with('-') && positional.is_none() => {
                positional = Some(argument.to_string());
            }
            _ => {}
        }
        index += 1;
    }
    let piped = piped.filter(|input| !input.trim().is_empty());
    let prompt = command.or(positional);
    match (prompt, piped) {
        (Some(prompt), Some(input)) => Some(format!("{prompt}\n\nInput:\n{input}")),
        (Some(prompt), None) => Some(prompt),
        (None, Some(input)) => Some(format!("Process this input\n\nInput:\n{input}")),
        (None, None) => None,
    }
}

/// The sandbox of a terminal session: `defaults` with the directory the
/// program was started in as the workspace. Without a usable directory the
/// kernel's private managed workspace is kept.
pub fn workspace_sandbox(
    mut defaults: kernel::SandboxConfig,
    current_dir: Option<std::path::PathBuf>,
) -> kernel::SandboxConfig {
    if let Some(directory) = current_dir.filter(|path| path.is_absolute() && path.is_dir()) {
        defaults.workspace_dir = directory;
    }
    defaults
}

/// Load the project instruction files for an agent working in
/// `working_dir` into every agent's system prompt, and say which were used:
/// one line for the terminal per file, or one line saying none were (or that
/// loading is off). The lines never contain file text.
pub async fn load_project_instructions(
    kernel: &kernel::AgentKernelImpl,
    enabled: bool,
    working_dir: Option<&std::path::Path>,
    max_bytes: usize,
) -> Vec<String> {
    if !enabled {
        kernel.set_project_instructions(None).await;
        return vec!["Project instructions: off".into()];
    }
    let Some(working_dir) = working_dir else {
        return vec!["Project instructions: none (no working directory)".into()];
    };
    match harness::instructions::load(working_dir, max_bytes) {
        Some(instructions) => {
            let lines = harness::instructions::describe(&instructions)
                .into_iter()
                .map(|file| format!("Project instructions: {file}"))
                .collect();
            kernel.set_project_instructions(Some(instructions)).await;
            lines
        }
        None => vec!["Project instructions: none found".into()],
    }
}

/// Reads one line for a prompt; `None` at end of input.
pub type ReadLine<'a> = &'a mut dyn FnMut(&str) -> Option<String>;

/// Where a turn's text goes and where its answers come from.
pub struct Terminal<'a> {
    /// Answers server requests. `None` runs the turn headless: the client
    /// declares it answers nothing, so questions go unanswered, a call that
    /// needs approval is refused by the gate, and a plan that needs approval
    /// ends the turn.
    pub read_line: Option<ReadLine<'a>>,
    /// Questions, reports and prompts.
    pub out: &'a mut dyn Write,
    /// Tool activity and orchestrator progress.
    pub progress: &'a mut dyn Write,
    /// Notified to interrupt the running turn (Ctrl-C).
    pub interrupt: Arc<Notify>,
    /// `--output json`: every item of the turn is written here as one
    /// [`HEADLESS_SCHEMA`] line (see [`item_event`]).
    pub events: Option<&'a mut dyn Write>,
}

/// The `schema` field of every line `--output json` writes. A consumer
/// should refuse a schema it does not know; fields are only ever added
/// within one schema version.
pub const HEADLESS_SCHEMA: &str = "starlings.headless.v1";

/// What a headless run writes on standard output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// The answer as text (the default).
    Text,
    /// Newline-delimited JSON events ([`HEADLESS_SCHEMA`]).
    Json,
}

/// The `--output FORMAT` (or `--output=FORMAT`) option of `args`.
pub fn output_format(args: &[String]) -> Result<OutputFormat, String> {
    let mut format = OutputFormat::Text;
    let mut index = 1;
    while index < args.len() {
        let value = match args[index].as_str() {
            "--" => break,
            "-c" | "--conversation" => {
                index += 2;
                continue;
            }
            "--output" => {
                index += 1;
                Some(
                    args.get(index)
                        .map(String::as_str)
                        .ok_or("--output takes `text` or `json`")?,
                )
            }
            argument => argument.strip_prefix("--output="),
        };
        format = match value {
            None => format,
            Some("text") => OutputFormat::Text,
            Some("json") => OutputFormat::Json,
            Some(other) => return Err(format!("--output takes `text` or `json`, not '{other}'")),
        };
        index += 1;
    }
    Ok(format)
}

/// One `--output json` line for an item of a turn: the same typed item a
/// wire client receives in a `turn_item` frame.
pub fn item_event(
    thread: AgentId,
    turn_id: &str,
    sequence: Option<u64>,
    item: &TurnItem,
) -> serde_json::Value {
    serde_json::json!({
        "schema": HEADLESS_SCHEMA,
        "type": "item",
        "thread_id": thread.to_string(),
        "turn_id": turn_id,
        "sequence": sequence,
        "item": item,
    })
}

/// The last `--output json` line of a run that could not start or whose
/// turn could not be followed: `exit_code` and the error, no stop reason.
pub fn failure_event(thread: Option<AgentId>, exit_code: i32, error: &str) -> serde_json::Value {
    serde_json::json!({
        "schema": HEADLESS_SCHEMA,
        "type": "result",
        "thread_id": thread.map(|thread| thread.to_string()),
        "exit_code": exit_code,
        "stop_reason": serde_json::Value::Null,
        "error": error,
    })
}

/// How a turn went.
#[derive(Debug, Clone, PartialEq)]
pub struct TurnReport {
    /// The terminal item.
    pub outcome: LocalOutcome,
    /// `answered`, `completed`, `completed_with_failures`, `failed` or
    /// `rejected` for an orchestrated run that reached its final report.
    pub verification: Option<String>,
    /// The last report shown for approval, if any.
    pub report: Option<Report>,
    /// The message of the turn's `error` item, if it failed.
    pub error: Option<String>,
    /// Input ended at a plan approval: the plan stays unapproved.
    pub undecided: bool,
}

impl TurnReport {
    /// Process exit status for a headless run that ended here.
    pub fn exit_code(&self) -> i32 {
        match self.outcome.stop_reason {
            StopReason::AwaitingApproval => EXIT_APPROVAL_NEEDED,
            StopReason::Completed => match self.verification.as_deref() {
                Some("completed_with_failures" | "failed" | "rejected") => 1,
                _ => 0,
            },
            StopReason::Rejected | StopReason::Failed | StopReason::Interrupted => 1,
        }
    }

    /// The last `--output json` line of a run: how the turn ended and the
    /// process exit status it leads to.
    pub fn result_event(&self, thread: AgentId) -> serde_json::Value {
        let mut event = serde_json::json!({
            "schema": HEADLESS_SCHEMA,
            "type": "result",
            "thread_id": thread.to_string(),
            "exit_code": self.exit_code(),
            "stop_reason": self.outcome.stop_reason,
            "content": self.outcome.content,
            "usage": self.outcome.usage,
            "receipt_id": self.outcome.receipt_id,
            "verification": self.verification,
            "error": self.error,
        });
        if self.outcome.stop_reason == StopReason::AwaitingApproval {
            event["approval_needed"] = serde_json::json!({
                "plan_version": self.report.as_ref().map(|report| report.plan_version),
                "changing_steps": self.report.as_ref().map_or(0, |report| changing_steps(report).len()),
            });
        }
        event
    }

    /// What a headless run prints on standard output.
    pub fn headless_text(&self) -> String {
        let mut text = self.outcome.content.trim_end().to_string();
        text.push('\n');
        if self.outcome.stop_reason == StopReason::AwaitingApproval {
            let (version, changing) = self
                .report
                .as_ref()
                .map(|report| (report.plan_version, changing_steps(report).len()))
                .unwrap_or_default();
            text.push_str(&format!(
                "Approval needed: plan version {version} has {changing} step(s) that change state. Nothing was changed.\nResume the conversation interactively (--orchestrate --conversation <ID>) to approve it, or set auto_approve in [orchestrator].\n"
            ));
        }
        text
    }
}

fn changing_steps(report: &Report) -> Vec<&harness::docs::PlanStep> {
    report
        .steps
        .iter()
        .filter(|step| step.kind == StepKind::Changing && step.status == StepStatus::Pending)
        .collect()
}

/// The approval prompt for a plan.
pub fn render_plan_approval(report: Option<&Report>, plan_version: u64, prompt: &str) -> String {
    let mut text = String::new();
    if let Some(report) = report {
        text.push_str(&render_report(report));
        text.push('\n');
    }
    text.push_str(&format!(
        "== Approval needed: plan version {plan_version} ==\n"
    ));
    if let Some(report) = report {
        let steps = changing_steps(report);
        text.push_str(&format!(
            "{} step(s) change state and are waiting:\n",
            steps.len()
        ));
        for step in steps {
            text.push_str(&format!("  - {} — {}\n", step.id, step.title));
            // Approving the plan approves exactly these calls: show them.
            for call in &step.approved_calls {
                text.push_str(&format!(
                    "      approving the plan also approves: {}\n",
                    call.display()
                ));
            }
        }
    }
    text.push_str(&format!("\n{prompt}\n"));
    text.push_str("  [a]pprove   [c]hanges <what to change>   [r]eject\n");
    text
}

/// The approval prompt for one tool call.
///
/// `asker` names a sub-agent of an orchestrated run when the call is not
/// the thread's own agent's; `action` is the kernel's action class.
pub fn render_tool_approval(
    asker: Option<&str>,
    tool: &str,
    arguments: &str,
    action: Option<&str>,
    policy: &str,
    session_rule: Option<&SessionRuleOffer>,
) -> String {
    let who = match asker {
        Some(asker) => {
            let mut who = asker.to_string();
            if let Some(first) = who.get_mut(..1) {
                first.make_ascii_uppercase();
            }
            who
        }
        None => "The agent".to_string(),
    };
    let class = action
        .filter(|action| !action.is_empty())
        .map(|action| format!(" ({action})"))
        .unwrap_or_default();
    match session_rule {
        Some(offer) => format!(
            "? {who} wants to run {tool}{class} {arguments}\n  This call needs {policy} approval. A session rule would also allow later {tool} calls {}.\n  [y]es once   [s]ession rule   [n]o\n",
            describe_offer(offer)
        ),
        None => format!(
            "? {who} wants to run {tool}{class} {arguments}\n  This call needs {policy} approval and runs once if you allow it.\n  [y]es   [n]o\n"
        ),
    }
}

/// What a session rule offer would cover, in words.
fn describe_offer(offer: &SessionRuleOffer) -> String {
    match offer.kind.as_str() {
        "command_prefix" => "whose command starts with the prefix you choose".into(),
        "path_prefix" => "on paths under the prefix you choose".into(),
        _ => "with exactly these arguments".into(),
    }
}

/// One decision typed at a tool-approval prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalChoice {
    /// Allow this one call.
    Once,
    /// Allow it and install a session rule.
    Session,
    /// Deny it.
    Deny,
}

/// Read one line typed at a tool-approval prompt that offers a session
/// rule; `None` when the line is none of the choices.
pub fn parse_tool_approval_choice(line: &str) -> Option<ApprovalChoice> {
    match line.trim().to_ascii_lowercase().as_str() {
        "s" | "session" | "rule" | "always" => Some(ApprovalChoice::Session),
        other => parse_tool_approval(other).map(|allow| {
            if allow {
                ApprovalChoice::Once
            } else {
                ApprovalChoice::Deny
            }
        }),
    }
}

/// The rule asked for at the prefix prompt: an empty line takes the
/// suggestion; otherwise the line is split into whitespace-separated
/// tokens (command prefix) or taken as one path (path prefix). The server
/// checks the result; it never widens what was typed.
pub fn session_rule_request(offer: &SessionRuleOffer, line: &str) -> SessionRuleRequest {
    let typed = line.trim();
    match offer.kind.as_str() {
        "command_prefix" => SessionRuleRequest {
            command_prefix: Some(if typed.is_empty() {
                offer.suggested.clone()
            } else {
                typed.split_whitespace().map(str::to_string).collect()
            }),
            ..SessionRuleRequest::default()
        },
        "path_prefix" => SessionRuleRequest {
            path_prefix: Some(if typed.is_empty() {
                offer.suggested.first().cloned().unwrap_or_default()
            } else {
                typed.to_string()
            }),
            ..SessionRuleRequest::default()
        },
        _ => SessionRuleRequest::default(),
    }
}

/// Read one line typed at a tool-approval prompt: `Some(true)` to allow,
/// `Some(false)` to deny, `None` when the line is neither.
pub fn parse_tool_approval(line: &str) -> Option<bool> {
    match line.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" | "a" | "allow" | "approve" => Some(true),
        "n" | "no" | "d" | "deny" => Some(false),
        _ => None,
    }
}

fn compaction_line(
    outcome: &str,
    messages: usize,
    untrusted: bool,
    fallback_reason: Option<&str>,
) -> String {
    match outcome {
        "summarized" => format!(
            "  · context compacted: {messages} older message(s) summarised{}",
            if untrusted { " (marked untrusted)" } else { "" }
        ),
        "nothing" => "  · nothing to compact".to_string(),
        _ => format!(
            "  · context compacted without a summary ({}); {messages} message(s) kept in the spill",
            fallback_reason.unwrap_or("no reason given")
        ),
    }
}

/// Parse the REPL's `/compact [focus]`: `None` when `line` is not that
/// command, otherwise the optional focus text.
pub fn parse_compact(line: &str) -> Option<Option<String>> {
    let rest = line.trim().strip_prefix("/compact")?;
    if !(rest.is_empty() || rest.starts_with(char::is_whitespace)) {
        return None;
    }
    let focus = rest.trim();
    Some((!focus.is_empty()).then(|| focus.to_string()))
}

/// Run `/compact [focus]` on `thread` through the hub (`thread_compact`) and
/// return the lines to show.
pub async fn run_compact(hub: &ConversationHub, thread: AgentId, focus: Option<String>) -> String {
    match hub.compact_thread(thread, focus).await {
        Ok(report) => {
            let outcome = match report.outcome {
                kernel::execution::CompactionOutcome::Summarized => "summarized",
                kernel::execution::CompactionOutcome::Fallback => "fallback",
                kernel::execution::CompactionOutcome::Nothing => "nothing",
            };
            let mut text = compaction_line(
                outcome,
                report.messages,
                report.untrusted,
                report.fallback_reason.as_deref(),
            )
            .trim_start()
            .to_string();
            if let Some(key) = &report.spill_key {
                text.push_str(&format!(
                    "
  exact text: {key}"
                ));
            }
            text
        }
        Err(error) => format!("Compaction failed: {}", error.message),
    }
}

/// One line of progress for an item, or `None` for items shown elsewhere
/// (message text, reports, requests) or not at all.
pub fn render_item(item: &TurnItem) -> Option<String> {
    Some(match item {
        TurnItem::ToolCallStarted { name, .. } => format!("  🔧 {name}"),
        TurnItem::ToolCallCompleted {
            name,
            decision,
            reason,
            ..
        } if decision != "allowed" => format!(
            "  ✗ {name} {decision}{}",
            reason
                .as_deref()
                .map(|reason| format!(": {reason}"))
                .unwrap_or_default()
        ),
        TurnItem::ToolCallCompleted {
            name,
            error: Some(error),
            ..
        } => format!("  ✗ {name} failed: {error}"),
        TurnItem::ToolCallCompleted { name, .. } => format!("  ✓ {name}"),
        TurnItem::ContextPressure {
            evicted_messages, ..
        } => format!("  · context pressure: {evicted_messages} older message(s) paged out"),
        TurnItem::ContextCompacted {
            outcome,
            messages,
            untrusted,
            fallback_reason,
            ..
        } => compaction_line(outcome, *messages, *untrusted, fallback_reason.as_deref()),
        TurnItem::SteeringApplied { message } => format!("  · steering applied: {message}"),
        TurnItem::ModeChosen { mode, reason } => format!("Mode: {mode} — {reason}"),
        TurnItem::PhaseChanged { to, .. } => format!("· {to}"),
        TurnItem::SubagentStarted {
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
        TurnItem::SubagentFinished {
            step_id, status, ..
        } => format!("  ↳ step {step_id} ended: {status}"),
        TurnItem::ToolDenied { tool, reason, .. } => {
            format!("  ✗ {tool} refused by the kernel: {reason}")
        }
        TurnItem::PlanApproved {
            plan_version,
            automatic,
        } => format!(
            "Plan version {plan_version} approved{}.",
            if *automatic { " by configuration" } else { "" }
        ),
        TurnItem::Waiting { reason, until } => {
            format!(
                "  … {}",
                kernel::conversation::describe_wait_now(reason, until)
            )
        }
        TurnItem::VerifierStarted { round, .. } => {
            if *round == 0 {
                "  ↳ independent verifier started".to_string()
            } else {
                format!("  ↳ independent verifier started (after repair round {round})")
            }
        }
        TurnItem::Verified { verdict, checks } => format!(
            "  ↳ verification: {verdict} ({} check(s))",
            checks.as_array().map_or(0, Vec::len)
        ),
        TurnItem::RepairStarted { round, failing } => format!(
            "  ↳ repair round {round}: {} failing check(s) sent back",
            failing.as_array().map_or(0, Vec::len)
        ),
        TurnItem::Error { message, .. } => format!("  ✗ {message}"),
        _ => return None,
    })
}

/// The answer to one server request, read from the terminal. `None` means
/// input ended at a plan approval: nothing is decided.
fn answer_request(
    request: &ServerRequest,
    report: Option<&Report>,
    read_line: &mut dyn FnMut(&str) -> Option<String>,
    out: &mut dyn Write,
) -> Option<ServerRequestAnswer> {
    match &request.body {
        ServerRequestBody::UserQuestion { question, choices } => {
            let question = UserQuestion {
                id: request.request_id.clone(),
                question: question.clone(),
                choices: choices.clone(),
                ..UserQuestion::default()
            };
            let _ = write!(out, "\n{}", render_question(&question));
            loop {
                let Some(line) = read_line("› ") else {
                    return Some(ServerRequestAnswer::Answer {
                        text: NO_ANSWER.into(),
                    });
                };
                if let Some(text) = resolve_answer(&question, &line) {
                    return Some(ServerRequestAnswer::Answer { text });
                }
            }
        }
        ServerRequestBody::ToolApproval {
            tool,
            arguments_summary,
            action,
            policy,
            origin,
            session_rule,
            ..
        } => {
            let offer = session_rule.as_ref().filter(|_| origin.is_none());
            let _ = write!(
                out,
                "\n{}",
                render_tool_approval(
                    origin.as_ref().map(|origin| origin.label()).as_deref(),
                    tool,
                    arguments_summary,
                    action.as_deref(),
                    policy,
                    offer,
                )
            );
            loop {
                // End of input never approves anything.
                let Some(line) = read_line("allow? › ") else {
                    return Some(ServerRequestAnswer::Deny {
                        reason: Some("input ended before a decision".into()),
                    });
                };
                let choice = match offer {
                    Some(_) => parse_tool_approval_choice(&line),
                    None => parse_tool_approval(&line).map(|allow| {
                        if allow {
                            ApprovalChoice::Once
                        } else {
                            ApprovalChoice::Deny
                        }
                    }),
                };
                match (choice, offer) {
                    (Some(ApprovalChoice::Once), _) => return Some(ServerRequestAnswer::Approve),
                    (Some(ApprovalChoice::Deny), _) => {
                        return Some(ServerRequestAnswer::Deny { reason: None })
                    }
                    (Some(ApprovalChoice::Session), Some(offer)) => {
                        let prefix = match offer.kind.as_str() {
                            "command_prefix" | "path_prefix" => {
                                let _ = writeln!(
                                    out,
                                    "  Rule prefix (Enter for `{}`):",
                                    offer.suggested.join(" ")
                                );
                                // End of input here still approves nothing.
                                let Some(line) = read_line("prefix › ") else {
                                    return Some(ServerRequestAnswer::Deny {
                                        reason: Some("input ended before a decision".into()),
                                    });
                                };
                                line
                            }
                            _ => String::new(),
                        };
                        return Some(ServerRequestAnswer::ApproveSession {
                            rule: session_rule_request(offer, &prefix),
                            approved_by: String::new(),
                        });
                    }
                    _ => {
                        let _ = writeln!(
                            out,
                            "{}",
                            if offer.is_some() {
                                "type y to allow this one call, s to allow it for the session, or n to deny it"
                            } else {
                                "type y to allow this one call, or n to deny it"
                            }
                        );
                    }
                }
            }
        }
        ServerRequestBody::PlanApproval {
            plan_version,
            prompt,
            ..
        } => {
            let _ = write!(
                out,
                "{}",
                render_plan_approval(report, *plan_version, prompt)
            );
            loop {
                let Some(line) = read_line("approve/changes/reject › ") else {
                    let _ = writeln!(out, "No decision: the plan stays unapproved.");
                    return None;
                };
                match parse_approval(&line) {
                    Ok(ApprovalInput::Approve) => return Some(ServerRequestAnswer::Approve),
                    Ok(ApprovalInput::Reject) => return Some(ServerRequestAnswer::Reject),
                    Ok(ApprovalInput::Changes(feedback)) => {
                        return Some(ServerRequestAnswer::RequestChanges { feedback })
                    }
                    Err(hint) => {
                        let _ = writeln!(out, "{hint}");
                    }
                }
            }
        }
    }
}

/// Run one turn of `thread` to its end.
///
/// `input` may be empty for an orchestrated turn, which then continues the
/// thread's saved run (a plan left waiting is shown again).
pub async fn run_turn(
    hub: &ConversationHub,
    thread: AgentId,
    input: &str,
    mode: TurnMode,
    terminal: &mut Terminal<'_>,
) -> Result<TurnReport, ConversationError> {
    let client = if terminal.read_line.is_some() {
        ClientCapabilities::interactive()
    } else {
        ClientCapabilities::default()
    };
    let mut turn = hub.start_local_turn(thread, input, mode, client).await?;
    let turn_id = turn.turn_id().to_string();
    let mut verification = None;
    let mut report: Option<Report> = None;
    let mut error = None;
    let mut undecided = false;
    loop {
        let event = tokio::select! {
            event = turn.next() => event,
            _ = terminal.interrupt.notified() => {
                let _ = hub.interrupt_turn(thread, turn_id.clone()).await;
                continue;
            }
        };
        let Some(event) = event else { break };
        if let Some(events) = terminal.events.as_mut() {
            let sequence = turn.last_sequence();
            let line = match &event {
                LocalEvent::Item(item) => item_event(thread, &turn_id, sequence, item),
                LocalEvent::Request(request) => item_event(
                    thread,
                    &turn_id,
                    sequence,
                    &TurnItem::ServerRequest {
                        request: request.clone(),
                    },
                ),
            };
            let _ = writeln!(events, "{line}");
            let _ = events.flush();
        }
        match event {
            LocalEvent::Item(item) => {
                if let Some(line) = render_item(&item) {
                    let _ = writeln!(terminal.progress, "\x1b[90m{line}\x1b[0m");
                }
                match item {
                    TurnItem::Verification { result, .. } => verification = Some(result),
                    TurnItem::Report { report: value } => {
                        report = serde_json::from_value(value).ok();
                    }
                    TurnItem::Error { message, .. } => error = Some(message),
                    _ => {}
                }
            }
            LocalEvent::Request(request) => {
                let Some(read_line) = terminal.read_line.as_mut() else {
                    // A headless client declared no capabilities, so the
                    // server raises no requests; stop rather than wait.
                    let _ = hub.interrupt_turn(thread, turn_id.clone()).await;
                    continue;
                };
                if let ServerRequestBody::PlanApproval { report: value, .. } = &request.body {
                    if let Ok(shown) = serde_json::from_value(value.clone()) {
                        report = Some(shown);
                    }
                }
                loop {
                    match answer_request(&request, report.as_ref(), &mut **read_line, terminal.out)
                    {
                        Some(answer) => {
                            let session_rule =
                                matches!(answer, ServerRequestAnswer::ApproveSession { .. });
                            match hub.answer(thread, request.request_id.clone(), answer).await {
                                Ok(_) => {}
                                // A refused session rule leaves the request
                                // waiting: ask again.
                                Err(refused) if session_rule => {
                                    let _ = writeln!(terminal.progress, "  ✗ {refused}");
                                    continue;
                                }
                                Err(refused) => {
                                    let _ = writeln!(terminal.progress, "  ✗ {refused}");
                                }
                            }
                        }
                        None => {
                            // Leave the plan waiting: ending the turn approves
                            // nothing, and the run is saved where it stands.
                            undecided = true;
                            let _ = hub.interrupt_turn(thread, turn_id.clone()).await;
                        }
                    }
                    break;
                }
            }
        }
    }
    let outcome = turn
        .outcome()
        .cloned()
        .ok_or_else(|| ConversationError::unavailable("the turn ended without a terminal item"))?;
    Ok(TurnReport {
        outcome,
        verification,
        report,
        error,
        undecided,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_headless_prompt_comes_from_c_a_bare_argument_or_piped_input() {
        let args = |list: &[&str]| -> Vec<String> {
            std::iter::once("starlings")
                .chain(list.iter().copied())
                .map(String::from)
                .collect()
        };
        assert_eq!(headless_prompt(&args(&[]), None), None);
        assert_eq!(headless_prompt(&args(&["--orchestrate"]), None), None);
        assert_eq!(
            headless_prompt(&args(&["-c", "do it"]), None).as_deref(),
            Some("do it")
        );
        // A bare prompt without a pipe is a one-shot prompt, not ignored.
        assert_eq!(
            headless_prompt(&args(&["--orchestrate", "fix the test"]), None).as_deref(),
            Some("fix the test")
        );
        assert_eq!(
            headless_prompt(&args(&["--conversation", "abc", "go on"]), None).as_deref(),
            Some("go on")
        );
        assert_eq!(
            headless_prompt(&args(&["--", "-starts with a dash"]), None).as_deref(),
            Some("-starts with a dash")
        );
        // Empty piped input adds nothing.
        assert_eq!(
            headless_prompt(&args(&["-c", "do it"]), Some(" \n")).as_deref(),
            Some("do it")
        );
        assert_eq!(
            headless_prompt(&args(&["summarise"]), Some("text")).as_deref(),
            Some("summarise\n\nInput:\ntext")
        );
        assert_eq!(
            headless_prompt(&args(&[]), Some("text")).as_deref(),
            Some("Process this input\n\nInput:\ntext")
        );
        assert_eq!(headless_prompt(&args(&[]), Some("")), None);
    }

    #[test]
    fn the_plan_approval_prompt_shows_the_calls_it_approves() {
        let step = |id: &str, calls: Vec<harness::docs::PlannedCall>| harness::docs::PlanStep {
            id: id.into(),
            title: format!("title of {id}"),
            detail: String::new(),
            kind: StepKind::Changing,
            role: "tester".into(),
            tools: vec!["run_command".into()],
            depends_on: Vec::new(),
            status: StepStatus::Pending,
            approved_calls: calls,
        };
        let report = Report {
            plan_version: 3,
            found: String::new(),
            proposal: String::new(),
            findings: Vec::new(),
            steps: vec![
                step(
                    "s1",
                    vec![harness::docs::PlannedCall {
                        tool: "run_command".into(),
                        arguments: serde_json::json!({"command": "python3", "args": ["-m", "unittest"]}),
                        uses: 2,
                    }],
                ),
                step("s2", Vec::new()),
            ],
            will_change: Vec::new(),
            will_not_do: Vec::new(),
            open_risks: Vec::new(),
            problems: Vec::new(),
        };
        let text = render_plan_approval(Some(&report), 3, "Approve?");
        assert!(
            text.contains(
                "approving the plan also approves: run_command {\"args\":[\"-m\",\"unittest\"],\"command\":\"python3\"} (x2)"
            ),
            "{text}"
        );
        assert_eq!(text.matches("also approves").count(), 1, "{text}");
    }

    #[test]
    fn tool_approval_lines_never_approve_by_accident() {
        assert_eq!(parse_tool_approval("y"), Some(true));
        assert_eq!(parse_tool_approval(" Yes \n"), Some(true));
        assert_eq!(parse_tool_approval("n"), Some(false));
        assert_eq!(parse_tool_approval("deny"), Some(false));
        for line in ["", "  ", "ok", "sure", "1", "yy"] {
            assert_eq!(parse_tool_approval(line), None, "{line:?}");
        }
    }

    #[test]
    fn a_sub_agents_approval_prompt_names_who_asks_and_the_action_class() {
        let origin = kernel::conversation::ApprovalOrigin {
            agent_id: "a".into(),
            step_id: "s4".into(),
            role: "verifier".into(),
        };
        let prompt = render_tool_approval(
            Some(&origin.label()),
            "run_command",
            r#"{"command":"pytest"}"#,
            Some("execute"),
            "user",
            None,
        );
        assert!(
            prompt.starts_with(
                "? The verifier sub-agent on step s4 wants to run run_command (execute) "
            ),
            "{prompt}"
        );
        assert!(prompt.contains("pytest"), "{prompt}");
        let direct = render_tool_approval(None, "delete_file", "{}", None, "user", None);
        assert!(
            direct.starts_with("? The agent wants to run delete_file {}"),
            "{direct}"
        );
    }

    #[test]
    fn a_rule_approvable_call_offers_a_session_rule() {
        let offer = SessionRuleOffer {
            kind: "command_prefix".into(),
            suggested: vec!["git".into(), "status".into()],
        };
        let prompt = render_tool_approval(
            None,
            "run_command",
            r#"{"command":"git","args":["status"]}"#,
            Some("exec"),
            "user",
            Some(&offer),
        );
        assert!(
            prompt.contains("[y]es once   [s]ession rule   [n]o"),
            "{prompt}"
        );
        assert_eq!(
            parse_tool_approval_choice("s"),
            Some(ApprovalChoice::Session)
        );
        assert_eq!(parse_tool_approval_choice("y"), Some(ApprovalChoice::Once));
        assert_eq!(parse_tool_approval_choice("n"), Some(ApprovalChoice::Deny));
        assert_eq!(parse_tool_approval_choice("maybe"), None);
        // Enter takes the suggestion; typed text is split into tokens.
        assert_eq!(
            session_rule_request(&offer, "").command_prefix,
            Some(vec!["git".to_string(), "status".to_string()])
        );
        assert_eq!(
            session_rule_request(&offer, "  git  ").command_prefix,
            Some(vec!["git".to_string()])
        );
        let path = SessionRuleOffer {
            kind: "path_prefix".into(),
            suggested: vec!["src/a.rs".into()],
        };
        assert_eq!(
            session_rule_request(&path, "src").path_prefix.as_deref(),
            Some("src")
        );
        let exact = SessionRuleOffer {
            kind: "exact_arguments".into(),
            suggested: vec![],
        };
        assert_eq!(
            session_rule_request(&exact, "ignored"),
            SessionRuleRequest::default()
        );
    }

    #[test]
    fn progress_lines_show_refusals() {
        let allowed = TurnItem::ToolCallCompleted {
            call_id: "c".into(),
            name: "read_file".into(),
            decision: "allowed".into(),
            reason: None,
            duration_ms: 1,
            result_preview: String::new(),
            arguments_digest: String::new(),
            result_digest: String::new(),
            error: None,
        };
        assert_eq!(render_item(&allowed).unwrap(), "  ✓ read_file");
        // Admitted by the gate but refused by the sandbox: not a tick.
        let failed = TurnItem::ToolCallCompleted {
            call_id: "c".into(),
            name: "run_command".into(),
            decision: "allowed".into(),
            reason: None,
            duration_ms: 1,
            result_preview: String::new(),
            arguments_digest: String::new(),
            result_digest: String::new(),
            error: Some("sandbox denied: network".into()),
        };
        assert_eq!(
            render_item(&failed).unwrap(),
            "  ✗ run_command failed: sandbox denied: network"
        );
        let denied = TurnItem::ToolCallCompleted {
            call_id: "c".into(),
            name: "delete_file".into(),
            decision: "denied".into(),
            reason: Some("approval required".into()),
            duration_ms: 1,
            result_preview: String::new(),
            arguments_digest: String::new(),
            result_digest: String::new(),
            error: None,
        };
        assert_eq!(
            render_item(&denied).unwrap(),
            "  ✗ delete_file denied: approval required"
        );
        assert!(render_item(&TurnItem::AgentMessageDelta { delta: "x".into() }).is_none());
    }

    #[test]
    fn progress_lines_show_the_verifier_and_waiting() {
        assert_eq!(
            render_item(&TurnItem::VerifierStarted {
                agent_id: "a".into(),
                round: 0,
            })
            .unwrap(),
            "  ↳ independent verifier started"
        );
        assert_eq!(
            render_item(&TurnItem::Verified {
                verdict: "partially_verified".into(),
                checks: serde_json::json!([{}, {}]),
            })
            .unwrap(),
            "  ↳ verification: partially_verified (2 check(s))"
        );
        assert_eq!(
            render_item(&TurnItem::RepairStarted {
                round: 1,
                failing: serde_json::json!([{}]),
            })
            .unwrap(),
            "  ↳ repair round 1: 1 failing check(s) sent back"
        );
        let waiting = render_item(&TurnItem::Waiting {
            reason: "rate limit".into(),
            until: "2026-01-01T00:00:00Z".into(),
        })
        .unwrap();
        assert!(
            waiting.contains("s for the rate limit (until 2026-01-01T00:00:00Z)"),
            "{waiting}"
        );
    }

    #[test]
    fn exit_codes_follow_the_stop_reason() {
        let report = |stop_reason, verification: Option<&str>| TurnReport {
            outcome: LocalOutcome {
                stop_reason,
                content: "text".into(),
                usage: Default::default(),
                receipt_id: None,
            },
            verification: verification.map(str::to_string),
            report: None,
            error: None,
            undecided: false,
        };
        assert_eq!(report(StopReason::Completed, None).exit_code(), 0);
        assert_eq!(
            report(StopReason::Completed, Some("completed")).exit_code(),
            0
        );
        assert_eq!(
            report(StopReason::Completed, Some("completed_with_failures")).exit_code(),
            1
        );
        assert_eq!(
            report(StopReason::AwaitingApproval, None).exit_code(),
            EXIT_APPROVAL_NEEDED
        );
        assert_eq!(
            report(StopReason::Rejected, Some("rejected")).exit_code(),
            1
        );
        // The verifier found a failing check the repair rounds did not fix.
        assert_eq!(report(StopReason::Completed, Some("failed")).exit_code(), 1);
        assert_eq!(report(StopReason::Failed, None).exit_code(), 1);
        assert!(report(StopReason::AwaitingApproval, None)
            .headless_text()
            .contains("Nothing was changed"));
    }
}
