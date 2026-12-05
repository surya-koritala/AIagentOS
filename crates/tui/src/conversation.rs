//! The conversation view: one thread driven through the conversation
//! protocol (`thread_*` / `turn_*` and server requests).
//!
//! Like [`crate::app`], this is a render-free state machine. Turn events are
//! folded in with [`ConversationView::apply`], keys with
//! [`ConversationView::on_key`], and [`ConversationView::lines`] is the text
//! the terminal shows. The binary performs the returned
//! [`ConversationAction`]s over the SDK.

use std::collections::VecDeque;

use starlings_sdk::{
    CheckpointId, CheckpointSummary, RewindAction, RewindReport, RewindScope, ServerRequest,
    ServerRequestAnswer, ServerRequestBody, StopReason, ThreadSkill, TurnEvent, TurnItem, TurnMode,
};

use crate::app::Key;

/// Entries kept in the transcript; older ones scroll away.
pub const MAX_ENTRIES: usize = 400;
/// Bytes of streamed text kept for the message in progress.
pub const MAX_STREAMING_BYTES: usize = 16 * 1024;
/// Bytes of one typed line.
pub const MAX_INPUT_BYTES: usize = 4 * 1024;

/// I/O the event loop performs for the conversation view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConversationAction {
    /// Start a turn (the thread is started on the agent first).
    StartTurn {
        thread_id: String,
        turn_id: String,
        input: String,
        mode: TurnMode,
        /// Run the turn in dry-run mode (`/dry-run`).
        dry_run: bool,
    },
    /// An operator command on the thread (a slash command); the result is
    /// reported as [`ConversationUpdate::CommandOutput`].
    Command {
        thread_id: String,
        command: ThreadCommand,
    },
    /// Queue a message for the running turn.
    Steer {
        thread_id: String,
        turn_id: String,
        text: String,
    },
    /// Stop the running or waiting turn.
    Interrupt { thread_id: String, turn_id: String },
    /// Answer the pending server request.
    Answer {
        thread_id: String,
        request_id: String,
        answer: ServerRequestAnswer,
    },
    /// Leave the view. A running turn keeps running on the server.
    Close,
}

/// What the event loop reports back.
#[derive(Debug, Clone, PartialEq)]
pub enum ConversationUpdate {
    /// An item or server request of a turn.
    Event {
        thread_id: String,
        turn_id: String,
        event: Box<TurnEvent>,
    },
    /// The turn's stream failed (refused, or the connection was lost).
    StreamFailed {
        thread_id: String,
        turn_id: String,
        error: String,
    },
    /// A steer, interrupt or answer was refused or failed.
    ControlFailed { thread_id: String, error: String },
    /// A steering message was not taken (no direct turn is running).
    SteerNotTaken { thread_id: String },
    /// The text a [`ConversationAction::Command`] produced.
    CommandOutput {
        thread_id: String,
        lines: Vec<String>,
    },
}

/// An operator command typed as a slash command in the conversation view.
/// Each is one wire operation, authorized by the kernel against the
/// thread's owner; none is a tool the model can call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreadCommand {
    /// `/checkpoints`
    Checkpoints,
    /// `/rewind [ID] [--files|--conversation|--both] [--force]`
    Rewind {
        to: Option<CheckpointId>,
        scope: RewindScope,
        force: bool,
    },
    /// `/undo [--force]`
    Undo { force: bool },
    /// `/skills`
    Skills,
    /// `/skill enable|disable NAME [SCOPE]`
    SetSkill {
        name: String,
        scope: Option<String>,
        enabled: bool,
    },
}

/// Text of `/help` in the conversation view.
pub const COMMAND_HELP: &[&str] = &[
    "/checkpoints                 list this thread's file checkpoints",
    "/rewind [ID] [--files|--conversation|--both] [--force]",
    "                             restore files and/or fork the conversation to before step ID",
    "/undo [--force]              undo the last changing step (files)",
    "/dry-run [on|off]            judge changing tool calls instead of running them",
    "/skills                      list the skills that apply to this thread",
    "/skill enable|disable NAME [SCOPE]",
];

/// What a typed `/` line means: a command for the server, a local switch,
/// or a usage message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlashLine {
    /// Send this command.
    Command(ThreadCommand),
    /// `/dry-run`: `None` toggles.
    DryRun(Option<bool>),
    /// `/help`
    Help,
    /// Not understood; the text says how to type it.
    Usage(String),
}

/// Parse a line that starts with `/`.
pub fn parse_slash(line: &str) -> SlashLine {
    let mut words = line.split_whitespace();
    let command = words.next().unwrap_or("");
    let rest: Vec<&str> = words.collect();
    match (command, rest.as_slice()) {
        ("/help", _) => SlashLine::Help,
        ("/checkpoints", []) => SlashLine::Command(ThreadCommand::Checkpoints),
        ("/skills", []) => SlashLine::Command(ThreadCommand::Skills),
        ("/undo", []) => SlashLine::Command(ThreadCommand::Undo { force: false }),
        ("/undo", ["--force"]) => SlashLine::Command(ThreadCommand::Undo { force: true }),
        ("/dry-run", []) => SlashLine::DryRun(None),
        ("/dry-run", ["on"]) => SlashLine::DryRun(Some(true)),
        ("/dry-run", ["off"]) => SlashLine::DryRun(Some(false)),
        ("/skill", [action @ ("enable" | "disable"), name, scope @ ..]) if scope.len() <= 1 => {
            SlashLine::Command(ThreadCommand::SetSkill {
                name: (*name).to_string(),
                scope: scope.first().map(|scope| (*scope).to_string()),
                enabled: *action == "enable",
            })
        }
        ("/rewind", options) => {
            let (mut to, mut scope, mut force) = (None, RewindScope::Both, false);
            for option in options {
                match *option {
                    "--files" => scope = RewindScope::FilesOnly,
                    "--conversation" => scope = RewindScope::ConversationOnly,
                    "--both" => scope = RewindScope::Both,
                    "--force" => force = true,
                    id if to.is_none() && id.parse::<u64>().is_ok() => {
                        to = id.parse().ok().map(CheckpointId)
                    }
                    _ => {
                        return SlashLine::Usage(
                            "use: /rewind [ID] [--files|--conversation|--both] [--force]".into(),
                        )
                    }
                }
            }
            SlashLine::Command(ThreadCommand::Rewind { to, scope, force })
        }
        ("/checkpoints" | "/skills", _) => SlashLine::Usage(format!("use: {command}")),
        ("/undo", _) => SlashLine::Usage("use: /undo [--force]".into()),
        ("/dry-run", _) => SlashLine::Usage("use: /dry-run [on|off]".into()),
        ("/skill", _) => SlashLine::Usage("use: /skill enable|disable NAME [SCOPE]".into()),
        _ => SlashLine::Usage(format!("unknown command {command}; /help lists them")),
    }
}

/// The checkpoint list as transcript lines.
pub fn render_checkpoints(checkpoints: &[CheckpointSummary]) -> Vec<String> {
    if checkpoints.is_empty() {
        return vec!["no checkpoints in this thread".into()];
    }
    checkpoints
        .iter()
        .map(|checkpoint| {
            format!(
                "#{} {} {}{}",
                checkpoint.id,
                checkpoint.tool,
                checkpoint.paths.join(", "),
                if checkpoint.restorable {
                    String::new()
                } else {
                    format!(
                        " (not fully restorable: {})",
                        checkpoint.note.as_deref().unwrap_or("unknown")
                    )
                }
            )
        })
        .collect()
}

/// A rewind report as transcript lines.
pub fn render_rewind(report: &RewindReport) -> Vec<String> {
    let mut lines = vec![format!(
        "{} to before checkpoint #{} ({} step(s))",
        if report.applied {
            "rewound"
        } else {
            "would rewind"
        },
        report.to,
        report.undone.len()
    )];
    for file in &report.files {
        let action = match file.action {
            RewindAction::Restored => "restored",
            RewindAction::Removed => "removed",
            RewindAction::DirectoryCreated => "directory created",
            RewindAction::DirectoryRemoved => "directory removed",
            RewindAction::Unchanged => "unchanged",
            RewindAction::Conflict => "conflict, left alone (--force overwrites)",
            RewindAction::NotRestorable => "not restorable",
            RewindAction::Failed => "failed",
        };
        lines.push(format!("  {} — {action}", file.path));
    }
    if let Some(fork) = &report.conversation {
        lines.push(format!(
            "  conversation continues from a fork with {} message(s)",
            fork.messages_kept
        ));
    }
    lines
}

/// The skills of a thread as transcript lines.
pub fn render_skills(skills: &[ThreadSkill]) -> Vec<String> {
    if skills.is_empty() {
        return vec!["no skills apply to this thread".into()];
    }
    skills
        .iter()
        .map(|skill| {
            format!(
                "{} {} [{}] {}{} — {}",
                skill.name,
                skill.version,
                skill.scope,
                if skill.enabled { "enabled" } else { "disabled" },
                if skill.enabled && !skill.visible {
                    " (shadowed)"
                } else {
                    ""
                },
                skill.description
            )
        })
        .collect()
}

/// How a tool call stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolStatus {
    /// Started, no result yet.
    Running,
    /// Ran.
    Done,
    /// Refused, denied or failed.
    Refused,
}

/// One line-group of the transcript.
#[derive(Debug, Clone, PartialEq)]
pub enum Entry {
    /// What the user typed (a turn's input or a steering message).
    User(String),
    /// A complete agent message.
    Agent(String),
    /// A tool call.
    Tool {
        call_id: String,
        name: String,
        arguments: String,
        read_only: Option<bool>,
        status: ToolStatus,
        detail: String,
    },
    /// A server request and, once resolved, how.
    Request {
        request: Box<ServerRequest>,
        resolution: Option<String>,
    },
    /// The orchestrator's report: what was found and what is proposed.
    Report(Vec<String>),
    /// A sub-agent of an orchestrated run.
    Subagent {
        step_id: String,
        role: String,
        read_only: bool,
        status: Option<String>,
        summary: String,
    },
    /// Progress and notices.
    Note(String),
}

/// The state of one conversation.
#[derive(Debug, Clone, PartialEq)]
pub struct ConversationView {
    /// The thread, which is the agent's id.
    pub thread_id: String,
    /// The agent's name.
    pub title: String,
    /// Mode of the next turn.
    pub mode: TurnMode,
    /// The transcript, oldest first.
    pub entries: VecDeque<Entry>,
    /// Text of the agent message being streamed.
    pub streaming: String,
    /// The turn in progress.
    pub turn_id: Option<String>,
    /// Mode of the turn in progress.
    pub turn_mode: TurnMode,
    /// The request waiting for this user.
    pub pending: Option<ServerRequest>,
    /// The typed line.
    pub input: String,
    /// One-line status.
    pub status: String,
    /// Run the next turns in dry-run mode (`/dry-run`).
    pub dry_run: bool,
    /// An answer was sent and its resolution has not arrived yet.
    answering: bool,
    /// Typing feedback for "request changes" on a plan.
    typing_changes: bool,
    /// Sequence-free dedupe of replayed events is not needed: the SDK
    /// delivers each sequence number once.
    interrupted: bool,
}

fn push_bounded(target: &mut String, addition: &str, maximum: usize) {
    let mut remaining = maximum.saturating_sub(target.len());
    for character in addition.chars() {
        let size = character.len_utf8();
        if size > remaining {
            break;
        }
        target.push(character);
        remaining -= size;
    }
}

fn mode_name(mode: TurnMode) -> &'static str {
    match mode {
        TurnMode::Direct => "direct",
        TurnMode::Orchestrate => "orchestrate",
        TurnMode::Auto => "auto",
    }
}

fn stop_name(reason: StopReason) -> &'static str {
    match reason {
        StopReason::Completed => "completed",
        StopReason::Interrupted => "interrupted",
        StopReason::Failed => "failed",
        StopReason::AwaitingApproval => "awaiting approval",
        StopReason::Rejected => "rejected",
    }
}

fn report_lines(report: &serde_json::Value) -> Vec<String> {
    let text = |key: &str| {
        report
            .get(key)
            .and_then(|value| value.as_str())
            .unwrap_or("")
    };
    let mut lines = vec![format!(
        "Report (plan version {})",
        report
            .get("plan_version")
            .and_then(|value| value.as_u64())
            .unwrap_or_default()
    )];
    if !text("found").is_empty() {
        lines.push(format!("  found: {}", text("found")));
    }
    if !text("proposal").is_empty() {
        lines.push(format!("  proposal: {}", text("proposal")));
    }
    for step in report
        .get("steps")
        .and_then(|value| value.as_array())
        .into_iter()
        .flatten()
    {
        let field = |key: &str| step.get(key).and_then(|value| value.as_str()).unwrap_or("");
        let kind = if field("kind") == "changing" {
            "CHANGES STATE"
        } else {
            "read-only"
        };
        lines.push(format!(
            "  [{kind}, {}] {} — {}",
            field("status"),
            field("id"),
            field("title")
        ));
    }
    for (key, label) in [
        ("will_change", "will change"),
        ("open_risks", "risk"),
        ("problems", "problem"),
    ] {
        for item in report
            .get(key)
            .and_then(|value| value.as_array())
            .into_iter()
            .flatten()
            .filter_map(|value| value.as_str())
        {
            lines.push(format!("  {label}: {item}"));
        }
    }
    lines
}

impl ConversationView {
    /// A view of the thread on `agent_id`.
    pub fn new(agent_id: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            thread_id: agent_id.into(),
            title: title.into(),
            mode: TurnMode::Direct,
            entries: VecDeque::new(),
            streaming: String::new(),
            turn_id: None,
            turn_mode: TurnMode::Direct,
            pending: None,
            input: String::new(),
            status: "type a message · Tab mode · /help commands · Esc back".into(),
            dry_run: false,
            answering: false,
            typing_changes: false,
            interrupted: false,
        }
    }

    /// A turn is running or waiting for an answer.
    pub fn in_turn(&self) -> bool {
        self.turn_id.is_some()
    }

    fn push(&mut self, entry: Entry) {
        self.entries.push_back(entry);
        while self.entries.len() > MAX_ENTRIES {
            self.entries.pop_front();
        }
    }

    fn note(&mut self, text: impl Into<String>) {
        self.push(Entry::Note(text.into()));
    }

    fn flush_streaming(&mut self) {
        if !self.streaming.is_empty() {
            let text = std::mem::take(&mut self.streaming);
            self.push(Entry::Agent(text));
        }
    }

    fn end_turn(&mut self) {
        self.turn_id = None;
        self.pending = None;
        self.answering = false;
        self.typing_changes = false;
        self.interrupted = false;
    }

    /// Fold in what the event loop reports.
    pub fn apply_update(&mut self, update: ConversationUpdate) {
        match update {
            ConversationUpdate::Event {
                thread_id,
                turn_id,
                event,
            } => {
                if thread_id == self.thread_id && self.turn_id.as_deref() == Some(turn_id.as_str())
                {
                    self.apply(*event);
                }
            }
            ConversationUpdate::StreamFailed {
                thread_id,
                turn_id,
                error,
            } => {
                if thread_id == self.thread_id && self.turn_id.as_deref() == Some(turn_id.as_str())
                {
                    self.flush_streaming();
                    self.note(format!("✗ the turn's stream ended: {error}"));
                    self.status = "the turn may still be running on the server".into();
                    self.end_turn();
                }
            }
            ConversationUpdate::ControlFailed { thread_id, error } => {
                if thread_id == self.thread_id {
                    // A refused answer leaves the request pending.
                    self.answering = false;
                    self.status = format!("refused: {error}");
                }
            }
            ConversationUpdate::CommandOutput { thread_id, lines } => {
                if thread_id == self.thread_id {
                    for line in lines {
                        self.note(line);
                    }
                    self.status = "done".into();
                }
            }
            ConversationUpdate::SteerNotTaken { thread_id } => {
                if thread_id == self.thread_id {
                    self.status =
                        "the turn did not take the message (it is not a running direct turn)"
                            .into();
                }
            }
        }
    }

    /// Fold in one item or server request of the current turn.
    pub fn apply(&mut self, event: TurnEvent) {
        let item = match event {
            TurnEvent::Request(request) => {
                self.flush_streaming();
                self.status = match &request.body {
                    ServerRequestBody::UserQuestion { .. } => {
                        "answer the question · Enter send · Esc interrupt".into()
                    }
                    ServerRequestBody::ToolApproval {
                        session_rule: Some(offer),
                        origin: None,
                        ..
                    } => format!(
                        "y allow once · s allow for the session ({}) · n deny · Esc interrupt",
                        session_rule_label(offer)
                    ),
                    ServerRequestBody::ToolApproval { .. } => {
                        "y allow this one call · n deny · Esc interrupt".into()
                    }
                    ServerRequestBody::PlanApproval { .. } => {
                        "a approve · c request changes · r reject · Esc interrupt".into()
                    }
                };
                self.input.clear();
                self.typing_changes = false;
                self.answering = false;
                self.pending = Some(request.clone());
                self.push(Entry::Request {
                    request: Box::new(request),
                    resolution: None,
                });
                return;
            }
            TurnEvent::Item(item) => item,
        };
        match item {
            TurnItem::TurnStarted { mode } => {
                self.turn_mode = mode;
                self.status = format!("{} turn running · Enter steer · Esc interrupt", mode_name(mode));
            }
            TurnItem::AgentMessageDelta { delta } => {
                push_bounded(&mut self.streaming, &delta, MAX_STREAMING_BYTES);
            }
            TurnItem::AgentMessage { content } => {
                self.streaming.clear();
                self.push(Entry::Agent(content));
            }
            TurnItem::Reasoning { text } => self.note(format!("reasoning: {text}")),
            TurnItem::ToolCallStarted {
                call_id,
                name,
                arguments,
                read_only,
            } => {
                self.flush_streaming();
                let known = self.entries.iter().any(
                    |entry| matches!(entry, Entry::Tool { call_id: id, .. } if *id == call_id),
                );
                if !known {
                    self.push(Entry::Tool {
                        call_id,
                        name,
                        arguments,
                        read_only,
                        status: ToolStatus::Running,
                        detail: String::new(),
                    });
                }
            }
            TurnItem::ToolCallCompleted {
                call_id,
                decision,
                reason,
                duration_ms,
                result_preview,
                error,
                ..
            } => {
                for entry in self.entries.iter_mut().rev() {
                    if let Entry::Tool {
                        call_id: id,
                        status,
                        detail,
                        ..
                    } = entry
                    {
                        if *id == call_id {
                            if let (true, Some(error)) = (decision == "allowed", &error) {
                                *status = ToolStatus::Refused;
                                *detail = format!("failed: {error}");
                            } else if decision == "allowed" {
                                *status = ToolStatus::Done;
                                *detail = format!("{duration_ms} ms · {result_preview}");
                            } else {
                                *status = ToolStatus::Refused;
                                *detail = match reason {
                                    Some(reason) => format!("{decision}: {reason}"),
                                    None => decision,
                                };
                            }
                            break;
                        }
                    }
                }
            }
            TurnItem::ContextPressure {
                active_tokens,
                budget_tokens,
                evicted_messages,
                ..
            } => self.note(format!(
                "context pressure: {active_tokens}/{budget_tokens} tokens, {evicted_messages} message(s) paged out"
            )),
            TurnItem::ContextCompacted {
                outcome,
                messages,
                untrusted,
                fallback_reason,
                ..
            } => self.note(compaction_note(&outcome, messages, untrusted, fallback_reason.as_deref())),
            TurnItem::SteeringApplied { message } => {
                self.note(format!("steering applied: {message}"))
            }
            TurnItem::ServerRequest { request } => self.apply(TurnEvent::Request(request)),
            TurnItem::ServerRequestResolved {
                request_id,
                resolution,
            } => {
                for entry in self.entries.iter_mut().rev() {
                    if let Entry::Request {
                        request,
                        resolution: slot,
                    } = entry
                    {
                        if request.request_id == request_id {
                            *slot = Some(resolution.clone());
                            break;
                        }
                    }
                }
                if self
                    .pending
                    .as_ref()
                    .is_some_and(|pending| pending.request_id == request_id)
                {
                    self.pending = None;
                    self.answering = false;
                    self.typing_changes = false;
                    self.input.clear();
                    self.status = format!("request {resolution} · turn running · Esc interrupt");
                }
            }
            TurnItem::ModeChosen { mode, reason } => self.note(format!("mode: {mode} — {reason}")),
            TurnItem::PhaseChanged { to, .. } => self.note(format!("phase: {to}")),
            TurnItem::BriefUpdated { file, version, .. }
            | TurnItem::FileUpdated { file, version, .. } => {
                self.note(format!("{file} updated (version {version})"))
            }
            TurnItem::PlanUpdated { version, .. } => {
                self.note(format!("plan updated (version {version})"))
            }
            TurnItem::SubagentStarted {
                step_id,
                role,
                read_only,
                ..
            } => self.push(Entry::Subagent {
                step_id,
                role,
                read_only,
                status: None,
                summary: String::new(),
            }),
            TurnItem::SubagentFinished {
                step_id,
                status,
                summary,
                ..
            } => {
                for entry in self.entries.iter_mut().rev() {
                    if let Entry::Subagent {
                        step_id: id,
                        status: slot,
                        summary: text,
                        ..
                    } = entry
                    {
                        if *id == step_id && slot.is_none() {
                            *slot = Some(status);
                            *text = summary;
                            break;
                        }
                    }
                }
            }
            TurnItem::ToolDenied { tool, reason, .. } => {
                self.note(format!("✗ {tool} refused by the kernel: {reason}"))
            }
            TurnItem::Report { report } => self.push(Entry::Report(report_lines(&report))),
            TurnItem::PlanApproved {
                plan_version,
                automatic,
            } => self.note(format!(
                "plan version {plan_version} approved{}",
                if automatic { " by configuration" } else { "" }
            )),
            TurnItem::Waiting { reason, until } => {
                self.note(starlings_sdk::describe_wait_now(&reason, &until))
            }
            TurnItem::VerifierStarted { round, .. } => self.note(if round == 0 {
                "independent verifier started".to_string()
            } else {
                format!("independent verifier started (after repair round {round})")
            }),
            TurnItem::Verified { verdict, checks } => self.note(format!(
                "verification: {verdict} ({} check(s))",
                checks.as_array().map_or(0, Vec::len)
            )),
            TurnItem::RepairStarted { round, failing } => self.note(format!(
                "repair round {round}: {} failing check(s) sent back",
                failing.as_array().map_or(0, Vec::len)
            )),
            TurnItem::Verification { result, .. } => self.note(format!("result: {result}")),
            TurnItem::Error { message, .. } => self.note(format!("✗ {message}")),
            TurnItem::TurnCompleted {
                stop_reason,
                usage,
                receipt_id,
                ..
            } => {
                self.flush_streaming();
                self.note(format!(
                    "turn {} · {} tool call(s) · {} tokens{}",
                    stop_name(stop_reason),
                    usage.tool_calls,
                    usage.total_tokens,
                    receipt_id
                        .map(|id| format!(" · receipt {id}"))
                        .unwrap_or_default()
                ));
                self.status = match stop_reason {
                    StopReason::AwaitingApproval => {
                        "the plan waits · Enter on an empty line shows it again".into()
                    }
                    _ => "type a message · Tab mode · Esc back".into(),
                };
                self.end_turn();
            }
        }
    }

    fn start(&mut self, input: String) -> Option<ConversationAction> {
        let turn_id = format!("tui-{}", uuid::Uuid::new_v4());
        if !input.is_empty() {
            self.push(Entry::User(input.clone()));
        }
        self.turn_id = Some(turn_id.clone());
        self.turn_mode = self.mode;
        self.streaming.clear();
        self.status = "starting the turn…".into();
        Some(ConversationAction::StartTurn {
            thread_id: self.thread_id.clone(),
            turn_id,
            input,
            mode: self.mode,
            dry_run: self.dry_run,
        })
    }

    fn slash(&mut self, line: &str) -> Option<ConversationAction> {
        match parse_slash(line) {
            SlashLine::Command(command) => {
                self.status = "sent…".into();
                Some(ConversationAction::Command {
                    thread_id: self.thread_id.clone(),
                    command,
                })
            }
            SlashLine::DryRun(setting) => {
                self.dry_run = setting.unwrap_or(!self.dry_run);
                self.status = if self.dry_run {
                    "dry run on: changing tool calls are judged, not executed".into()
                } else {
                    "dry run off".into()
                };
                None
            }
            SlashLine::Help => {
                for line in COMMAND_HELP {
                    self.note((*line).to_string());
                }
                None
            }
            SlashLine::Usage(usage) => {
                self.status = usage;
                None
            }
        }
    }

    fn answer(&mut self, answer: ServerRequestAnswer) -> Option<ConversationAction> {
        let request_id = self.pending.as_ref()?.request_id.clone();
        // One answer per request: further keys are ignored until the server
        // resolves or refuses it.
        self.answering = true;
        self.input.clear();
        self.status = "answer sent…".into();
        Some(ConversationAction::Answer {
            thread_id: self.thread_id.clone(),
            request_id,
            answer,
        })
    }

    fn interrupt(&mut self) -> Option<ConversationAction> {
        let turn_id = self.turn_id.clone()?;
        self.interrupted = true;
        self.status = "interrupting…".into();
        Some(ConversationAction::Interrupt {
            thread_id: self.thread_id.clone(),
            turn_id,
        })
    }

    fn edit(&mut self, key: Key) -> bool {
        match key {
            Key::Char(character) => {
                if self.input.len() + character.len_utf8() <= MAX_INPUT_BYTES {
                    self.input.push(character);
                }
                true
            }
            Key::Backspace => {
                self.input.pop();
                true
            }
            _ => false,
        }
    }

    /// Handle a key. `Some` is I/O for the event loop.
    pub fn on_key(&mut self, key: Key) -> Option<ConversationAction> {
        if self.answering {
            // Only an interrupt is possible while an answer is in flight.
            return match key {
                Key::Esc => self.interrupt(),
                _ => None,
            };
        }
        let Some(pending) = self.pending.clone() else {
            return self.on_key_no_request(key);
        };
        if key == Key::Esc && !self.typing_changes {
            return self.interrupt();
        }
        match &pending.body {
            ServerRequestBody::UserQuestion { choices, .. } => {
                if self.edit(key) {
                    return None;
                }
                if key != Key::Enter {
                    return None;
                }
                let typed = self.input.trim().to_string();
                if typed.is_empty() {
                    return None;
                }
                // A number that names an offered choice selects it.
                let text = typed
                    .parse::<usize>()
                    .ok()
                    .and_then(|number| number.checked_sub(1))
                    .and_then(|index| choices.get(index).cloned())
                    .unwrap_or(typed);
                self.answer(ServerRequestAnswer::Answer { text })
            }
            ServerRequestBody::ToolApproval {
                session_rule,
                origin,
                ..
            } => match key {
                Key::Char('y') => self.answer(ServerRequestAnswer::Approve),
                // The rule takes the server's suggestion; the CLI lets the
                // user type a narrower or wider prefix.
                Key::Char('s') if origin.is_none() => match session_rule.clone() {
                    Some(offer) => self.answer(ServerRequestAnswer::ApproveSession {
                        rule: suggested_rule(&offer),
                        approved_by: String::new(),
                    }),
                    None => None,
                },
                Key::Char('n') => self.answer(ServerRequestAnswer::Deny { reason: None }),
                _ => None,
            },
            ServerRequestBody::PlanApproval { .. } => {
                if self.typing_changes {
                    if key == Key::Esc {
                        self.typing_changes = false;
                        self.input.clear();
                        self.status =
                            "a approve · c request changes · r reject · Esc interrupt".into();
                        return None;
                    }
                    if self.edit(key) || key != Key::Enter {
                        return None;
                    }
                    let feedback = self.input.trim().to_string();
                    if feedback.is_empty() {
                        self.status = "say what should change, then Enter".into();
                        return None;
                    }
                    self.typing_changes = false;
                    return self.answer(ServerRequestAnswer::RequestChanges { feedback });
                }
                match key {
                    Key::Char('a') => self.answer(ServerRequestAnswer::Approve),
                    Key::Char('r') => self.answer(ServerRequestAnswer::Reject),
                    Key::Char('c') => {
                        self.typing_changes = true;
                        self.input.clear();
                        self.status = "what should change? Enter send · Esc back".into();
                        None
                    }
                    _ => None,
                }
            }
        }
    }

    fn on_key_no_request(&mut self, key: Key) -> Option<ConversationAction> {
        if self.edit(key) {
            return None;
        }
        match key {
            Key::Esc if self.in_turn() => self.interrupt(),
            Key::Esc => Some(ConversationAction::Close),
            Key::Tab if !self.in_turn() => {
                self.mode = match self.mode {
                    TurnMode::Direct => TurnMode::Auto,
                    TurnMode::Auto => TurnMode::Orchestrate,
                    TurnMode::Orchestrate => TurnMode::Direct,
                };
                self.status = format!("mode: {}", mode_name(self.mode));
                None
            }
            Key::Enter => {
                let text = self.input.trim().to_string();
                if let Some(turn_id) = self.turn_id.clone() {
                    if text.is_empty() {
                        return None;
                    }
                    if self.turn_mode != TurnMode::Direct {
                        self.status =
                            "an orchestrated turn takes feedback at its plan approval".into();
                        return None;
                    }
                    self.input.clear();
                    self.push(Entry::User(format!("(steer) {text}")));
                    return Some(ConversationAction::Steer {
                        thread_id: self.thread_id.clone(),
                        turn_id,
                        text,
                    });
                }
                // An empty line continues an orchestrated run (a plan left
                // waiting is shown again); a direct turn needs input.
                if text.is_empty() && self.mode == TurnMode::Direct {
                    return None;
                }
                self.input.clear();
                if text.starts_with('/') {
                    return self.slash(&text);
                }
                self.start(text)
            }
            _ => None,
        }
    }

    /// The prompt shown before the typed line.
    pub fn prompt(&self) -> String {
        if self.answering {
            return "…".into();
        }
        match self.pending.as_ref().map(|pending| &pending.body) {
            Some(ServerRequestBody::UserQuestion { .. }) => "answer> ".into(),
            Some(ServerRequestBody::ToolApproval { .. }) => "allow? [y/n] ".into(),
            Some(ServerRequestBody::PlanApproval { .. }) if self.typing_changes => {
                "changes> ".into()
            }
            Some(ServerRequestBody::PlanApproval { .. }) => "plan? [a/c/r] ".into(),
            None if self.in_turn() => "steer> ".into(),
            None if self.dry_run => format!("{} dry-run> ", mode_name(self.mode)),
            None => format!("{}> ", mode_name(self.mode)),
        }
    }

    /// The transcript as text lines, oldest first.
    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for entry in &self.entries {
            match entry {
                Entry::User(text) => lines.push(format!("you: {text}")),
                Entry::Agent(text) => {
                    for (index, line) in text.lines().enumerate() {
                        lines.push(if index == 0 {
                            format!("agent: {line}")
                        } else {
                            format!("       {line}")
                        });
                    }
                }
                Entry::Tool {
                    name,
                    arguments,
                    read_only,
                    status,
                    detail,
                    ..
                } => {
                    let mark = match status {
                        ToolStatus::Running => "…",
                        ToolStatus::Done => "✓",
                        ToolStatus::Refused => "✗",
                    };
                    let kind = match read_only {
                        Some(true) => " (read-only)",
                        Some(false) => " (changes state)",
                        None => "",
                    };
                    lines.push(format!("  {mark} {name}{kind} {arguments}"));
                    if !detail.is_empty() {
                        lines.push(format!("      {detail}"));
                    }
                }
                Entry::Request {
                    request,
                    resolution,
                } => {
                    match &request.body {
                        ServerRequestBody::UserQuestion { question, choices } => {
                            lines.push(format!("? {question}"));
                            for (index, choice) in choices.iter().enumerate() {
                                lines.push(format!("    {}) {choice}", index + 1));
                            }
                        }
                        ServerRequestBody::ToolApproval {
                            tool,
                            arguments_summary,
                            policy,
                            origin,
                            ..
                        } => lines.push(format!(
                            "? approve {tool} {arguments_summary}{} ({policy} approval, runs once)",
                            origin
                                .as_ref()
                                .map(|origin| format!(" for {}", origin.label()))
                                .unwrap_or_default()
                        )),
                        ServerRequestBody::PlanApproval {
                            plan_version,
                            prompt,
                            ..
                        } => lines.push(format!(
                            "? plan version {plan_version} needs approval — {prompt}"
                        )),
                    }
                    lines.push(match resolution {
                        Some(resolution) => format!("    → {resolution}"),
                        None => "    → waiting for you".into(),
                    });
                }
                Entry::Report(report) => lines.extend(report.iter().cloned()),
                Entry::Subagent {
                    step_id,
                    role,
                    read_only,
                    status,
                    summary,
                } => lines.push(format!(
                    "  ↳ {role} on step {step_id} ({}): {}{}",
                    if *read_only {
                        "read-only"
                    } else {
                        "may change state"
                    },
                    status.as_deref().unwrap_or("running"),
                    if summary.is_empty() {
                        String::new()
                    } else {
                        format!(" — {summary}")
                    }
                )),
                Entry::Note(text) => lines.push(format!("  · {text}")),
            }
        }
        if !self.streaming.is_empty() {
            for (index, line) in self.streaming.lines().enumerate() {
                lines.push(if index == 0 {
                    format!("agent: {line}")
                } else {
                    format!("       {line}")
                });
            }
        }
        lines
    }
}

/// A session rule offer in a few words: the suggested prefix or "exact
/// arguments".
fn session_rule_label(offer: &starlings_sdk::SessionRuleOffer) -> String {
    match offer.kind.as_str() {
        "command_prefix" => format!("commands starting `{}`", offer.suggested.join(" ")),
        "path_prefix" => format!("paths under `{}`", offer.suggested.join("")),
        _ => "these exact arguments".into(),
    }
}

/// The rule the server suggested.
fn suggested_rule(offer: &starlings_sdk::SessionRuleOffer) -> starlings_sdk::SessionRuleRequest {
    let mut rule = starlings_sdk::SessionRuleRequest::default();
    match offer.kind.as_str() {
        "command_prefix" => rule.command_prefix = Some(offer.suggested.clone()),
        "path_prefix" => rule.path_prefix = offer.suggested.first().cloned(),
        _ => {}
    }
    rule
}

/// One line for a `context_compacted` item.
pub fn compaction_note(
    outcome: &str,
    messages: usize,
    untrusted: bool,
    fallback_reason: Option<&str>,
) -> String {
    match outcome {
        "summarized" => format!(
            "context compacted: {messages} older message(s) summarised{}",
            if untrusted { " (marked untrusted)" } else { "" }
        ),
        _ => format!(
            "context compacted without a summary ({}); {messages} message(s) are in the spill",
            fallback_reason.unwrap_or("no reason given")
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use starlings_sdk::{TimeoutPolicy, TurnUsage};

    fn view() -> ConversationView {
        ConversationView::new("agent-1", "worker")
    }

    fn type_line(view: &mut ConversationView, text: &str) -> Option<ConversationAction> {
        for character in text.chars() {
            assert_eq!(view.on_key(Key::Char(character)), None);
        }
        view.on_key(Key::Enter)
    }

    fn started(view: &mut ConversationView, text: &str) -> String {
        match type_line(view, text) {
            Some(ConversationAction::StartTurn { turn_id, .. }) => {
                view.apply(TurnEvent::Item(TurnItem::TurnStarted { mode: view.mode }));
                turn_id
            }
            other => panic!("expected a turn to start, got {other:?}"),
        }
    }

    fn request(id: &str, body: ServerRequestBody) -> ServerRequest {
        ServerRequest {
            request_id: id.into(),
            thread_id: "agent-1".into(),
            turn_id: "t".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            timeout_ms: 1000,
            on_timeout: TimeoutPolicy::Deny,
            body,
        }
    }

    fn tool_approval(id: &str) -> ServerRequest {
        request(
            id,
            ServerRequestBody::ToolApproval {
                call_id: "c9".into(),
                tool: "delete_file".into(),
                arguments_summary: "{\"path\":\"a.txt\"}".into(),
                arguments_digest: "sha256:1".into(),
                action: None,
                policy: "user".into(),
                origin: None,
                session_rule: None,
            },
        )
    }

    fn plan_approval(id: &str) -> ServerRequest {
        request(
            id,
            ServerRequestBody::PlanApproval {
                report: serde_json::json!({}),
                plan_version: 2,
                digest: "sha256:2".into(),
                prompt: "Do you need any changes?".into(),
            },
        )
    }

    fn completed(reason: StopReason) -> TurnEvent {
        TurnEvent::Item(TurnItem::TurnCompleted {
            stop_reason: reason,
            content: "done".into(),
            usage: TurnUsage {
                total_tokens: 30,
                tool_calls: 1,
                ..TurnUsage::default()
            },
            receipt_id: Some("rcpt-1".into()),
        })
    }

    #[test]
    fn a_typed_line_starts_a_turn_in_the_selected_mode() {
        let mut view = view();
        assert_eq!(
            view.on_key(Key::Enter),
            None,
            "an empty direct turn is not sent"
        );
        assert_eq!(view.on_key(Key::Tab), None);
        assert_eq!(view.mode, TurnMode::Auto);
        assert_eq!(view.on_key(Key::Tab), None);
        assert_eq!(view.mode, TurnMode::Orchestrate);
        let action = type_line(&mut view, "add a note").unwrap();
        let ConversationAction::StartTurn {
            thread_id,
            input,
            mode,
            ..
        } = action
        else {
            panic!("expected a turn");
        };
        assert_eq!(thread_id, "agent-1");
        assert_eq!(input, "add a note");
        assert_eq!(mode, TurnMode::Orchestrate);
        assert!(view.in_turn());
        assert_eq!(view.lines(), ["you: add a note"]);
        // The mode cannot change under a running turn.
        assert_eq!(view.on_key(Key::Tab), None);
        assert_eq!(view.mode, TurnMode::Orchestrate);
    }

    #[test]
    fn tool_calls_render_with_their_status() {
        let mut view = view();
        started(&mut view, "look");
        view.apply(TurnEvent::Item(TurnItem::AgentMessageDelta {
            delta: "let me ".into(),
        }));
        view.apply(TurnEvent::Item(TurnItem::AgentMessageDelta {
            delta: "look".into(),
        }));
        assert_eq!(view.lines().last().unwrap(), "agent: let me look");
        let start = TurnItem::ToolCallStarted {
            call_id: "c1".into(),
            name: "list_directory".into(),
            arguments: "{\"path\":\".\"}".into(),
            read_only: Some(true),
        };
        view.apply(TurnEvent::Item(start.clone()));
        // A replayed start (after an approval pause) is not shown twice.
        view.apply(TurnEvent::Item(start));
        let lines = view.lines();
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.contains("list_directory"))
                .count(),
            1
        );
        assert!(lines.contains(&"  … list_directory (read-only) {\"path\":\".\"}".to_string()));
        view.apply(TurnEvent::Item(TurnItem::ToolCallCompleted {
            call_id: "c1".into(),
            name: "list_directory".into(),
            decision: "allowed".into(),
            reason: None,
            duration_ms: 12,
            result_preview: "a.txt".into(),
            arguments_digest: "x".into(),
            result_digest: "y".into(),
            error: None,
        }));
        let lines = view.lines();
        assert!(lines.contains(&"  ✓ list_directory (read-only) {\"path\":\".\"}".to_string()));
        assert!(lines.contains(&"      12 ms · a.txt".to_string()));

        view.apply(TurnEvent::Item(TurnItem::ToolCallStarted {
            call_id: "c2".into(),
            name: "delete_file".into(),
            arguments: "{}".into(),
            read_only: Some(false),
        }));
        view.apply(TurnEvent::Item(TurnItem::ToolCallCompleted {
            call_id: "c2".into(),
            name: "delete_file".into(),
            decision: "denied".into(),
            reason: Some("approval required".into()),
            duration_ms: 0,
            result_preview: String::new(),
            arguments_digest: "x".into(),
            result_digest: "y".into(),
            error: None,
        }));
        let lines = view.lines();
        assert!(lines.contains(&"  ✗ delete_file (changes state) {}".to_string()));
        assert!(lines.contains(&"      denied: approval required".to_string()));

        // Admitted by the gate, refused by the sandbox: not a tick.
        view.apply(TurnEvent::Item(TurnItem::ToolCallStarted {
            call_id: "c3".into(),
            name: "run_command".into(),
            arguments: "{}".into(),
            read_only: Some(false),
        }));
        view.apply(TurnEvent::Item(TurnItem::ToolCallCompleted {
            call_id: "c3".into(),
            name: "run_command".into(),
            decision: "allowed".into(),
            reason: None,
            duration_ms: 3,
            result_preview: String::new(),
            arguments_digest: "x".into(),
            result_digest: "y".into(),
            error: Some("network access denied".into()),
        }));
        let lines = view.lines();
        assert!(lines.contains(&"  ✗ run_command (changes state) {}".to_string()));
        assert!(lines.contains(&"      failed: network access denied".to_string()));

        view.apply(completed(StopReason::Completed));
        assert!(!view.in_turn());
        assert!(view
            .lines()
            .last()
            .unwrap()
            .contains("turn completed · 1 tool call(s) · 30 tokens · receipt rcpt-1"));
    }

    #[test]
    fn a_question_is_answered_by_number_or_text_and_only_once() {
        let mut view = view();
        started(&mut view, "format");
        view.apply(TurnEvent::Request(request(
            "req-1",
            ServerRequestBody::UserQuestion {
                question: "Tabs or spaces?".into(),
                choices: vec!["tabs".into(), "spaces".into()],
            },
        )));
        assert_eq!(view.prompt(), "answer> ");
        let lines = view.lines();
        assert!(lines.contains(&"? Tabs or spaces?".to_string()));
        assert!(lines.contains(&"    2) spaces".to_string()));
        assert!(lines.contains(&"    → waiting for you".to_string()));
        assert_eq!(view.on_key(Key::Enter), None, "an empty answer is not sent");
        let action = type_line(&mut view, "2").unwrap();
        assert_eq!(
            action,
            ConversationAction::Answer {
                thread_id: "agent-1".into(),
                request_id: "req-1".into(),
                answer: ServerRequestAnswer::Answer {
                    text: "spaces".into()
                },
            }
        );
        // Until the server resolves it, nothing else is sent for it.
        assert_eq!(type_line(&mut view, "tabs"), None);
        view.apply(TurnEvent::Item(TurnItem::ServerRequestResolved {
            request_id: "req-1".into(),
            resolution: "answered".into(),
        }));
        assert!(view.pending.is_none());
        assert!(view.lines().contains(&"    → answered".to_string()));
        assert_eq!(view.prompt(), "steer> ");
    }

    #[test]
    fn a_tool_approval_takes_exactly_y_or_n() {
        let mut view = view();
        started(&mut view, "clean up");
        view.apply(TurnEvent::Request(tool_approval("req-2")));
        assert!(view
            .lines()
            .iter()
            .any(|line| line.contains("approve delete_file") && line.contains("runs once")));
        // Enter, other letters and typed text approve nothing.
        for key in [Key::Enter, Key::Char('a'), Key::Char('Y'), Key::Char(' ')] {
            assert_eq!(view.on_key(key), None, "{key:?}");
        }
        assert_eq!(
            view.on_key(Key::Char('y')),
            Some(ConversationAction::Answer {
                thread_id: "agent-1".into(),
                request_id: "req-2".into(),
                answer: ServerRequestAnswer::Approve,
            })
        );
        assert_eq!(view.on_key(Key::Char('y')), None, "one answer per request");
        // A refusal leaves the request answerable.
        view.apply_update(ConversationUpdate::ControlFailed {
            thread_id: "agent-1".into(),
            error: "only the user who started the turn may answer it".into(),
        });
        assert!(view.status.contains("refused"));
        assert_eq!(
            view.on_key(Key::Char('n')),
            Some(ConversationAction::Answer {
                thread_id: "agent-1".into(),
                request_id: "req-2".into(),
                answer: ServerRequestAnswer::Deny { reason: None },
            })
        );
    }

    #[test]
    fn s_approves_a_call_for_the_session_only_when_offered() {
        let mut view = view();
        started(&mut view, "status");
        view.apply(TurnEvent::Request(tool_approval("req-1")));
        assert_eq!(view.on_key(Key::Char('s')), None, "no offer, no rule");
        let mut offered = tool_approval("req-2");
        if let ServerRequestBody::ToolApproval { session_rule, .. } = &mut offered.body {
            *session_rule = Some(starlings_sdk::SessionRuleOffer {
                kind: "command_prefix".into(),
                suggested: vec!["git".into(), "status".into()],
            });
        }
        let mut view = self::view();
        started(&mut view, "status");
        view.apply(TurnEvent::Request(offered));
        assert!(
            view.status.contains("s allow for the session"),
            "{}",
            view.status
        );
        assert_eq!(
            view.on_key(Key::Char('s')),
            Some(ConversationAction::Answer {
                thread_id: "agent-1".into(),
                request_id: "req-2".into(),
                answer: ServerRequestAnswer::ApproveSession {
                    rule: starlings_sdk::SessionRuleRequest {
                        command_prefix: Some(vec!["git".into(), "status".into()]),
                        ..Default::default()
                    },
                    approved_by: String::new(),
                },
            })
        );
    }

    #[test]
    fn a_plan_is_approved_changed_or_rejected() {
        let mut view = view();
        view.mode = TurnMode::Orchestrate;
        started(&mut view, "add a note");
        view.apply(TurnEvent::Item(TurnItem::Report {
            report: serde_json::json!({
                "plan_version": 2, "found": "nothing yet", "proposal": "write notes.txt",
                "steps": [
                    {"id": "s1", "title": "look", "kind": "read_only", "status": "done"},
                    {"id": "s2", "title": "write", "kind": "changing", "status": "pending"},
                ],
                "will_change": ["notes.txt"], "open_risks": [], "problems": [],
            }),
        }));
        view.apply(TurnEvent::Request(plan_approval("req-3")));
        let lines = view.lines();
        assert!(lines.contains(&"Report (plan version 2)".to_string()));
        assert!(lines.contains(&"  [CHANGES STATE, pending] s2 — write".to_string()));
        assert!(lines.contains(&"  will change: notes.txt".to_string()));
        assert_eq!(view.prompt(), "plan? [a/c/r] ");
        // "y" is not an approval of a plan.
        assert_eq!(view.on_key(Key::Char('y')), None);
        assert_eq!(view.on_key(Key::Enter), None);

        assert_eq!(view.on_key(Key::Char('c')), None);
        assert_eq!(view.prompt(), "changes> ");
        assert_eq!(view.on_key(Key::Enter), None, "empty feedback is not sent");
        // Esc leaves the feedback line without interrupting the turn.
        assert_eq!(view.on_key(Key::Esc), None);
        assert_eq!(view.prompt(), "plan? [a/c/r] ");
        assert_eq!(view.on_key(Key::Char('c')), None);
        assert_eq!(
            type_line(&mut view, "also add the date"),
            Some(ConversationAction::Answer {
                thread_id: "agent-1".into(),
                request_id: "req-3".into(),
                answer: ServerRequestAnswer::RequestChanges {
                    feedback: "also add the date".into()
                },
            })
        );
        view.apply(TurnEvent::Item(TurnItem::ServerRequestResolved {
            request_id: "req-3".into(),
            resolution: "changes_requested".into(),
        }));
        view.apply(TurnEvent::Request(plan_approval("req-4")));
        assert_eq!(
            view.on_key(Key::Char('a')),
            Some(ConversationAction::Answer {
                thread_id: "agent-1".into(),
                request_id: "req-4".into(),
                answer: ServerRequestAnswer::Approve,
            })
        );
        view.apply(TurnEvent::Item(TurnItem::ServerRequestResolved {
            request_id: "req-4".into(),
            resolution: "approved".into(),
        }));
        view.apply(TurnEvent::Item(TurnItem::SubagentStarted {
            step_id: "s2".into(),
            role: "writer".into(),
            agent_id: "child".into(),
            read_only: false,
        }));
        assert!(view
            .lines()
            .contains(&"  ↳ writer on step s2 (may change state): running".to_string()));
        view.apply(TurnEvent::Item(TurnItem::SubagentFinished {
            step_id: "s2".into(),
            role: "writer".into(),
            status: "done".into(),
            summary: "wrote it".into(),
            tool_calls: 1,
            tokens: 20,
        }));
        assert!(view
            .lines()
            .contains(&"  ↳ writer on step s2 (may change state): done — wrote it".to_string()));

        // Reject on a fresh request.
        view.apply(TurnEvent::Request(plan_approval("req-5")));
        assert_eq!(
            view.on_key(Key::Char('r')),
            Some(ConversationAction::Answer {
                thread_id: "agent-1".into(),
                request_id: "req-5".into(),
                answer: ServerRequestAnswer::Reject,
            })
        );
    }

    #[test]
    fn steering_and_interrupt_target_the_running_turn() {
        let mut view = view();
        let turn_id = started(&mut view, "look around");
        assert_eq!(view.prompt(), "steer> ");
        assert_eq!(
            type_line(&mut view, "look at the tests"),
            Some(ConversationAction::Steer {
                thread_id: "agent-1".into(),
                turn_id: turn_id.clone(),
                text: "look at the tests".into(),
            })
        );
        assert!(view
            .lines()
            .contains(&"you: (steer) look at the tests".to_string()));
        view.apply(TurnEvent::Item(TurnItem::SteeringApplied {
            message: "look at the tests".into(),
        }));
        assert!(view
            .lines()
            .contains(&"  · steering applied: look at the tests".to_string()));
        assert_eq!(
            view.on_key(Key::Esc),
            Some(ConversationAction::Interrupt {
                thread_id: "agent-1".into(),
                turn_id,
            })
        );
        view.apply(completed(StopReason::Interrupted));
        assert!(!view.in_turn());
        // With no turn, Esc leaves the view.
        assert_eq!(view.on_key(Key::Esc), Some(ConversationAction::Close));
    }

    #[test]
    fn an_orchestrated_turn_is_not_steered_and_an_empty_line_resumes_it() {
        let mut view = view();
        view.mode = TurnMode::Orchestrate;
        started(&mut view, "add a note");
        assert_eq!(type_line(&mut view, "hurry"), None);
        assert!(view.status.contains("plan approval"));
        view.apply(completed(StopReason::AwaitingApproval));
        view.input.clear();
        let action = view.on_key(Key::Enter).unwrap();
        assert!(matches!(
            action,
            ConversationAction::StartTurn { ref input, mode: TurnMode::Orchestrate, .. } if input.is_empty()
        ));
    }

    #[test]
    fn events_of_another_turn_or_thread_are_ignored_and_state_is_bounded() {
        let mut view = view();
        let turn_id = started(&mut view, "go");
        view.apply_update(ConversationUpdate::Event {
            thread_id: "agent-1".into(),
            turn_id: "stale".into(),
            event: Box::new(TurnEvent::Item(TurnItem::AgentMessage {
                content: "stale".into(),
            })),
        });
        view.apply_update(ConversationUpdate::Event {
            thread_id: "agent-2".into(),
            turn_id: turn_id.clone(),
            event: Box::new(TurnEvent::Item(TurnItem::AgentMessage {
                content: "other".into(),
            })),
        });
        assert_eq!(view.lines(), ["you: go"]);
        for index in 0..(MAX_ENTRIES + 50) {
            view.apply(TurnEvent::Item(TurnItem::PhaseChanged {
                from: "a".into(),
                to: format!("p{index}"),
            }));
        }
        assert_eq!(view.entries.len(), MAX_ENTRIES);
        view.apply(TurnEvent::Item(TurnItem::AgentMessageDelta {
            delta: "é".repeat(MAX_STREAMING_BYTES),
        }));
        assert!(view.streaming.len() <= MAX_STREAMING_BYTES);
        view.apply_update(ConversationUpdate::StreamFailed {
            thread_id: "agent-1".into(),
            turn_id,
            error: "connection reset".into(),
        });
        assert!(!view.in_turn());
        assert!(view
            .lines()
            .iter()
            .any(|line| line.contains("connection reset")));
    }

    #[test]
    fn slash_lines_parse_into_commands_or_usage() {
        assert_eq!(
            parse_slash("/rewind 4 --files --force"),
            SlashLine::Command(ThreadCommand::Rewind {
                to: Some(CheckpointId(4)),
                scope: RewindScope::FilesOnly,
                force: true,
            })
        );
        assert_eq!(
            parse_slash("/rewind"),
            SlashLine::Command(ThreadCommand::Rewind {
                to: None,
                scope: RewindScope::Both,
                force: false,
            })
        );
        assert_eq!(
            parse_slash("/skill disable notes global"),
            SlashLine::Command(ThreadCommand::SetSkill {
                name: "notes".into(),
                scope: Some("global".into()),
                enabled: false,
            })
        );
        assert_eq!(parse_slash("/dry-run on"), SlashLine::DryRun(Some(true)));
        assert_eq!(parse_slash("/help"), SlashLine::Help);
        for line in [
            "/rewind x",
            "/undo now",
            "/skill on x",
            "/nope",
            "/checkpoints 1",
        ] {
            assert!(matches!(parse_slash(line), SlashLine::Usage(_)), "{line}");
        }
    }
}
