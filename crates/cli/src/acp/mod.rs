//! `starlings acp`: an Agent Client Protocol agent on standard input and
//! output, so an editor that speaks ACP can drive Starlings.
//!
//! The agent is a thin translation layer. A session is a conversation
//! thread on the in-process [`ConversationHub`](harness_server::ConversationHub); `session/prompt` is a turn;
//! the turn's items become `session/update` notifications; a tool call that
//! needs approval becomes a `session/request_permission` request and the
//! client's answer becomes the turn's `tool_approval` answer. Nothing here
//! runs a tool or decides what may run: every call still goes through the
//! kernel's syscall gate, and a permission the client grants is the same
//! exact, single-use approval any other surface gives.
//!
//! All ACP wire types live in [`schema`](crate::acp::schema), which names the specification
//! version it targets. The agent has been exercised only against the
//! in-process client in `crates/cli/tests/acp.rs`; it has not been validated
//! against a real ACP client.

pub mod schema;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use harness::render::render_report;
use harness::state::Report;
use harness_server::{ConversationHub, LocalEvent};
use kernel::conversation::{
    ClientCapabilities, ServerRequest, ServerRequestAnswer, ServerRequestBody, StopReason,
    TurnItem, TurnMode,
};
use kernel::{AgentConfig, AgentId, AgentKernelImpl, Priority};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

use schema::{
    error_code, method, AgentCapabilities, CancelParams, ContentBlock, Incoming, InitializeParams,
    InitializeResult, LoadSessionParams, NewSessionParams, NewSessionResult, Outgoing,
    PermissionOption, PermissionOptionKind, PermissionOutcome, PermissionToolCall, PlanEntry,
    PromptCapabilities, PromptParams, PromptResult, RequestPermissionParams,
    RequestPermissionResult, RpcError, SessionNotification, SessionUpdate, ToolCallContent,
    ToolCallStatus, ToolKind, OPTION_ALLOW, OPTION_REJECT, PROTOCOL_VERSION,
};

/// Longest line accepted from the client.
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Settings of the ACP agent.
#[derive(Debug, Clone)]
pub struct AcpConfig {
    /// Provider of the agents created by `session/new`.
    pub provider: String,
    /// Permission profile of those agents.
    pub profile: String,
    /// Run prompts through the orchestrator (`auto` mode: triage decides
    /// whether to plan) instead of straight to the agent loop.
    pub orchestrate: bool,
}

struct Session {
    thread: AgentId,
    /// The running prompt's turn id.
    turn: Option<String>,
    /// `/dry-run`: run the following prompts in dry-run mode.
    dry_run: bool,
}

/// The slash commands a prompt may be, as offered in
/// `available_commands_update`. They are operator commands on the session's
/// thread, served by the conversation hub; none is a tool the model can call.
pub const COMMANDS: &[(&str, &str, Option<&str>)] = &[
    ("checkpoints", "List this session's file checkpoints", None),
    (
        "rewind",
        "Restore files and/or fork the conversation to before a checkpoint (default: the latest turn)",
        Some("[ID] [--files|--conversation|--both] [--force]"),
    ),
    ("undo", "Undo the last changing step (files)", Some("[--force]")),
    (
        "dry-run",
        "Judge changing tool calls instead of running them, for the following prompts",
        Some("[on|off]"),
    ),
    ("skills", "List the skills that apply to this session", None),
    (
        "skill",
        "Enable or disable a skill",
        Some("enable|disable NAME [SCOPE]"),
    ),
];

fn available_commands() -> SessionUpdate {
    SessionUpdate::AvailableCommandsUpdate {
        available_commands: COMMANDS
            .iter()
            .map(|(name, description, hint)| schema::AvailableCommand {
                name: (*name).into(),
                description: (*description).into(),
                input: hint.map(|hint| schema::AvailableCommandInput { hint: hint.into() }),
            })
            .collect(),
    }
}

/// The skills of a thread as text.
fn render_skills(skills: &[kernel::conversation::ThreadSkill]) -> String {
    if skills.is_empty() {
        return "No skills apply to this session.\n".into();
    }
    skills
        .iter()
        .map(|skill| {
            format!(
                "{} {} [{}] {}{} — {}\n",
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

type Pending = oneshot::Sender<Result<Value, RpcError>>;

struct Shared {
    hub: ConversationHub,
    kernel: Arc<AgentKernelImpl>,
    config: AcpConfig,
    out: mpsc::UnboundedSender<Outgoing>,
    pending: Mutex<HashMap<u64, Pending>>,
    next_id: AtomicU64,
    sessions: Mutex<HashMap<String, Session>>,
    initialized: AtomicBool,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn invalid_params(message: impl Into<String>) -> RpcError {
    RpcError::new(error_code::INVALID_PARAMS, message)
}

fn internal(message: impl std::fmt::Display) -> RpcError {
    RpcError::new(error_code::INTERNAL_ERROR, message.to_string())
}

fn params<T: serde::de::DeserializeOwned>(value: Option<Value>) -> Result<T, RpcError> {
    serde_json::from_value(value.unwrap_or(Value::Null))
        .map_err(|error| invalid_params(format!("invalid parameters: {error}")))
}

/// The ACP category of a Starlings tool.
pub fn tool_kind(name: &str) -> ToolKind {
    match name {
        "read_file" | "list_directory" | "todo_read" | "memory_query" | "check_inbox"
        | "git_status" | "git_diff" | "delegation_status" => ToolKind::Read,
        "write_file" | "edit_file" | "create_file" | "apply_patch" | "todo_write"
        | "memory_store" | "git_commit" => ToolKind::Edit,
        "delete_file" => ToolKind::Delete,
        "grep" | "glob" | "web_search" | "discover_agents" => ToolKind::Search,
        "run_command" => ToolKind::Execute,
        "web_fetch" | "browse_url" | "http_get" => ToolKind::Fetch,
        "ask_user" => ToolKind::Think,
        _ => ToolKind::Other,
    }
}

/// The text of a prompt. Images and audio are not accepted (the agent does
/// not declare those capabilities) and are named so the model knows they
/// were dropped.
pub fn prompt_text(blocks: &[ContentBlock]) -> String {
    let mut text = String::new();
    for block in blocks {
        if !text.is_empty() {
            text.push('\n');
        }
        match block {
            ContentBlock::Text { text: part } => text.push_str(part),
            ContentBlock::ResourceLink { uri, name } if name.is_empty() => text.push_str(uri),
            ContentBlock::ResourceLink { uri, name } => text.push_str(&format!("[{name}]({uri})")),
            ContentBlock::Resource { resource } => match &resource.text {
                Some(body) => text.push_str(&format!("Resource {}:\n{body}", resource.uri)),
                None => text.push_str(&format!("(binary resource {} omitted)", resource.uri)),
            },
            ContentBlock::Image { .. } => text.push_str("(an image was attached and omitted)"),
            ContentBlock::Audio { .. } => text.push_str("(audio was attached and omitted)"),
        }
    }
    text
}

fn raw_input(arguments: &str) -> Option<Value> {
    if arguments.is_empty() {
        return None;
    }
    Some(serde_json::from_str(arguments).unwrap_or_else(|_| Value::String(arguments.to_string())))
}

fn plan_entries(report: &Value) -> Vec<PlanEntry> {
    report
        .get("steps")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|step| {
            let field = |key: &str| step.get(key).and_then(Value::as_str).unwrap_or("");
            PlanEntry {
                content: format!(
                    "{}{}",
                    field("title"),
                    if field("kind") == "changing" {
                        " (changes state)"
                    } else {
                        ""
                    }
                ),
                priority: "medium",
                status: match field("status") {
                    "done" => "completed",
                    "running" => "in_progress",
                    _ => "pending",
                },
            }
        })
        .collect()
}

impl Shared {
    fn send(&self, message: Outgoing) {
        let _ = self.out.send(message);
    }

    fn update(&self, session_id: &str, update: SessionUpdate) {
        let notification = SessionNotification {
            session_id: session_id.to_string(),
            update,
        };
        if let Ok(params) = serde_json::to_value(notification) {
            self.send(Outgoing::notification(method::SESSION_UPDATE, params));
        }
    }

    fn thought(&self, session_id: &str, text: impl Into<String>) {
        let mut text = text.into();
        text.push('\n');
        self.update(
            session_id,
            SessionUpdate::AgentThoughtChunk {
                content: ContentBlock::text(text),
            },
        );
    }

    /// Send a request to the client and wait for its response.
    async fn call(&self, method: &'static str, params: Value) -> Result<Value, RpcError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (sender, receiver) = oneshot::channel();
        lock(&self.pending).insert(id, sender);
        self.send(Outgoing::request(json!(id), method, params));
        receiver
            .await
            .unwrap_or_else(|_| Err(internal("the client went away")))
    }

    fn session(&self, id: &str) -> Result<AgentId, RpcError> {
        lock(&self.sessions)
            .get(id)
            .map(|session| session.thread)
            .ok_or_else(|| invalid_params(format!("unknown session '{id}'")))
    }

    fn initialize(&self, value: Option<Value>) -> Result<Value, RpcError> {
        let request: InitializeParams = params(value)?;
        self.initialized.store(true, Ordering::SeqCst);
        // The agent speaks version 1; a client that only speaks an older
        // version gets that answer and may close the connection.
        let _ = request.protocol_version;
        serde_json::to_value(InitializeResult {
            protocol_version: PROTOCOL_VERSION,
            agent_capabilities: AgentCapabilities {
                load_session: true,
                prompt_capabilities: PromptCapabilities {
                    image: false,
                    audio: false,
                    embedded_context: true,
                },
            },
            auth_methods: Vec::new(),
        })
        .map_err(internal)
    }

    async fn new_session(&self, value: Option<Value>) -> Result<Value, RpcError> {
        let request: NewSessionParams = params(value)?;
        let cwd = std::path::PathBuf::from(&request.cwd);
        if !cwd.is_absolute() || !cwd.is_dir() {
            return Err(invalid_params(
                "cwd must be an absolute path to an existing directory",
            ));
        }
        // The kernel's secure sandbox defaults, with the client's directory
        // as the workspace: the agent's file tools are confined to it.
        let mut sandbox = self.kernel.sandbox_manager.default_agent_config();
        sandbox.workspace_dir = cwd;
        let handle = self
            .kernel
            .create_agent_full(AgentConfig {
                name: "acp-agent".into(),
                task: "editor assistant".into(),
                llm_provider: self.config.provider.clone(),
                permission_profile: self.config.profile.clone(),
                priority: Priority::default(),
                sandbox_config: Some(sandbox),
            })
            .await
            .map_err(internal)?;
        let info = self
            .hub
            .start_thread(Some(handle.id), Some("acp session".into()))
            .await
            .map_err(internal)?;
        lock(&self.sessions).insert(
            info.thread_id.clone(),
            Session {
                thread: handle.id,
                turn: None,
                dry_run: false,
            },
        );
        serde_json::to_value(NewSessionResult {
            session_id: info.thread_id,
        })
        .map_err(internal)
    }

    async fn load_session(&self, value: Option<Value>) -> Result<Value, RpcError> {
        let request: LoadSessionParams = params(value)?;
        let thread: AgentId = request
            .session_id
            .parse()
            .map_err(|_| invalid_params("the session id is not a Starlings thread id"))?;
        let info = self
            .hub
            .start_thread(Some(thread), None)
            .await
            .map_err(|error| invalid_params(format!("cannot load the session: {error}")))?;
        lock(&self.sessions)
            .entry(info.thread_id.clone())
            .or_insert(Session {
                thread,
                turn: None,
                dry_run: false,
            });
        // Replay the conversation so the client can show it.
        let history = self
            .kernel
            .context_manager
            .latest_execution_history(thread)
            .map_err(internal)?;
        for message in history.map(|(_, messages)| messages).unwrap_or_default() {
            if message.content.trim().is_empty() {
                continue;
            }
            let content = ContentBlock::text(message.content);
            match message.role.as_str() {
                "user" => self.update(&info.thread_id, SessionUpdate::UserMessageChunk { content }),
                "assistant" => self.update(
                    &info.thread_id,
                    SessionUpdate::AgentMessageChunk { content },
                ),
                _ => {}
            }
        }
        Ok(Value::Null)
    }

    async fn cancel(&self, value: Option<Value>) {
        let Ok(request) = params::<CancelParams>(value) else {
            return;
        };
        let target = lock(&self.sessions)
            .get(&request.session_id)
            .and_then(|session| Some((session.thread, session.turn.clone()?)));
        if let Some((thread, turn)) = target {
            let _ = self.hub.interrupt_turn(thread, turn).await;
        }
    }

    /// Ask the client to permit one call (or one plan) and answer the
    /// turn's request with its decision. Anything but an explicit "allow"
    /// refuses: an error, an unknown option and a cancelled prompt all deny.
    async fn request_permission(
        self: Arc<Self>,
        session_id: String,
        thread: AgentId,
        request: ServerRequest,
        report: Option<Report>,
    ) {
        let (tool_call, is_plan) = match &request.body {
            ServerRequestBody::ToolApproval {
                call_id,
                tool,
                arguments_summary,
                origin,
                ..
            } => (
                PermissionToolCall {
                    tool_call_id: call_id.clone(),
                    title: match origin {
                        Some(origin) => format!("Run {tool} for {}", origin.label()),
                        None => format!("Run {tool}"),
                    },
                    kind: tool_kind(tool),
                    status: ToolCallStatus::Pending,
                    raw_input: raw_input(arguments_summary),
                    content: Vec::new(),
                },
                false,
            ),
            ServerRequestBody::PlanApproval {
                plan_version,
                prompt,
                ..
            } => (
                PermissionToolCall {
                    tool_call_id: format!("plan-v{plan_version}"),
                    title: format!("Carry out plan version {plan_version}"),
                    kind: ToolKind::Other,
                    status: ToolCallStatus::Pending,
                    raw_input: None,
                    content: vec![ToolCallContent::Content {
                        content: ContentBlock::text(match &report {
                            Some(report) => format!("{}\n{prompt}", render_report(report)),
                            None => prompt.clone(),
                        }),
                    }],
                },
                true,
            ),
            // ACP has no question primitive, and the agent declares that it
            // answers none, so the server does not raise these.
            ServerRequestBody::UserQuestion { .. } => {
                let _ = self
                    .hub
                    .answer(
                        thread,
                        request.request_id,
                        ServerRequestAnswer::Answer {
                            text: crate::session::NO_ANSWER.into(),
                        },
                    )
                    .await;
                return;
            }
        };
        let permission = RequestPermissionParams {
            session_id,
            tool_call,
            options: vec![
                PermissionOption {
                    option_id: OPTION_ALLOW,
                    name: if is_plan {
                        "Approve the plan"
                    } else {
                        "Allow once"
                    },
                    kind: PermissionOptionKind::AllowOnce,
                },
                PermissionOption {
                    option_id: OPTION_REJECT,
                    name: if is_plan { "Reject the plan" } else { "Reject" },
                    kind: PermissionOptionKind::RejectOnce,
                },
            ],
        };
        let outcome = match serde_json::to_value(permission) {
            Ok(value) => self
                .call(method::SESSION_REQUEST_PERMISSION, value)
                .await
                .ok()
                .and_then(|value| serde_json::from_value::<RequestPermissionResult>(value).ok())
                .map(|result| result.outcome),
            Err(_) => None,
        };
        let allowed = matches!(
            &outcome,
            Some(PermissionOutcome::Selected { option_id }) if option_id == OPTION_ALLOW
        );
        let answer = match (is_plan, allowed) {
            (_, true) => ServerRequestAnswer::Approve,
            (false, false) => ServerRequestAnswer::Deny {
                reason: Some(
                    match outcome {
                        Some(PermissionOutcome::Selected { .. }) => "the user rejected the call",
                        Some(PermissionOutcome::Cancelled) => "the prompt was cancelled",
                        None => "the client did not answer the permission request",
                    }
                    .into(),
                ),
            },
            // A cancelled prompt leaves the plan waiting; its turn is being
            // interrupted and the run stays saved.
            (true, false) if outcome == Some(PermissionOutcome::Cancelled) => return,
            (true, false) => ServerRequestAnswer::Reject,
        };
        // A request that was resolved meanwhile (timeout, interrupt) refuses
        // the answer; there is nothing more to do then.
        let _ = self.hub.answer(thread, request.request_id, answer).await;
    }

    async fn prompt(self: Arc<Self>, value: Option<Value>) -> Result<Value, RpcError> {
        let request: PromptParams = params(value)?;
        let session_id = request.session_id.clone();
        let thread = self.session(&session_id)?;
        let text = prompt_text(&request.prompt);
        let mode = if self.config.orchestrate {
            TurnMode::Auto
        } else {
            TurnMode::Direct
        };
        if text.trim().is_empty() && mode == TurnMode::Direct {
            return Err(invalid_params("the prompt has no text"));
        }
        if let Some(reply) = self.command(&session_id, thread, text.trim()).await {
            self.update(
                &session_id,
                SessionUpdate::AgentMessageChunk {
                    content: ContentBlock::text(reply),
                },
            );
            return serde_json::to_value(PromptResult {
                stop_reason: schema::StopReason::EndTurn,
            })
            .map_err(internal);
        }
        let dry_run = lock(&self.sessions)
            .get(&session_id)
            .is_some_and(|session| session.dry_run);
        let client = ClientCapabilities {
            user_questions: false,
            tool_approvals: true,
            plan_approvals: true,
        };
        let mut turn = self
            .hub
            .start_local_turn_with(thread, text, mode, client, dry_run)
            .await
            .map_err(|error| RpcError::new(error_code::INVALID_REQUEST, error.to_string()))?;
        if let Some(session) = lock(&self.sessions).get_mut(&session_id) {
            session.turn = Some(turn.turn_id().to_string());
        }
        let mut streamed = false;
        let mut report: Option<Report> = None;
        let mut failure: Option<String> = None;
        while let Some(event) = turn.next().await {
            let item = match event {
                LocalEvent::Request(request) => {
                    tokio::spawn(Arc::clone(&self).request_permission(
                        session_id.clone(),
                        thread,
                        request,
                        report.clone(),
                    ));
                    continue;
                }
                LocalEvent::Item(item) => item,
            };
            match item {
                TurnItem::AgentMessageDelta { delta } => {
                    streamed = true;
                    self.update(
                        &session_id,
                        SessionUpdate::AgentMessageChunk {
                            content: ContentBlock::text(delta),
                        },
                    );
                }
                TurnItem::AgentMessage { content } => {
                    // The complete message repeats what was streamed.
                    if !streamed && !content.is_empty() {
                        self.update(
                            &session_id,
                            SessionUpdate::AgentMessageChunk {
                                content: ContentBlock::text(content),
                            },
                        );
                    }
                    streamed = false;
                }
                TurnItem::Reasoning { text } => self.thought(&session_id, text),
                TurnItem::ToolCallStarted {
                    call_id,
                    name,
                    arguments,
                    ..
                } => self.update(
                    &session_id,
                    SessionUpdate::ToolCall {
                        tool_call_id: call_id,
                        title: name.clone(),
                        kind: tool_kind(&name),
                        status: ToolCallStatus::InProgress,
                        raw_input: raw_input(&arguments),
                    },
                ),
                TurnItem::ToolCallCompleted {
                    call_id,
                    decision,
                    reason,
                    result_preview,
                    error,
                    ..
                } => {
                    let allowed = decision == "allowed" && error.is_none();
                    let text = if allowed {
                        result_preview
                    } else if let Some(error) = error {
                        format!("failed: {error}")
                    } else {
                        format!(
                            "{decision}{}",
                            reason.map(|r| format!(": {r}")).unwrap_or_default()
                        )
                    };
                    self.update(
                        &session_id,
                        SessionUpdate::ToolCallUpdate {
                            tool_call_id: call_id,
                            status: if allowed {
                                ToolCallStatus::Completed
                            } else {
                                ToolCallStatus::Failed
                            },
                            content: if text.is_empty() {
                                Vec::new()
                            } else {
                                vec![ToolCallContent::Content {
                                    content: ContentBlock::text(text),
                                }]
                            },
                        },
                    );
                }
                TurnItem::Report { report: value } => {
                    let entries = plan_entries(&value);
                    report = serde_json::from_value(value).ok();
                    if !entries.is_empty() {
                        self.update(&session_id, SessionUpdate::Plan { entries });
                    }
                }
                TurnItem::Error { message, .. } => failure = Some(message),
                TurnItem::TurnCompleted { .. } => {}
                other => {
                    if let Some(line) = crate::session::render_item(&other) {
                        self.thought(&session_id, line.trim_start().to_string());
                    }
                }
            }
        }
        if let Some(session) = lock(&self.sessions).get_mut(&session_id) {
            session.turn = None;
        }
        let stop_reason = match turn.outcome().map(|outcome| outcome.stop_reason) {
            Some(StopReason::Interrupted) => schema::StopReason::Cancelled,
            Some(StopReason::Failed) | None => {
                return Err(internal(
                    failure.unwrap_or_else(|| "the turn failed".into()),
                ))
            }
            // A plan left waiting or rejected ends the turn normally: the
            // report or the rejection was sent as the agent's message.
            Some(StopReason::Completed | StopReason::AwaitingApproval | StopReason::Rejected) => {
                schema::StopReason::EndTurn
            }
        };
        serde_json::to_value(PromptResult { stop_reason }).map_err(internal)
    }

    /// Serve a prompt that is one of [`COMMANDS`]; `None` for any other
    /// prompt, which goes to the agent.
    async fn command(&self, session_id: &str, thread: AgentId, text: &str) -> Option<String> {
        use crate::rewind::{parse, render_checkpoints, render_report, RewindCommand};
        use kernel::file_checkpoints::RewindOptions;
        let mut words = text.split_whitespace();
        let name = words.next()?.strip_prefix('/')?;
        let rest: Vec<&str> = words.collect();
        let failed = |error: kernel::conversation::ConversationError| format!("Refused: {error}\n");
        Some(match name {
            "checkpoints" | "rewind" | "undo" => match parse(text) {
                Ok(None) => return None,
                Err(usage) => format!("{usage}\n"),
                Ok(Some(RewindCommand::List)) => match self.hub.thread_checkpoints(thread).await {
                    Ok(checkpoints) => render_checkpoints(&checkpoints),
                    Err(error) => failed(error),
                },
                Ok(Some(RewindCommand::Undo { force })) => match self
                    .hub
                    .undo_thread(
                        thread,
                        RewindOptions {
                            force,
                            preview: false,
                        },
                    )
                    .await
                {
                    Ok(report) => render_report(&report),
                    Err(error) => failed(error),
                },
                Ok(Some(RewindCommand::Rewind { to, scope, force })) => match self
                    .hub
                    .rewind_thread(
                        thread,
                        to,
                        scope,
                        RewindOptions {
                            force,
                            preview: false,
                        },
                    )
                    .await
                {
                    Ok(report) => render_report(&report),
                    Err(error) => failed(error),
                },
            },
            "dry-run" => {
                let mut sessions = lock(&self.sessions);
                let session = sessions.get_mut(session_id)?;
                match rest.as_slice() {
                    [] => session.dry_run = !session.dry_run,
                    ["on"] => session.dry_run = true,
                    ["off"] => session.dry_run = false,
                    _ => return Some("Use: /dry-run [on|off]\n".into()),
                }
                if session.dry_run {
                    "Dry run on: changing tool calls are judged, not executed.\n".into()
                } else {
                    "Dry run off.\n".into()
                }
            }
            "skills" if rest.is_empty() => match self.hub.thread_skills(thread).await {
                Ok(skills) => render_skills(&skills),
                Err(error) => failed(error),
            },
            "skill" => match rest.as_slice() {
                [action @ ("enable" | "disable"), name, scope @ ..] if scope.len() <= 1 => {
                    match self
                        .hub
                        .set_thread_skill(
                            thread,
                            *name,
                            scope.first().map(|scope| (*scope).to_string()),
                            *action == "enable",
                        )
                        .await
                    {
                        Ok(skill) => render_skills(&[skill]),
                        Err(error) => failed(error),
                    }
                }
                _ => "Use: /skill enable|disable NAME [SCOPE]\n".into(),
            },
            _ => return None,
        })
    }

    async fn request(self: Arc<Self>, id: Value, name: String, value: Option<Value>) {
        if name != method::INITIALIZE && !self.initialized.load(Ordering::SeqCst) {
            self.send(Outgoing::error(
                id,
                RpcError::new(error_code::INVALID_REQUEST, "initialize first"),
            ));
            return;
        }
        let loaded = (name == method::SESSION_LOAD)
            .then(|| params::<LoadSessionParams>(value.clone()).ok())
            .flatten()
            .map(|request| request.session_id);
        let result = match name.as_str() {
            method::INITIALIZE => self.initialize(value),
            method::SESSION_NEW => self.new_session(value).await,
            method::SESSION_LOAD => self.load_session(value).await,
            method::SESSION_PROMPT => Arc::clone(&self).prompt(value).await,
            other => Err(RpcError::new(
                error_code::METHOD_NOT_FOUND,
                format!("unknown method '{other}'"),
            )),
        };
        // A new or loaded session is told its slash commands once the
        // client knows the session id.
        let announce = match (&result, name.as_str()) {
            (Ok(result), method::SESSION_NEW) => result["sessionId"].as_str().map(str::to_string),
            (Ok(_), method::SESSION_LOAD) => loaded,
            _ => None,
        };
        self.send(match result {
            Ok(result) => Outgoing::result(id, result),
            Err(error) => Outgoing::error(id, error),
        });
        if let Some(session_id) = announce {
            self.update(&session_id, available_commands());
        }
    }
}

/// Serve ACP over `reader` and `writer` until the client closes its side.
///
/// Messages are JSON-RPC 2.0, one per line. Running prompts are interrupted
/// when the client goes away.
pub async fn serve<R, W>(
    hub: ConversationHub,
    kernel: Arc<AgentKernelImpl>,
    config: AcpConfig,
    reader: R,
    mut writer: W,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (out, mut outgoing) = mpsc::unbounded_channel::<Outgoing>();
    let shared = Arc::new(Shared {
        hub,
        kernel,
        config,
        out,
        pending: Mutex::new(HashMap::new()),
        next_id: AtomicU64::new(0),
        sessions: Mutex::new(HashMap::new()),
        initialized: AtomicBool::new(false),
    });
    let write_task = tokio::spawn(async move {
        while let Some(message) = outgoing.recv().await {
            let Ok(mut line) = serde_json::to_vec(&message) else {
                continue;
            };
            line.push(b'\n');
            if writer.write_all(&line).await.is_err() || writer.flush().await.is_err() {
                break;
            }
        }
    });

    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = (&mut reader)
            .take(MAX_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .await?;
        if read == 0 {
            break;
        }
        if line.len() > MAX_LINE_BYTES {
            shared.send(Outgoing::error(
                Value::Null,
                RpcError::new(error_code::INVALID_REQUEST, "the message is too long"),
            ));
            break;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let message: Incoming = match serde_json::from_slice(&line) {
            Ok(message) => message,
            Err(error) => {
                shared.send(Outgoing::error(
                    Value::Null,
                    RpcError::new(error_code::PARSE_ERROR, error.to_string()),
                ));
                continue;
            }
        };
        match (message.id, message.method) {
            // A request. Each runs on its own task so a long prompt does not
            // stop the agent from reading cancellations and permission
            // answers.
            (Some(id), Some(name)) => {
                tokio::spawn(Arc::clone(&shared).request(id, name, message.params));
            }
            // A notification.
            (None, Some(name)) => {
                if name == method::SESSION_CANCEL {
                    shared.cancel(message.params).await;
                }
            }
            // A response to one of the agent's requests.
            (Some(id), None) => {
                let sender = id.as_u64().and_then(|id| lock(&shared.pending).remove(&id));
                if let Some(sender) = sender {
                    let _ = sender.send(match message.error {
                        Some(error) => Err(error),
                        None => Ok(message.result.unwrap_or(Value::Null)),
                    });
                }
            }
            (None, None) => shared.send(Outgoing::error(
                Value::Null,
                RpcError::new(error_code::INVALID_REQUEST, "not a JSON-RPC message"),
            )),
        }
    }

    // The client is gone: stop what it started and fail what waits on it.
    let running: Vec<(AgentId, String)> = lock(&shared.sessions)
        .values()
        .filter_map(|session| Some((session.thread, session.turn.clone()?)))
        .collect();
    for (thread, turn) in running {
        let _ = shared.hub.interrupt_turn(thread, turn).await;
    }
    lock(&shared.pending).clear();
    drop(shared);
    let _ = write_task.await;
    Ok(())
}
