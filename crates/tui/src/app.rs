//! TUI application state and input logic, kept free of rendering and async I/O
//! so it can be unit-tested directly. `main.rs` owns the terminal, the event
//! loop, and the [`KernelClient`] calls; this module owns *what the UI shows and
//! how keys mutate it*.

use starlings_sdk::{
    AgentSummary, ClusterCertificateRolloutAudit, ClusterMembershipAudit, GateStats,
    GenerationCheckpointSummary, InstalledPackage, KernelClient, LifecycleResult,
    MessageStreamEvent, NodeControlAudit, NodeLoad, OperatorAgentSnapshot, OperatorPackageSnapshot,
    OperatorServiceSnapshot, OperatorSnapshot, OperatorTunable, OperatorTunableAudit,
    ProviderSummary, SdkError,
};

/// Maximum streamed/final turn text retained by the terminal UI.
///
/// The wire and provider paths have their own bounds; this smaller projection
/// prevents a valid but large response from consuming the terminal process or
/// making every redraw expensive.
pub const MAX_MESSAGE_PREVIEW_BYTES: usize = 64 * 1024;

/// Input modes — the UI is modal (vim-ish): Normal navigates, the others edit a
/// single-line buffer until Enter (submit) or Esc (cancel).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Normal,
    /// Typing `name|task` for a new agent.
    CreateAgent,
    /// Typing a message to send to the selected agent.
    SendMessage,
    /// Waiting for a second uppercase `X` for one exact selected agent.
    ConfirmKill,
    /// Typing the exact frozen service name before stop or restart.
    ConfirmServiceControl,
    /// Typing a bounded value for one exact frozen tunable revision.
    SetTunable,
    /// Typing `target-revision|exact-name` for one frozen tunable rollback.
    ConfirmTunableRollback,
    /// Typing `name|semver-requirement` for a signed package install/upgrade.
    InstallPackage,
    /// Typing `version|exact-name` for one frozen rollback or removal.
    ConfirmPackageMutation,
    /// Typing the full frozen checkpoint id before permanent deletion.
    ConfirmCheckpointDelete,
    /// The conversation view of one agent's thread; keys go to
    /// [`crate::conversation::ConversationView`].
    Conversation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceControlKind {
    Stop,
    Restart,
}

impl ServiceControlKind {
    fn label(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingServiceControl {
    kind: ServiceControlKind,
    name: String,
    agent_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingTunableControl {
    name: String,
    value: u64,
    revision: u64,
    minimum: u64,
    maximum: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageMutationKind {
    Rollback,
    Remove,
}

impl PackageMutationKind {
    fn label(self) -> &'static str {
        match self {
            Self::Rollback => "rollback",
            Self::Remove => "remove",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingPackageMutation {
    kind: PackageMutationKind,
    name: String,
    version: String,
    digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingCheckpointDelete {
    agent_id: String,
    checkpoint_id: String,
}

/// An action the event loop should perform asynchronously (the pure key handler
/// can't do I/O itself). `None` from [`App::on_key`] means "handled, no I/O".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiAction {
    Quit,
    Refresh,
    /// I/O for the conversation view.
    Conversation(crate::conversation::ConversationAction),
    CreateAgent {
        name: String,
        task: String,
    },
    SendMessage {
        agent_id: String,
        message: String,
    },
    CancelMessageStream {
        request_id: String,
        agent_id: String,
    },
    PauseAgent {
        agent_id: String,
    },
    ResumeAgent {
        agent_id: String,
    },
    StopAgent {
        agent_id: String,
    },
    KillAgent {
        agent_id: String,
    },
    LoadGenerationCheckpoints {
        agent_id: String,
    },
    ResumeGenerationCheckpoint {
        agent_id: String,
        checkpoint_id: String,
    },
    DeleteGenerationCheckpoint {
        agent_id: String,
        checkpoint_id: String,
    },
    StartService {
        name: String,
    },
    StopService {
        name: String,
    },
    RestartService {
        name: String,
    },
    ReloadServices,
    SetOperatorTunable {
        name: String,
        value: u64,
        expected_revision: u64,
    },
    LoadOperatorTunableAudit {
        name: String,
    },
    LoadSystemAudit,
    RollbackOperatorTunable {
        name: String,
        target_revision: u64,
        expected_revision: u64,
    },
    InstallPackage {
        name: String,
        requirement: String,
    },
    RunInstalledPackage {
        name: String,
    },
    RollbackInstalledPackage {
        name: String,
        expected_version: String,
        expected_digest: String,
    },
    RemoveInstalledPackage {
        name: String,
        expected_version: String,
        expected_digest: String,
    },
}

impl UiAction {
    /// Stable, user-facing label rendered before the event loop begins an
    /// operation that may take long enough to be noticeable.
    pub fn operation_label(&self) -> &'static str {
        match self {
            Self::Quit => "quit",
            Self::Refresh => "refreshing operator data",
            Self::Conversation(_) => "conversation",
            Self::CreateAgent { .. } => "creating agent",
            Self::SendMessage { .. } => "waiting for agent turn",
            Self::CancelMessageStream { .. } => "cancelling agent turn",
            Self::PauseAgent { .. } => "pausing agent",
            Self::ResumeAgent { .. } => "resuming agent",
            Self::StopAgent { .. } => "stopping agent",
            Self::KillAgent { .. } => "force-stopping agent",
            Self::LoadGenerationCheckpoints { .. } => "loading durable checkpoints",
            Self::ResumeGenerationCheckpoint { .. } => "resuming durable checkpoint",
            Self::DeleteGenerationCheckpoint { .. } => "deleting durable checkpoint",
            Self::StartService { .. } => "starting service",
            Self::StopService { .. } => "stopping service",
            Self::RestartService { .. } => "restarting service",
            Self::ReloadServices => "reloading services",
            Self::SetOperatorTunable { .. } => "updating operator tunable",
            Self::LoadOperatorTunableAudit { .. } => "loading tunable audit",
            Self::LoadSystemAudit => "loading system audit",
            Self::RollbackOperatorTunable { .. } => "rolling back operator tunable",
            Self::InstallPackage { .. } => "installing signed package",
            Self::RunInstalledPackage { .. } => "starting installed package",
            Self::RollbackInstalledPackage { .. } => "rolling back installed package",
            Self::RemoveInstalledPackage { .. } => "removing installed package",
        }
    }
}

/// Bounded context-pressure projection retained for one active TUI stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageStreamPressure {
    pub active_tokens: u32,
    pub budget_tokens: u32,
    pub evicted_messages: usize,
    pub has_spill: bool,
}

/// Exact target and bounded progress retained for the one active TUI stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveMessageStream {
    pub request_id: String,
    pub agent_id: String,
    pub started: bool,
    pub cancellation_requested: bool,
    pub events_seen: u64,
    pub omitted_events: u64,
    pub tool_calls_started: u64,
    pub tool_calls_completed: u64,
    pub output_preview: String,
    pub preview_truncated: bool,
    pub context_pressure: Option<MessageStreamPressure>,
}

/// One background-stream update folded into the render-free TUI model.
///
/// Every variant carries the frozen request/agent pair so a delayed update from
/// an older stream cannot overwrite a newer turn.
#[derive(Debug, Clone, PartialEq)]
pub enum MessageStreamUpdate {
    Event {
        request_id: String,
        agent_id: String,
        event: MessageStreamEvent,
    },
    EventsOmitted {
        request_id: String,
        agent_id: String,
        count: u64,
    },
    Completed {
        request_id: String,
        agent_id: String,
        content: String,
        tool_calls: usize,
        tokens: u32,
    },
    Failed {
        request_id: String,
        agent_id: String,
        error: String,
    },
}

/// Freshness of the last public operator snapshot retained by the TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataFreshness {
    Loading,
    Fresh,
    Partial,
    Stale,
}

/// Connection, freshness, and in-flight state rendered independently of the
/// current footer message. Last-known-good data remains in `App` when a refresh
/// fails; this metadata prevents cached values from looking current.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorUiState {
    pub freshness: DataFreshness,
    pub last_success_at: Option<String>,
    pub missing_sections: Vec<String>,
    pub last_error: Option<String>,
    pub reconnect_generation: u64,
    pub reconnected: bool,
    pub operation: Option<String>,
}

impl Default for OperatorUiState {
    fn default() -> Self {
        Self {
            freshness: DataFreshness::Loading,
            last_success_at: None,
            missing_sections: Vec::new(),
            last_error: None,
            reconnect_generation: 0,
            reconnected: false,
            operation: None,
        }
    }
}

impl OperatorUiState {
    pub fn label(&self) -> String {
        if let Some(operation) = &self.operation {
            return format!("WORKING: {operation}");
        }
        match self.freshness {
            DataFreshness::Loading => "LOADING".into(),
            DataFreshness::Fresh if self.reconnected => {
                format!("RECONNECTED #{}", self.reconnect_generation)
            }
            DataFreshness::Fresh => "FRESH".into(),
            DataFreshness::Partial if self.reconnected => format!(
                "RECONNECTED #{} · PARTIAL: {}",
                self.reconnect_generation,
                self.missing_sections.join(", ")
            ),
            DataFreshness::Partial => format!("PARTIAL: {}", self.missing_sections.join(", ")),
            DataFreshness::Stale => "STALE — showing last known data".into(),
        }
    }
}

/// All UI state.
pub struct App {
    pub addr: String,
    pub agents: Vec<AgentSummary>,
    pub agent_details: Vec<OperatorAgentSnapshot>,
    pub gate: GateStats,
    pub node: NodeLoad,
    pub providers: Vec<ProviderSummary>,
    pub packages: Vec<OperatorPackageSnapshot>,
    pub installed_packages: Vec<InstalledPackage>,
    pub tunables: Vec<OperatorTunable>,
    pub services: Vec<OperatorServiceSnapshot>,
    pub tunable_audit: Vec<OperatorTunableAudit>,
    pub tunable_audit_name: Option<String>,
    pub node_control_audit: Vec<NodeControlAudit>,
    pub cluster_membership_audit: Vec<ClusterMembershipAudit>,
    pub cluster_certificate_rollout_audit: Vec<ClusterCertificateRolloutAudit>,
    pub system_audit_loaded: bool,
    pub node_control_audit_loaded: bool,
    pub cluster_membership_audit_loaded: bool,
    pub cluster_certificate_rollout_audit_loaded: bool,
    pub system_audit_errors: Vec<String>,
    pub snapshot_scope: String,
    pub kernel_version: String,
    pub protocol_version: u32,
    pub total_visible_agents: usize,
    pub agents_truncated: bool,
    pub selected: usize,
    pub selected_service: usize,
    pub selected_tunable: usize,
    pub selected_package: usize,
    pub checkpoints: Vec<GenerationCheckpointSummary>,
    pub checkpoint_agent_id: Option<String>,
    pub selected_checkpoint: usize,
    pub mode: Mode,
    pub input: String,
    pub status: String,
    pending_kill: Option<(String, String)>,
    pending_service_control: Option<PendingServiceControl>,
    pending_tunable_control: Option<PendingTunableControl>,
    pending_package_mutation: Option<PendingPackageMutation>,
    pending_checkpoint_delete: Option<PendingCheckpointDelete>,
    pub last_output: Option<String>,
    pub last_output_agent_id: Option<String>,
    pub last_output_truncated: bool,
    active_message_stream: Option<ActiveMessageStream>,
    /// The open conversation view, if any. It outlives leaving the view so a
    /// running turn can be returned to.
    pub conversation: Option<crate::conversation::ConversationView>,
    pub operator_state: OperatorUiState,
    pub should_quit: bool,
}

impl App {
    pub fn new(addr: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            agents: Vec::new(),
            agent_details: Vec::new(),
            gate: GateStats::default(),
            node: NodeLoad::default(),
            providers: Vec::new(),
            packages: Vec::new(),
            installed_packages: Vec::new(),
            tunables: Vec::new(),
            services: Vec::new(),
            tunable_audit: Vec::new(),
            tunable_audit_name: None,
            node_control_audit: Vec::new(),
            cluster_membership_audit: Vec::new(),
            cluster_certificate_rollout_audit: Vec::new(),
            system_audit_loaded: false,
            node_control_audit_loaded: false,
            cluster_membership_audit_loaded: false,
            cluster_certificate_rollout_audit_loaded: false,
            system_audit_errors: Vec::new(),
            snapshot_scope: "unknown".into(),
            kernel_version: "unknown".into(),
            protocol_version: 0,
            total_visible_agents: 0,
            agents_truncated: false,
            selected: 0,
            selected_service: 0,
            selected_tunable: 0,
            selected_package: 0,
            checkpoints: Vec::new(),
            checkpoint_agent_id: None,
            selected_checkpoint: 0,
            mode: Mode::Normal,
            input: String::new(),
            status: "r refresh · A system audit · t talk · c/m/p/s/X agents · C cancel turn · g checkpoints · (/) select · e resume · K delete · [/ ] service · u/d/R/L control · ,/. tunable · v/a/B · {/} package · i/P/b/D · q quit".into(),
            pending_kill: None,
            pending_service_control: None,
            pending_tunable_control: None,
            pending_package_mutation: None,
            pending_checkpoint_delete: None,
            last_output: None,
            last_output_agent_id: None,
            last_output_truncated: false,
            active_message_stream: None,
            conversation: None,
            operator_state: OperatorUiState::default(),
            should_quit: false,
        }
    }

    /// Pull fresh state from the kernel: agent list, gate counters, node load.
    pub async fn refresh(&mut self, client: &mut KernelClient) -> Result<(), SdkError> {
        let generation_before = client.reconnect_generation();
        match client.operator_snapshot().await {
            Ok(snapshot) => {
                let captured_at = snapshot.captured_at.clone();
                let mut missing_sections = Vec::new();
                if snapshot.system_metrics.is_none() {
                    missing_sections.push("global metrics".to_string());
                }
                if snapshot.services.is_none() {
                    missing_sections.push("services".to_string());
                }
                if snapshot.tunables.is_none() {
                    missing_sections.push("operator tunables".to_string());
                }
                if snapshot.agents_truncated {
                    missing_sections.push(format!(
                        "agent list truncated ({}/{})",
                        snapshot.agents.len(),
                        snapshot.total_visible_agents
                    ));
                }
                self.apply_operator_snapshot(snapshot);
                match client.list_installed_packages().await {
                    Ok(packages) => {
                        self.installed_packages = packages;
                        if self.selected_package >= self.installed_packages.len() {
                            self.selected_package = self.installed_packages.len().saturating_sub(1);
                        }
                    }
                    Err(_) => missing_sections.push("installed packages".to_string()),
                }
                let reconnect_generation = client.reconnect_generation();
                self.operator_state = OperatorUiState {
                    freshness: if missing_sections.is_empty() {
                        DataFreshness::Fresh
                    } else {
                        DataFreshness::Partial
                    },
                    last_success_at: Some(captured_at),
                    missing_sections,
                    last_error: None,
                    reconnect_generation,
                    reconnected: reconnect_generation > generation_before,
                    operation: self.operator_state.operation.take(),
                };
                Ok(())
            }
            Err(error) => {
                self.operator_state.freshness = DataFreshness::Stale;
                self.operator_state.missing_sections.clear();
                self.operator_state.last_error = Some(error.to_string());
                self.operator_state.reconnected = false;
                Err(error)
            }
        }
    }

    pub fn begin_operation(&mut self, label: impl Into<String>) {
        self.operator_state.operation = Some(label.into());
    }

    pub fn finish_operation(&mut self) {
        self.operator_state.operation = self.active_message_stream.as_ref().map(|stream| {
            if stream.cancellation_requested {
                "cancelling agent turn".to_string()
            } else {
                "streaming agent turn".to_string()
            }
        });
    }

    /// Freeze one generated request id and selected agent before background I/O
    /// starts. A second stream is refused rather than queued behind the first.
    pub fn start_message_stream(
        &mut self,
        request_id: String,
        agent_id: String,
    ) -> Result<(), &'static str> {
        if self.active_message_stream.is_some() {
            self.status = "one agent turn is already active; press C to cancel it".into();
            return Err("one agent turn is already active");
        }
        if request_id.is_empty() || agent_id.is_empty() {
            self.status = "stream request and agent identifiers must be non-empty".into();
            return Err("stream identifiers must be non-empty");
        }
        self.last_output_agent_id = Some(agent_id.clone());
        self.active_message_stream = Some(ActiveMessageStream {
            request_id,
            agent_id,
            started: false,
            cancellation_requested: false,
            events_seen: 0,
            omitted_events: 0,
            tool_calls_started: 0,
            tool_calls_completed: 0,
            output_preview: String::new(),
            preview_truncated: false,
            context_pressure: None,
        });
        self.last_output = None;
        self.last_output_truncated = false;
        self.operator_state.operation = Some("streaming agent turn".into());
        self.status = "connecting message stream · C queues exact cancellation".into();
        Ok(())
    }

    pub fn active_message_stream(&self) -> Option<&ActiveMessageStream> {
        self.active_message_stream.as_ref()
    }

    pub fn has_active_message_stream(&self) -> bool {
        self.active_message_stream.is_some()
    }

    fn active_stream_matches(&self, request_id: &str, agent_id: &str) -> bool {
        self.active_message_stream
            .as_ref()
            .is_some_and(|stream| stream.request_id == request_id && stream.agent_id == agent_id)
    }

    fn request_message_stream_cancellation(&mut self) -> Option<UiAction> {
        let Some(stream) = self.active_message_stream.as_mut() else {
            self.status = "no active agent turn to cancel".into();
            return None;
        };
        if stream.cancellation_requested {
            self.status = if stream.started {
                "exact stream cancellation already requested".into()
            } else {
                "exact stream cancellation is queued until the stream starts".into()
            };
            return None;
        }
        stream.cancellation_requested = true;
        self.operator_state.operation = Some("cancelling agent turn".into());
        if !stream.started {
            self.status = "cancellation queued until the exact stream starts".into();
            return None;
        }
        let action = UiAction::CancelMessageStream {
            request_id: stream.request_id.clone(),
            agent_id: stream.agent_id.clone(),
        };
        self.status = "submitting exact stream cancellation".into();
        Some(action)
    }

    /// Fold one exact background update into the bounded TUI projection.
    ///
    /// A queued pre-start cancellation becomes a concrete action only after the
    /// server acknowledges the stream, closing the registration race.
    pub fn apply_message_stream_update(&mut self, update: MessageStreamUpdate) -> Option<UiAction> {
        let (request_id, agent_id) = match &update {
            MessageStreamUpdate::Event {
                request_id,
                agent_id,
                ..
            }
            | MessageStreamUpdate::EventsOmitted {
                request_id,
                agent_id,
                ..
            }
            | MessageStreamUpdate::Completed {
                request_id,
                agent_id,
                ..
            }
            | MessageStreamUpdate::Failed {
                request_id,
                agent_id,
                ..
            } => (request_id.as_str(), agent_id.as_str()),
        };
        if !self.active_stream_matches(request_id, agent_id) {
            return None;
        }

        match update {
            MessageStreamUpdate::Event { event, .. } => match event {
                MessageStreamEvent::Started => {
                    let stream = self
                        .active_message_stream
                        .as_mut()
                        .expect("matching stream exists");
                    stream.started = true;
                    stream.events_seen = stream.events_seen.saturating_add(1);
                    if stream.cancellation_requested {
                        let action = UiAction::CancelMessageStream {
                            request_id: stream.request_id.clone(),
                            agent_id: stream.agent_id.clone(),
                        };
                        self.status = "stream started; submitting queued exact cancellation".into();
                        Some(action)
                    } else {
                        self.status = "streaming agent turn · C cancels this exact request".into();
                        None
                    }
                }
                MessageStreamEvent::Token { delta } => {
                    let stream = self
                        .active_message_stream
                        .as_mut()
                        .expect("matching stream exists");
                    stream.events_seen = stream.events_seen.saturating_add(1);
                    if append_bounded_utf8(
                        &mut stream.output_preview,
                        &delta,
                        MAX_MESSAGE_PREVIEW_BYTES,
                    ) {
                        stream.preview_truncated = true;
                    }
                    self.last_output = Some(stream.output_preview.clone());
                    self.last_output_truncated = stream.preview_truncated;
                    self.status = if stream.preview_truncated {
                        "streaming agent turn · preview truncated · C cancels".into()
                    } else {
                        "streaming agent turn · C cancels this exact request".into()
                    };
                    None
                }
                MessageStreamEvent::ToolCallStarted { .. } => {
                    let stream = self
                        .active_message_stream
                        .as_mut()
                        .expect("matching stream exists");
                    stream.events_seen = stream.events_seen.saturating_add(1);
                    stream.tool_calls_started = stream.tool_calls_started.saturating_add(1);
                    self.status = format!(
                        "streaming agent turn · {} tool call(s) started · C cancels",
                        stream.tool_calls_started
                    );
                    None
                }
                MessageStreamEvent::ToolCallCompleted { .. } => {
                    let stream = self
                        .active_message_stream
                        .as_mut()
                        .expect("matching stream exists");
                    stream.events_seen = stream.events_seen.saturating_add(1);
                    stream.tool_calls_completed = stream.tool_calls_completed.saturating_add(1);
                    self.status = format!(
                        "streaming agent turn · {} tool call(s) completed · C cancels",
                        stream.tool_calls_completed
                    );
                    None
                }
                MessageStreamEvent::ContextPressure {
                    active_tokens,
                    budget_tokens,
                    evicted_messages,
                    spill_key,
                } => {
                    let stream = self
                        .active_message_stream
                        .as_mut()
                        .expect("matching stream exists");
                    stream.events_seen = stream.events_seen.saturating_add(1);
                    stream.context_pressure = Some(MessageStreamPressure {
                        active_tokens,
                        budget_tokens,
                        evicted_messages,
                        has_spill: !spill_key.is_empty(),
                    });
                    self.status = format!(
                        "streaming agent turn · context {active_tokens}/{budget_tokens} tokens · C cancels"
                    );
                    None
                }
            },
            MessageStreamUpdate::EventsOmitted { count, .. } => {
                let stream = self
                    .active_message_stream
                    .as_mut()
                    .expect("matching stream exists");
                stream.omitted_events = stream.omitted_events.saturating_add(count);
                self.status = format!(
                    "streaming agent turn · {} live event(s) omitted from bounded UI queue",
                    stream.omitted_events
                );
                None
            }
            MessageStreamUpdate::Completed {
                content,
                tool_calls,
                tokens,
                ..
            } => {
                let stream = self
                    .active_message_stream
                    .take()
                    .expect("matching stream exists");
                let (content, truncated) = bounded_utf8(&content, MAX_MESSAGE_PREVIEW_BYTES);
                self.last_output = Some(content);
                self.last_output_truncated = truncated;
                self.status = format!(
                    "turn complete ({} tool calls, {} tokens, {} live events{}{})",
                    tool_calls,
                    tokens,
                    stream.events_seen,
                    if stream.omitted_events > 0 { ", " } else { "" },
                    if stream.omitted_events > 0 {
                        format!("{} omitted", stream.omitted_events)
                    } else {
                        String::new()
                    }
                );
                if truncated {
                    self.status.push_str("; output truncated in TUI");
                }
                self.finish_operation();
                None
            }
            MessageStreamUpdate::Failed { error, .. } => {
                self.active_message_stream.take();
                let (error, truncated) = bounded_utf8(&error, 512);
                self.status = format!(
                    "agent turn failed: {error}{}",
                    if truncated { "…" } else { "" }
                );
                self.finish_operation();
                None
            }
        }
    }

    pub fn message_stream_cancellation_accepted(&mut self, request_id: &str, agent_id: &str) {
        if self.active_stream_matches(request_id, agent_id) {
            self.status =
                "exact stream cancellation accepted; waiting for terminal confirmation".into();
        }
    }

    pub fn message_stream_cancellation_not_active(&mut self, request_id: &str, agent_id: &str) {
        if let Some(stream) = self
            .active_message_stream
            .as_mut()
            .filter(|stream| stream.request_id == request_id && stream.agent_id == agent_id)
        {
            stream.cancellation_requested = false;
            self.status =
                "stream was not active at cancellation time; waiting for result or press C to retry"
                    .into();
            self.finish_operation();
        }
    }

    pub fn message_stream_cancellation_failed(
        &mut self,
        request_id: &str,
        agent_id: &str,
        error: &str,
    ) {
        if let Some(stream) = self
            .active_message_stream
            .as_mut()
            .filter(|stream| stream.request_id == request_id && stream.agent_id == agent_id)
        {
            stream.cancellation_requested = false;
            let (error, truncated) = bounded_utf8(error, 512);
            self.status = format!(
                "stream cancellation failed: {error}{}; press C to retry",
                if truncated { "…" } else { "" }
            );
            self.finish_operation();
        }
    }

    /// Apply one raw public operator snapshot to the render-free TUI model.
    ///
    /// Keeping this projection separate from transport lets conformance tests
    /// prove the displayed counters against the exact same wire fixture used
    /// by other clients.
    pub fn apply_operator_snapshot(&mut self, snapshot: OperatorSnapshot) {
        self.snapshot_scope = snapshot.scope.clone();
        self.kernel_version = snapshot.kernel_version.clone();
        self.protocol_version = snapshot.protocol_version;
        self.total_visible_agents = snapshot.total_visible_agents;
        self.agents_truncated = snapshot.agents_truncated;
        self.providers = snapshot.providers.clone();
        self.packages = snapshot.packages.clone();
        self.tunables = snapshot.tunables.clone().unwrap_or_default();
        self.services = snapshot.services.clone().unwrap_or_default();
        self.agent_details = snapshot.agents.clone();
        self.agents = snapshot
            .agents
            .into_iter()
            .map(|agent| AgentSummary {
                id: agent.id,
                name: agent.name,
                state: agent.state,
            })
            .collect();
        if let Some(metrics) = snapshot.system_metrics {
            self.gate = GateStats {
                allowed: metrics.gate.allowed,
                denied_capability: metrics.gate.denied_capability,
                denied_mac: metrics.gate.denied_mac,
                denied_approval: metrics.gate.denied_approval,
                denied_cgroup: metrics.gate.denied_cgroup,
                denied_namespace: metrics.gate.denied_namespace,
                denied_unknown: metrics.gate.denied_unknown,
                audited: metrics.gate.audited,
            };
            self.node = NodeLoad {
                control: None,
                agent_count: metrics.agent_count as usize,
                running_agents: metrics.running_agents as usize,
                live_agents: metrics.live_agents as usize,
                queued_agents: metrics.queued_agents as usize,
                paused_agents: metrics.paused_agents as usize,
                stopped_agents: metrics.stopped_agents as usize,
                active_turns: metrics.active_turns as usize,
                waiting_turns: metrics.waiting_turns as usize,
                turn_capacity: metrics.turn_capacity as usize,
                llm_requests_in_flight: metrics.llm_requests_in_flight as usize,
                llm_requests_waiting: metrics.llm_requests_waiting as usize,
                llm_core_capacity: metrics.llm_core_capacity as usize,
            };
        } else {
            // A tenant-scoped snapshot deliberately omits global counters.
            self.gate = GateStats::default();
            self.node = NodeLoad {
                agent_count: self.agents.len(),
                live_agents: self
                    .agents
                    .iter()
                    .filter(|agent| agent.state != "Stopped")
                    .count(),
                paused_agents: self
                    .agents
                    .iter()
                    .filter(|agent| agent.state == "Paused")
                    .count(),
                stopped_agents: self
                    .agents
                    .iter()
                    .filter(|agent| agent.state == "Stopped")
                    .count(),
                ..NodeLoad::default()
            };
        }
        if self.selected >= self.agents.len() {
            self.selected = self.agents.len().saturating_sub(1);
        }
        if self.selected_service >= self.services.len() {
            self.selected_service = self.services.len().saturating_sub(1);
        }
        if self.selected_tunable >= self.tunables.len() {
            self.selected_tunable = self.tunables.len().saturating_sub(1);
        }
        self.clear_checkpoint_projection_if_selection_changed();
    }

    pub fn selected_agent(&self) -> Option<&AgentSummary> {
        self.agents.get(self.selected)
    }

    pub fn selected_agent_detail(&self) -> Option<&OperatorAgentSnapshot> {
        let id = &self.selected_agent()?.id;
        self.agent_details.iter().find(|agent| &agent.id == id)
    }

    pub fn selected_service(&self) -> Option<&OperatorServiceSnapshot> {
        self.services.get(self.selected_service)
    }

    pub fn selected_tunable(&self) -> Option<&OperatorTunable> {
        self.tunables.get(self.selected_tunable)
    }

    pub fn selected_package(&self) -> Option<&InstalledPackage> {
        self.installed_packages.get(self.selected_package)
    }

    pub fn selected_checkpoint(&self) -> Option<&GenerationCheckpointSummary> {
        let selected_agent = self.selected_agent()?;
        if self.checkpoint_agent_id.as_deref() != Some(selected_agent.id.as_str()) {
            return None;
        }
        self.checkpoints.get(self.selected_checkpoint)
    }

    /// Replace the checkpoint projection only when the response still belongs
    /// to the selected agent. A malformed cross-agent entry is never rendered
    /// or made actionable.
    pub fn set_generation_checkpoints(
        &mut self,
        agent_id: String,
        checkpoints: Vec<GenerationCheckpointSummary>,
    ) {
        if self.selected_agent().map(|agent| agent.id.as_str()) != Some(agent_id.as_str()) {
            self.status = "discarded checkpoint response because the selected agent changed".into();
            return;
        }
        let received = checkpoints.len();
        self.checkpoints = checkpoints
            .into_iter()
            .filter(|checkpoint| checkpoint.agent_id == agent_id)
            .collect();
        let rejected = received.saturating_sub(self.checkpoints.len());
        self.checkpoint_agent_id = Some(agent_id);
        self.selected_checkpoint = self
            .selected_checkpoint
            .min(self.checkpoints.len().saturating_sub(1));
        self.status = if rejected > 0 {
            format!(
                "loaded {} durable checkpoint(s); rejected {rejected} cross-agent entr{}",
                self.checkpoints.len(),
                if rejected == 1 { "y" } else { "ies" }
            )
        } else {
            format!("loaded {} durable checkpoint(s)", self.checkpoints.len())
        };
    }

    pub fn checkpoint_resumed(
        &mut self,
        agent_id: &str,
        checkpoint_id: &str,
        result: LifecycleResult,
    ) {
        if self.checkpoint_agent_id.as_deref() == Some(agent_id) {
            self.checkpoints
                .retain(|checkpoint| checkpoint.id != checkpoint_id);
            self.selected_checkpoint = self
                .selected_checkpoint
                .min(self.checkpoints.len().saturating_sub(1));
        }
        let output_truncated = match result.resumed_content {
            Some(content) => {
                let (content, truncated) = bounded_utf8(&content, MAX_MESSAGE_PREVIEW_BYTES);
                self.last_output = Some(content);
                self.last_output_agent_id = Some(agent_id.to_string());
                self.last_output_truncated = truncated;
                truncated
            }
            None => {
                self.last_output = None;
                self.last_output_agent_id = Some(agent_id.to_string());
                self.last_output_truncated = false;
                false
            }
        };
        let next_checkpoint = result
            .checkpoint_id
            .as_deref()
            .map(|next| format!(" · paused again at {} · press g to reload", short_id(next)))
            .unwrap_or_default();
        self.status = format!(
            "checkpoint {} resumed · state={} · tools={} · tokens={}{}",
            short_id(checkpoint_id),
            result.state,
            result
                .resumed_tool_calls
                .map(|count| count.to_string())
                .unwrap_or_else(|| "-".into()),
            result
                .resumed_tokens
                .map(|tokens| tokens.to_string())
                .unwrap_or_else(|| "-".into()),
            next_checkpoint
        );
        if output_truncated {
            self.status.push_str(" · output truncated in TUI");
        }
    }

    pub fn checkpoint_deleted(&mut self, agent_id: &str, checkpoint_id: &str, existed: bool) {
        if self.checkpoint_agent_id.as_deref() == Some(agent_id) {
            self.checkpoints
                .retain(|checkpoint| checkpoint.id != checkpoint_id);
            self.selected_checkpoint = self
                .selected_checkpoint
                .min(self.checkpoints.len().saturating_sub(1));
        }
        self.status = if existed {
            format!("deleted durable checkpoint {}", short_id(checkpoint_id))
        } else {
            format!(
                "durable checkpoint {} was already absent",
                short_id(checkpoint_id)
            )
        };
    }

    pub fn set_tunable_audit(
        &mut self,
        name: impl Into<String>,
        entries: Vec<OperatorTunableAudit>,
    ) {
        self.tunable_audit_name = Some(name.into());
        self.tunable_audit = entries;
    }

    pub fn clear_tunable_audit(&mut self) {
        self.tunable_audit_name = None;
        self.tunable_audit.clear();
    }

    /// Apply three bounded system-audit reads without inventing empty ledgers.
    ///
    /// The public API performs sequential reads rather than promising an atomic
    /// cross-ledger snapshot. Each successful ledger replaces only its own
    /// projection. A failed or unavailable ledger retains its last successful
    /// projection and receives an explicit error.
    pub fn set_system_audits(
        &mut self,
        node_control: Result<Vec<NodeControlAudit>, String>,
        cluster_membership: Result<Vec<ClusterMembershipAudit>, String>,
        cluster_certificate_rollout: Result<Vec<ClusterCertificateRolloutAudit>, String>,
    ) {
        let mut loaded = 0usize;
        self.system_audit_errors.clear();
        match node_control {
            Ok(entries) => {
                self.node_control_audit = entries;
                self.node_control_audit_loaded = true;
                loaded += 1;
            }
            Err(error) => self
                .system_audit_errors
                .push(format!("node-control audit unavailable: {error}")),
        }
        match cluster_membership {
            Ok(entries) => {
                self.cluster_membership_audit = entries;
                self.cluster_membership_audit_loaded = true;
                loaded += 1;
            }
            Err(error) => self
                .system_audit_errors
                .push(format!("cluster-membership audit unavailable: {error}")),
        }
        match cluster_certificate_rollout {
            Ok(entries) => {
                self.cluster_certificate_rollout_audit = entries;
                self.cluster_certificate_rollout_audit_loaded = true;
                loaded += 1;
            }
            Err(error) => self
                .system_audit_errors
                .push(format!("certificate-rollout audit unavailable: {error}")),
        }
        self.system_audit_loaded |= loaded > 0;
        self.status = if self.system_audit_errors.is_empty() {
            format!(
                "loaded bounded system audit · node={} · membership={} · certificate-rollout={} · sequential, not atomic",
                self.node_control_audit.len(),
                self.cluster_membership_audit.len(),
                self.cluster_certificate_rollout_audit.len()
            )
        } else {
            format!(
                "system audit partial · refreshed {loaded}/3 ledgers · retained prior data for {} unavailable ledger(s)",
                self.system_audit_errors.len()
            )
        };
    }

    fn move_selection(&mut self, delta: isize) {
        if self.agents.is_empty() {
            return;
        }
        let len = self.agents.len() as isize;
        let next = (self.selected as isize + delta).clamp(0, len - 1);
        self.selected = next as usize;
        self.clear_checkpoint_projection_if_selection_changed();
    }

    fn clear_checkpoint_projection_if_selection_changed(&mut self) {
        if self.checkpoint_agent_id.as_deref()
            != self.selected_agent().map(|agent| agent.id.as_str())
        {
            self.checkpoints.clear();
            self.checkpoint_agent_id = None;
            self.selected_checkpoint = 0;
        }
    }

    fn move_checkpoint_selection(&mut self, delta: isize) {
        if self.checkpoints.is_empty() {
            self.status = "no loaded checkpoints; press g for the selected agent".into();
            return;
        }
        let len = self.checkpoints.len() as isize;
        let next = (self.selected_checkpoint as isize + delta).clamp(0, len - 1);
        self.selected_checkpoint = next as usize;
    }

    fn move_service_selection(&mut self, delta: isize) {
        if self.services.is_empty() {
            return;
        }
        let len = self.services.len() as isize;
        let next = (self.selected_service as isize + delta).clamp(0, len - 1);
        self.selected_service = next as usize;
    }

    fn move_tunable_selection(&mut self, delta: isize) {
        if self.tunables.is_empty() {
            return;
        }
        let len = self.tunables.len() as isize;
        let next = (self.selected_tunable as isize + delta).clamp(0, len - 1);
        self.selected_tunable = next as usize;
    }

    fn move_package_selection(&mut self, delta: isize) {
        if self.installed_packages.is_empty() {
            return;
        }
        let len = self.installed_packages.len() as isize;
        let next = (self.selected_package as isize + delta).clamp(0, len - 1);
        self.selected_package = next as usize;
    }

    /// Handle a key press. Returns an action for the event loop to run, or
    /// `None` when the key only mutated local state. `key` is the character/name
    /// of the key; `enter`/`esc`/`backspace` are signalled via [`Key`].
    pub fn on_key(&mut self, key: Key) -> Option<UiAction> {
        match self.mode {
            Mode::Normal => self.on_key_normal(key),
            Mode::CreateAgent | Mode::SendMessage | Mode::InstallPackage => {
                self.on_key_editing(key)
            }
            Mode::ConfirmKill => self.on_key_confirm_kill(key),
            Mode::ConfirmServiceControl => self.on_key_confirm_service_control(key),
            Mode::SetTunable => self.on_key_set_tunable(key),
            Mode::ConfirmTunableRollback => self.on_key_confirm_tunable_rollback(key),
            Mode::ConfirmPackageMutation => self.on_key_confirm_package_mutation(key),
            Mode::ConfirmCheckpointDelete => self.on_key_confirm_checkpoint_delete(key),
            Mode::Conversation => self.on_key_conversation(key),
        }
    }

    /// Open the conversation view on the selected agent. A view already open
    /// on that agent is kept, with its transcript and running turn.
    fn open_conversation(&mut self) {
        let Some(agent) = self.selected_agent() else {
            self.status = "no agent selected".into();
            return;
        };
        let (id, name) = (agent.id.clone(), agent.name.clone());
        if let Some(current) = self.conversation.as_ref() {
            if current.thread_id != id && current.in_turn() {
                self.status = format!(
                    "a turn is in progress with {}; finish or interrupt it first",
                    current.title
                );
                return;
            }
        }
        if self
            .conversation
            .as_ref()
            .is_none_or(|current| current.thread_id != id)
        {
            self.conversation = Some(crate::conversation::ConversationView::new(id, name));
        }
        self.mode = Mode::Conversation;
    }

    fn on_key_conversation(&mut self, key: Key) -> Option<UiAction> {
        let Some(view) = self.conversation.as_mut() else {
            self.mode = Mode::Normal;
            return None;
        };
        match view.on_key(key)? {
            crate::conversation::ConversationAction::Close => {
                self.mode = Mode::Normal;
                self.status = "left the conversation · t returns to it".into();
                None
            }
            action => Some(UiAction::Conversation(action)),
        }
    }

    /// Fold a conversation update into the open view.
    pub fn apply_conversation_update(&mut self, update: crate::conversation::ConversationUpdate) {
        if let Some(view) = self.conversation.as_mut() {
            view.apply_update(update);
        }
    }

    fn on_key_normal(&mut self, key: Key) -> Option<UiAction> {
        match key {
            Key::Char('q') => {
                self.should_quit = true;
                Some(UiAction::Quit)
            }
            Key::Char('r') => Some(UiAction::Refresh),
            Key::Char('A') => Some(UiAction::LoadSystemAudit),
            Key::Char('j') | Key::Down => {
                self.move_selection(1);
                None
            }
            Key::Char('k') | Key::Up => {
                self.move_selection(-1);
                None
            }
            Key::Char('t') => {
                self.open_conversation();
                None
            }
            Key::Char('c') => {
                self.mode = Mode::CreateAgent;
                self.input.clear();
                self.status = "create — type `name|task`, Enter to submit, Esc to cancel".into();
                None
            }
            Key::Char('m') => {
                if self.active_message_stream.is_some() {
                    self.status =
                        "one agent turn is already active; press C to cancel it before sending another"
                            .into();
                } else if self.selected_agent().is_some() {
                    self.mode = Mode::SendMessage;
                    self.input.clear();
                    self.status = "message — type text, Enter to send, Esc to cancel".into();
                } else {
                    self.status = "no agent selected".into();
                }
                None
            }
            Key::Char('C') => self.request_message_stream_cancellation(),
            Key::Char('p') => self.selected_agent().map(|agent| {
                if agent.state == "Paused" {
                    UiAction::ResumeAgent {
                        agent_id: agent.id.clone(),
                    }
                } else {
                    UiAction::PauseAgent {
                        agent_id: agent.id.clone(),
                    }
                }
            }),
            Key::Char('s') => self.selected_agent().map(|agent| UiAction::StopAgent {
                agent_id: agent.id.clone(),
            }),
            Key::Char('X') => {
                if let Some(agent) = self.selected_agent().cloned() {
                    self.mode = Mode::ConfirmKill;
                    self.pending_kill = Some((agent.id.clone(), agent.name.clone()));
                    self.status = format!(
                        "confirm kill — {} ({}) will be force-stopped; press X again or Esc",
                        agent.name, agent.id
                    );
                } else {
                    self.status = "no agent selected".into();
                }
                None
            }
            Key::Char('g') => {
                if let Some(agent) = self.selected_agent() {
                    Some(UiAction::LoadGenerationCheckpoints {
                        agent_id: agent.id.clone(),
                    })
                } else {
                    self.status = "no agent selected".into();
                    None
                }
            }
            Key::Char('(') => {
                self.move_checkpoint_selection(-1);
                None
            }
            Key::Char(')') => {
                self.move_checkpoint_selection(1);
                None
            }
            Key::Char('e') => {
                if let Some(checkpoint) = self.selected_checkpoint() {
                    Some(UiAction::ResumeGenerationCheckpoint {
                        agent_id: checkpoint.agent_id.clone(),
                        checkpoint_id: checkpoint.id.clone(),
                    })
                } else {
                    self.status =
                        "no checkpoint selected; press g to load the selected agent's checkpoints"
                            .into();
                    None
                }
            }
            Key::Char('K') => {
                self.begin_checkpoint_delete();
                None
            }
            Key::Char('[') => {
                self.move_service_selection(-1);
                None
            }
            Key::Char(']') => {
                self.move_service_selection(1);
                None
            }
            Key::Char('u') => self
                .selected_service()
                .map(|service| UiAction::StartService {
                    name: service.name.clone(),
                }),
            Key::Char('d') => {
                self.begin_service_control(ServiceControlKind::Stop);
                None
            }
            Key::Char('R') => {
                self.begin_service_control(ServiceControlKind::Restart);
                None
            }
            Key::Char('L') => Some(UiAction::ReloadServices),
            Key::Char(',') => {
                self.move_tunable_selection(-1);
                None
            }
            Key::Char('.') => {
                self.move_tunable_selection(1);
                None
            }
            Key::Char('v') => {
                self.begin_tunable_control(Mode::SetTunable);
                None
            }
            Key::Char('a') => {
                if let Some(tunable) = self.selected_tunable() {
                    Some(UiAction::LoadOperatorTunableAudit {
                        name: tunable.name.clone(),
                    })
                } else {
                    self.status = "no operator tunable selected".into();
                    None
                }
            }
            Key::Char('B') => {
                self.begin_tunable_control(Mode::ConfirmTunableRollback);
                None
            }
            Key::Char('{') => {
                self.move_package_selection(-1);
                None
            }
            Key::Char('}') => {
                self.move_package_selection(1);
                None
            }
            Key::Char('i') => {
                self.mode = Mode::InstallPackage;
                self.input.clear();
                self.status =
                    "install package — type `name|semver-requirement`, Enter to submit, Esc to cancel"
                        .into();
                None
            }
            Key::Char('P') => {
                if let Some(package) = self.selected_package() {
                    Some(UiAction::RunInstalledPackage {
                        name: package.name.clone(),
                    })
                } else {
                    self.status = "no installed package selected".into();
                    None
                }
            }
            Key::Char('b') => {
                self.begin_package_mutation(PackageMutationKind::Rollback);
                None
            }
            Key::Char('D') => {
                self.begin_package_mutation(PackageMutationKind::Remove);
                None
            }
            _ => None,
        }
    }

    fn on_key_editing(&mut self, key: Key) -> Option<UiAction> {
        match key {
            Key::Esc => {
                self.mode = Mode::Normal;
                self.input.clear();
                self.status = "cancelled".into();
                None
            }
            Key::Char(c) => {
                self.input.push(c);
                None
            }
            Key::Backspace => {
                self.input.pop();
                None
            }
            Key::Enter => self.submit(),
            _ => None,
        }
    }

    fn on_key_confirm_kill(&mut self, key: Key) -> Option<UiAction> {
        match key {
            Key::Char('X') => {
                let target = self.pending_kill.take().map(|(agent_id, _)| agent_id);
                self.mode = Mode::Normal;
                self.status = "kill submitted".into();
                target.map(|agent_id| UiAction::KillAgent { agent_id })
            }
            Key::Esc => {
                self.pending_kill = None;
                self.mode = Mode::Normal;
                self.status = "kill cancelled".into();
                None
            }
            _ => {
                self.status = "kill not submitted — press X to confirm exact target or Esc".into();
                None
            }
        }
    }

    pub fn pending_kill(&self) -> Option<(&str, &str)> {
        self.pending_kill
            .as_ref()
            .map(|(agent_id, name)| (agent_id.as_str(), name.as_str()))
    }

    fn begin_service_control(&mut self, kind: ServiceControlKind) {
        let Some(service) = self.selected_service().cloned() else {
            self.status = "no service selected".into();
            return;
        };
        self.pending_service_control = Some(PendingServiceControl {
            kind,
            name: service.name.clone(),
            agent_id: service.agent_id.clone(),
        });
        self.mode = Mode::ConfirmServiceControl;
        self.input.clear();
        let impact = match kind {
            ServiceControlKind::Stop => {
                "stopping ends its supervised agent and may block dependent services"
            }
            ServiceControlKind::Restart => {
                "restarting replaces its supervised agent and can interrupt in-flight work"
            }
        };
        self.status = format!(
            "confirm service {} — {} (owner {}) · {}; type the exact service name, Enter to submit, Esc to cancel",
            kind.label(),
            service.name,
            service.agent_id.as_deref().unwrap_or("none"),
            impact
        );
    }

    fn on_key_confirm_service_control(&mut self, key: Key) -> Option<UiAction> {
        match key {
            Key::Esc => {
                self.pending_service_control = None;
                self.mode = Mode::Normal;
                self.input.clear();
                self.status = "service control cancelled".into();
                None
            }
            Key::Backspace => {
                self.input.pop();
                None
            }
            Key::Char(character) => {
                self.input.push(character);
                None
            }
            Key::Enter => {
                let Some(target) = self.pending_service_control.as_ref() else {
                    self.mode = Mode::Normal;
                    self.input.clear();
                    self.status = "service control cancelled — target unavailable".into();
                    return None;
                };
                if self.input != target.name {
                    self.status = format!(
                        "service {} not submitted — confirmation must exactly match {}",
                        target.kind.label(),
                        target.name
                    );
                    return None;
                }
                let target = self
                    .pending_service_control
                    .take()
                    .expect("validated pending service target");
                self.mode = Mode::Normal;
                self.input.clear();
                self.status = format!("service {} submitted", target.kind.label());
                Some(match target.kind {
                    ServiceControlKind::Stop => UiAction::StopService { name: target.name },
                    ServiceControlKind::Restart => UiAction::RestartService { name: target.name },
                })
            }
            _ => None,
        }
    }

    pub fn pending_service_control(&self) -> Option<(&str, &str, Option<&str>)> {
        self.pending_service_control.as_ref().map(|target| {
            (
                target.kind.label(),
                target.name.as_str(),
                target.agent_id.as_deref(),
            )
        })
    }

    fn begin_tunable_control(&mut self, mode: Mode) {
        let Some(tunable) = self.selected_tunable().cloned() else {
            self.status = "no operator tunable selected".into();
            return;
        };
        self.pending_tunable_control = Some(PendingTunableControl {
            name: tunable.name.clone(),
            value: tunable.value,
            revision: tunable.revision,
            minimum: tunable.minimum,
            maximum: tunable.maximum,
        });
        self.mode = mode;
        self.input.clear();
        self.status = match mode {
            Mode::SetTunable => format!(
                "set tunable — {}={}@r{} · allowed {}..={} · type a value, Enter to submit, Esc to cancel",
                tunable.name,
                tunable.value,
                tunable.revision,
                tunable.minimum,
                tunable.maximum
            ),
            Mode::ConfirmTunableRollback => format!(
                "rollback tunable — {}={}@r{} · type target-revision|{} exactly, Enter to submit, Esc to cancel",
                tunable.name, tunable.value, tunable.revision, tunable.name
            ),
            _ => unreachable!("tunable control uses a tunable input mode"),
        };
    }

    fn on_key_set_tunable(&mut self, key: Key) -> Option<UiAction> {
        match key {
            Key::Esc => {
                self.cancel_tunable_control("tunable update cancelled");
                None
            }
            Key::Backspace => {
                self.input.pop();
                None
            }
            Key::Char(character) if character.is_ascii_digit() => {
                self.input.push(character);
                None
            }
            Key::Enter => {
                let Some(target) = self.pending_tunable_control.as_ref() else {
                    self.cancel_tunable_control("tunable update cancelled — target unavailable");
                    return None;
                };
                let Ok(value) = self.input.parse::<u64>() else {
                    self.status = "tunable update not submitted — enter a whole number".into();
                    return None;
                };
                if !(target.minimum..=target.maximum).contains(&value) {
                    self.status = format!(
                        "tunable update not submitted — value must be within {}..={}",
                        target.minimum, target.maximum
                    );
                    return None;
                }
                let target = self
                    .pending_tunable_control
                    .take()
                    .expect("validated pending tunable target");
                self.mode = Mode::Normal;
                self.input.clear();
                self.status = format!(
                    "tunable update submitted — {} from {}@r{} to {}",
                    target.name, target.value, target.revision, value
                );
                Some(UiAction::SetOperatorTunable {
                    name: target.name,
                    value,
                    expected_revision: target.revision,
                })
            }
            _ => {
                self.status =
                    "tunable update not submitted — value must contain digits only".into();
                None
            }
        }
    }

    fn on_key_confirm_tunable_rollback(&mut self, key: Key) -> Option<UiAction> {
        match key {
            Key::Esc => {
                self.cancel_tunable_control("tunable rollback cancelled");
                None
            }
            Key::Backspace => {
                self.input.pop();
                None
            }
            Key::Char(character) => {
                self.input.push(character);
                None
            }
            Key::Enter => {
                let Some(target) = self.pending_tunable_control.as_ref() else {
                    self.cancel_tunable_control("tunable rollback cancelled — target unavailable");
                    return None;
                };
                let Some((revision, confirmed_name)) = self.input.split_once('|') else {
                    self.status = format!(
                        "tunable rollback not submitted — type target-revision|{} exactly",
                        target.name
                    );
                    return None;
                };
                let Ok(target_revision) = revision.parse::<u64>() else {
                    self.status =
                        "tunable rollback not submitted — target revision must be a whole number"
                            .into();
                    return None;
                };
                if confirmed_name != target.name {
                    self.status = format!(
                        "tunable rollback not submitted — confirmation must exactly match {}",
                        target.name
                    );
                    return None;
                }
                if target_revision == 0 || target_revision >= target.revision {
                    self.status = format!(
                        "tunable rollback not submitted — target revision must be within 1..{}",
                        target.revision
                    );
                    return None;
                }
                let target = self
                    .pending_tunable_control
                    .take()
                    .expect("validated pending tunable rollback target");
                self.mode = Mode::Normal;
                self.input.clear();
                self.status = format!(
                    "tunable rollback submitted — {} from r{} to r{}",
                    target.name, target.revision, target_revision
                );
                Some(UiAction::RollbackOperatorTunable {
                    name: target.name,
                    target_revision,
                    expected_revision: target.revision,
                })
            }
            _ => None,
        }
    }

    fn cancel_tunable_control(&mut self, status: &str) {
        self.pending_tunable_control = None;
        self.mode = Mode::Normal;
        self.input.clear();
        self.status = status.into();
    }

    pub fn pending_tunable_control(&self) -> Option<(&str, u64, u64, u64, u64)> {
        self.pending_tunable_control.as_ref().map(|target| {
            (
                target.name.as_str(),
                target.value,
                target.revision,
                target.minimum,
                target.maximum,
            )
        })
    }

    fn begin_package_mutation(&mut self, kind: PackageMutationKind) {
        let Some(package) = self.selected_package().cloned() else {
            self.status = "no installed package selected".into();
            return;
        };
        let version = package.version.to_string();
        self.pending_package_mutation = Some(PendingPackageMutation {
            kind,
            name: package.name.clone(),
            version: version.clone(),
            digest: package.digest.clone(),
        });
        self.mode = Mode::ConfirmPackageMutation;
        self.input.clear();
        let impact = match kind {
            PackageMutationKind::Rollback => {
                "replaces the current package and lock state with its previous committed version"
            }
            PackageMutationKind::Remove => {
                "removes the installed package and prevents new package runs"
            }
        };
        self.status = format!(
            "confirm package {} — {}@{} ({}) · {}; type {}|{} exactly, Enter to submit, Esc to cancel",
            kind.label(),
            package.name,
            version,
            short_digest(&package.digest),
            impact,
            version,
            package.name
        );
    }

    fn on_key_confirm_package_mutation(&mut self, key: Key) -> Option<UiAction> {
        match key {
            Key::Esc => {
                self.pending_package_mutation = None;
                self.mode = Mode::Normal;
                self.input.clear();
                self.status = "package mutation cancelled".into();
                None
            }
            Key::Backspace => {
                self.input.pop();
                None
            }
            Key::Char(character) => {
                self.input.push(character);
                None
            }
            Key::Enter => {
                let Some(target) = self.pending_package_mutation.as_ref() else {
                    self.mode = Mode::Normal;
                    self.input.clear();
                    self.status = "package mutation cancelled — target unavailable".into();
                    return None;
                };
                let expected = format!("{}|{}", target.version, target.name);
                if self.input != expected {
                    self.status = format!(
                        "package {} not submitted — confirmation must exactly match {expected}",
                        target.kind.label()
                    );
                    return None;
                }
                let target = self
                    .pending_package_mutation
                    .take()
                    .expect("validated pending package mutation");
                self.mode = Mode::Normal;
                self.input.clear();
                self.status = format!(
                    "package {} submitted — {}@{} ({})",
                    target.kind.label(),
                    target.name,
                    target.version,
                    short_digest(&target.digest)
                );
                Some(match target.kind {
                    PackageMutationKind::Rollback => UiAction::RollbackInstalledPackage {
                        name: target.name,
                        expected_version: target.version,
                        expected_digest: target.digest,
                    },
                    PackageMutationKind::Remove => UiAction::RemoveInstalledPackage {
                        name: target.name,
                        expected_version: target.version,
                        expected_digest: target.digest,
                    },
                })
            }
            _ => None,
        }
    }

    pub fn pending_package_mutation(&self) -> Option<(&str, &str, &str, &str)> {
        self.pending_package_mutation.as_ref().map(|target| {
            (
                target.kind.label(),
                target.name.as_str(),
                target.version.as_str(),
                target.digest.as_str(),
            )
        })
    }

    fn begin_checkpoint_delete(&mut self) {
        let Some(checkpoint) = self.selected_checkpoint().cloned() else {
            self.status =
                "no checkpoint selected; press g to load the selected agent's checkpoints".into();
            return;
        };
        self.pending_checkpoint_delete = Some(PendingCheckpointDelete {
            agent_id: checkpoint.agent_id.clone(),
            checkpoint_id: checkpoint.id.clone(),
        });
        self.mode = Mode::ConfirmCheckpointDelete;
        self.input.clear();
        self.status = format!(
            "confirm permanent checkpoint deletion — agent {} checkpoint {}; type the full checkpoint ID exactly, Enter to submit, Esc to cancel",
            checkpoint.agent_id, checkpoint.id
        );
    }

    fn on_key_confirm_checkpoint_delete(&mut self, key: Key) -> Option<UiAction> {
        match key {
            Key::Esc => {
                self.pending_checkpoint_delete = None;
                self.mode = Mode::Normal;
                self.input.clear();
                self.status = "checkpoint deletion cancelled".into();
                None
            }
            Key::Backspace => {
                self.input.pop();
                None
            }
            Key::Char(character) => {
                self.input.push(character);
                None
            }
            Key::Enter => {
                let Some(target) = self.pending_checkpoint_delete.as_ref() else {
                    self.mode = Mode::Normal;
                    self.input.clear();
                    self.status = "checkpoint deletion cancelled — target unavailable".into();
                    return None;
                };
                if self.input != target.checkpoint_id {
                    self.status = format!(
                        "checkpoint deletion not submitted — confirmation must exactly match {}",
                        target.checkpoint_id
                    );
                    return None;
                }
                let target = self
                    .pending_checkpoint_delete
                    .take()
                    .expect("validated pending checkpoint deletion");
                self.mode = Mode::Normal;
                self.input.clear();
                self.status = format!(
                    "checkpoint deletion submitted — agent {} checkpoint {}",
                    target.agent_id, target.checkpoint_id
                );
                Some(UiAction::DeleteGenerationCheckpoint {
                    agent_id: target.agent_id,
                    checkpoint_id: target.checkpoint_id,
                })
            }
            _ => None,
        }
    }

    pub fn pending_checkpoint_delete(&self) -> Option<(&str, &str)> {
        self.pending_checkpoint_delete
            .as_ref()
            .map(|target| (target.agent_id.as_str(), target.checkpoint_id.as_str()))
    }

    fn submit(&mut self) -> Option<UiAction> {
        let action = match self.mode {
            Mode::CreateAgent => {
                let (name, task) = match self.input.split_once('|') {
                    Some((n, t)) => (n.trim().to_string(), t.trim().to_string()),
                    None => (self.input.trim().to_string(), "interactive".to_string()),
                };
                if name.is_empty() {
                    self.status = "name required (`name|task`)".into();
                    return None;
                }
                UiAction::CreateAgent { name, task }
            }
            Mode::SendMessage => {
                let message = self.input.trim().to_string();
                let agent_id = match self.selected_agent() {
                    Some(a) => a.id.clone(),
                    None => {
                        self.status = "no agent selected".into();
                        self.mode = Mode::Normal;
                        return None;
                    }
                };
                if message.is_empty() {
                    self.status = "message empty".into();
                    return None;
                }
                UiAction::SendMessage { agent_id, message }
            }
            Mode::InstallPackage => {
                let Some((name, requirement)) = self.input.split_once('|') else {
                    self.status =
                        "package install requires `name|semver-requirement` (for example reviewer|^1)"
                            .into();
                    return None;
                };
                let name = name.trim().to_string();
                let requirement = requirement.trim().to_string();
                if name.is_empty() || requirement.is_empty() {
                    self.status = "package name and semver requirement are required".into();
                    return None;
                }
                UiAction::InstallPackage { name, requirement }
            }
            Mode::Normal
            | Mode::ConfirmKill
            | Mode::ConfirmServiceControl
            | Mode::SetTunable
            | Mode::ConfirmTunableRollback
            | Mode::ConfirmPackageMutation
            | Mode::ConfirmCheckpointDelete
            | Mode::Conversation => return None,
        };
        self.mode = Mode::Normal;
        self.input.clear();
        Some(action)
    }
}

fn short_digest(digest: &str) -> &str {
    digest.get(..19).unwrap_or(digest)
}

fn short_id(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

fn utf8_prefix(value: &str, maximum_bytes: usize) -> &str {
    if value.len() <= maximum_bytes {
        return value;
    }
    let mut end = maximum_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

fn bounded_utf8(value: &str, maximum_bytes: usize) -> (String, bool) {
    (
        utf8_prefix(value, maximum_bytes).to_string(),
        value.len() > maximum_bytes,
    )
}

fn append_bounded_utf8(target: &mut String, addition: &str, maximum_bytes: usize) -> bool {
    let remaining = maximum_bytes.saturating_sub(target.len());
    let prefix = utf8_prefix(addition, remaining);
    target.push_str(prefix);
    prefix.len() < addition.len()
}

/// A keypress abstracted away from any specific backend, so [`App::on_key`] is
/// testable without a terminal. `main.rs` maps crossterm events onto this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Esc,
    Backspace,
    Up,
    Down,
    Tab,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> App {
        App::new("127.0.0.1:7777")
    }

    fn dummy_agent(id: &str, name: &str) -> AgentSummary {
        AgentSummary {
            id: id.into(),
            name: name.into(),
            state: "Queued".into(),
        }
    }

    fn dummy_service(name: &str) -> OperatorServiceSnapshot {
        OperatorServiceSnapshot {
            name: name.into(),
            state: "Running".into(),
            agent_id: Some("service-agent".into()),
            restart_count: 0,
            last_exit_code: None,
            desired_running: true,
            ready: true,
            healthy: true,
            restart_exhausted: false,
            last_failure: None,
            next_restart_at: None,
            last_transition_at: String::new(),
        }
    }

    fn dummy_tunable(name: &str, value: u64, revision: u64) -> OperatorTunable {
        OperatorTunable {
            name: name.into(),
            value,
            revision,
            minimum: 1,
            maximum: 100,
            persisted: true,
            updated_at: "2026-07-29T00:00:00Z".into(),
            updated_by: "operator".into(),
            description: "test tunable".into(),
        }
    }

    fn dummy_installed_package(name: &str, version: &str, digest: &str) -> InstalledPackage {
        serde_json::from_value(serde_json::json!({
            "tenant_id": "tenant-1",
            "name": name,
            "version": version,
            "digest": digest,
            "lock": {
                "schema_version": 1,
                "packages": [{
                    "name": name,
                    "version": version,
                    "digest": digest
                }]
            },
            "manifest": {
                "name": name,
                "version": version,
                "description": "test package",
                "publisher": "test-publisher",
                "license": "AGPL-3.0-only",
                "dependencies": [],
                "capabilities_required": [],
                "tools_required": []
            },
            "installed_at": "2026-07-29T00:00:00Z"
        }))
        .expect("valid installed package fixture")
    }

    fn dummy_checkpoint(
        id: &str,
        agent_id: &str,
        provider_id: &str,
    ) -> GenerationCheckpointSummary {
        GenerationCheckpointSummary {
            id: id.into(),
            agent_id: agent_id.into(),
            version: 1,
            provider_id: provider_id.into(),
            model_id: "checkpoint-test".into(),
            created_at: "2026-07-30T00:00:00Z".into(),
            expires_at: "2026-07-31T00:00:00Z".into(),
        }
    }

    #[test]
    fn the_conversation_view_opens_on_the_selected_agent_and_routes_keys() {
        use crate::conversation::ConversationAction;
        let mut a = app();
        assert_eq!(a.on_key(Key::Char('t')), None);
        assert_eq!(a.mode, Mode::Normal, "no agent is selected");
        a.agents = vec![dummy_agent("agent-1", "one"), dummy_agent("agent-2", "two")];
        assert_eq!(a.on_key(Key::Char('t')), None);
        assert_eq!(a.mode, Mode::Conversation);
        // Keys now edit the conversation's line, not the operator console:
        // `q` does not quit.
        assert_eq!(a.on_key(Key::Char('q')), None);
        assert!(!a.should_quit);
        let action = a.on_key(Key::Enter);
        let Some(UiAction::Conversation(ConversationAction::StartTurn {
            thread_id, input, ..
        })) = action
        else {
            panic!("expected a turn, got {action:?}");
        };
        assert_eq!(thread_id, "agent-1");
        assert_eq!(input, "q");
        // Esc interrupts the running turn first; the view stays open.
        assert!(matches!(
            a.on_key(Key::Esc),
            Some(UiAction::Conversation(ConversationAction::Interrupt { .. }))
        ));
        assert_eq!(a.mode, Mode::Conversation);
        // A turn in progress pins the view to its agent.
        a.mode = Mode::Normal;
        a.selected = 1;
        assert_eq!(a.on_key(Key::Char('t')), None);
        assert_eq!(a.mode, Mode::Normal);
        assert!(a.status.contains("a turn is in progress"));
        a.selected = 0;
        assert_eq!(a.on_key(Key::Char('t')), None);
        assert_eq!(a.mode, Mode::Conversation);
        assert!(a.conversation.as_ref().unwrap().in_turn());
    }

    #[test]
    fn quit_key_sets_flag_and_action() {
        let mut a = app();
        assert_eq!(a.on_key(Key::Char('q')), Some(UiAction::Quit));
        assert!(a.should_quit);
    }

    #[test]
    fn refresh_key_requests_refresh() {
        let mut a = app();
        assert_eq!(a.on_key(Key::Char('r')), Some(UiAction::Refresh));
    }

    #[test]
    fn system_audit_key_and_projection_are_explicit_and_retain_failed_ledgers() {
        let mut a = app();
        assert_eq!(a.on_key(Key::Char('A')), Some(UiAction::LoadSystemAudit));
        assert!(!a.system_audit_loaded);

        a.set_system_audits(Ok(Vec::new()), Ok(Vec::new()), Ok(Vec::new()));

        assert!(a.system_audit_loaded);
        assert!(a.node_control_audit.is_empty());
        assert!(a.cluster_membership_audit.is_empty());
        assert!(a.cluster_certificate_rollout_audit.is_empty());
        assert!(a.node_control_audit_loaded);
        assert!(a.cluster_membership_audit_loaded);
        assert!(a.cluster_certificate_rollout_audit_loaded);
        assert!(a.status.contains("sequential, not atomic"));

        a.set_system_audits(
            Err("node unavailable".into()),
            Err("membership unavailable".into()),
            Err("certificate unavailable".into()),
        );
        assert!(a.system_audit_loaded);
        assert_eq!(a.system_audit_errors.len(), 3);
        assert!(a.status.contains("retained prior data"));
    }

    #[test]
    fn long_running_operation_is_explicit_until_finished() {
        let mut a = app();
        assert_eq!(a.operator_state.freshness, DataFreshness::Loading);
        a.begin_operation(
            UiAction::SendMessage {
                agent_id: "agent-1".into(),
                message: "work".into(),
            }
            .operation_label(),
        );
        assert_eq!(a.operator_state.label(), "WORKING: waiting for agent turn");
        a.finish_operation();
        assert_eq!(a.operator_state.label(), "LOADING");
    }

    #[test]
    fn operator_snapshot_projection_keeps_public_scope_safe_sections() {
        let mut a = app();
        a.apply_operator_snapshot(OperatorSnapshot {
            captured_at: "2026-07-28T00:00:00Z".into(),
            consistency: "atomic".into(),
            scope: "global".into(),
            kernel_version: "0.3.0".into(),
            protocol_version: 2,
            agents: Vec::new(),
            total_visible_agents: 4,
            agents_truncated: true,
            providers: vec![ProviderSummary {
                id: "stub".into(),
                name: "Stub".into(),
                provider_type: "Local".into(),
                available: true,
                circuit_open: false,
                consecutive_failures: 0,
                capabilities: Default::default(),
                routing_policy: Default::default(),
                sampled_at: Some("2026-07-28T00:00:00Z".into()),
                probe_duration_ms: Some(2),
                probe_timed_out: false,
            }],
            packages: vec![OperatorPackageSnapshot {
                agent_id: "agent-1".into(),
                tenant_id: "tenant-1".into(),
                name: "reviewer".into(),
                provider: "stub".into(),
                profile: "safe".into(),
                loaded_at: "2026-07-28T00:00:00Z".into(),
                agent_state: "Running".into(),
            }],
            scoped_gate_decisions: Default::default(),
            tunables: Some(vec![OperatorTunable {
                name: "kernel.max_agents".into(),
                value: 10,
                revision: 2,
                minimum: 0,
                maximum: 100,
                persisted: true,
                updated_at: "2026-07-28T00:00:00Z".into(),
                updated_by: "operator".into(),
                description: "limit".into(),
            }]),
            services: Some(vec![dummy_service("worker")]),
            system_metrics: None,
            global_spend_usd: None,
        });

        assert_eq!(a.snapshot_scope, "global");
        assert_eq!(a.kernel_version, "0.3.0");
        assert_eq!(a.protocol_version, 2);
        assert_eq!(a.total_visible_agents, 4);
        assert!(a.agents_truncated);
        assert_eq!(a.providers[0].id, "stub");
        assert_eq!(a.packages[0].name, "reviewer");
        assert_eq!(a.tunables[0].name, "kernel.max_agents");
        assert_eq!(a.services[0].name, "worker");
    }

    #[test]
    fn navigation_is_clamped() {
        let mut a = app();
        a.agents = vec![dummy_agent("1", "a"), dummy_agent("2", "b")];
        assert_eq!(a.selected, 0);
        a.on_key(Key::Char('k')); // up at top — stays
        assert_eq!(a.selected, 0);
        a.on_key(Key::Char('j'));
        assert_eq!(a.selected, 1);
        a.on_key(Key::Down); // down at bottom — stays
        assert_eq!(a.selected, 1);
        a.on_key(Key::Up);
        assert_eq!(a.selected, 0);
    }

    #[test]
    fn create_agent_flow_parses_name_and_task() {
        let mut a = app();
        assert_eq!(a.on_key(Key::Char('c')), None);
        assert_eq!(a.mode, Mode::CreateAgent);
        for ch in "bot|do things".chars() {
            a.on_key(Key::Char(ch));
        }
        let action = a.on_key(Key::Enter);
        assert_eq!(
            action,
            Some(UiAction::CreateAgent {
                name: "bot".into(),
                task: "do things".into()
            })
        );
        assert_eq!(a.mode, Mode::Normal, "submit returns to normal mode");
        assert!(a.input.is_empty());
    }

    #[test]
    fn create_agent_without_pipe_defaults_task() {
        let mut a = app();
        a.on_key(Key::Char('c'));
        for ch in "solo".chars() {
            a.on_key(Key::Char(ch));
        }
        assert_eq!(
            a.on_key(Key::Enter),
            Some(UiAction::CreateAgent {
                name: "solo".into(),
                task: "interactive".into()
            })
        );
    }

    #[test]
    fn esc_cancels_edit_mode() {
        let mut a = app();
        a.on_key(Key::Char('c'));
        a.on_key(Key::Char('x'));
        assert_eq!(a.on_key(Key::Esc), None);
        assert_eq!(a.mode, Mode::Normal);
        assert!(a.input.is_empty());
    }

    #[test]
    fn backspace_edits_buffer() {
        let mut a = app();
        a.on_key(Key::Char('c'));
        for ch in "abc".chars() {
            a.on_key(Key::Char(ch));
        }
        a.on_key(Key::Backspace);
        assert_eq!(a.input, "ab");
    }

    #[test]
    fn message_requires_a_selected_agent() {
        let mut a = app();
        // No agents → 'm' does nothing.
        assert_eq!(a.on_key(Key::Char('m')), None);
        assert_eq!(a.mode, Mode::Normal);
        // With an agent selected, 'm' enters message mode and Enter submits.
        a.agents = vec![dummy_agent("agent-1", "a")];
        a.on_key(Key::Char('m'));
        assert_eq!(a.mode, Mode::SendMessage);
        for ch in "hello".chars() {
            a.on_key(Key::Char(ch));
        }
        assert_eq!(
            a.on_key(Key::Enter),
            Some(UiAction::SendMessage {
                agent_id: "agent-1".into(),
                message: "hello".into()
            })
        );
    }

    #[test]
    fn empty_message_does_not_submit() {
        let mut a = app();
        a.agents = vec![dummy_agent("agent-1", "a")];
        a.on_key(Key::Char('m'));
        assert_eq!(a.on_key(Key::Enter), None, "empty message is not sent");
        assert_eq!(a.mode, Mode::SendMessage, "stays in edit mode");
    }

    #[test]
    fn stream_cancellation_freezes_target_and_closes_the_start_race() {
        let mut a = app();
        a.agents = vec![
            dummy_agent("agent-exact", "first"),
            dummy_agent("agent-other", "second"),
        ];
        a.start_message_stream("request-exact".into(), "agent-exact".into())
            .unwrap();
        a.selected = 1;

        assert_eq!(
            a.on_key(Key::Char('C')),
            None,
            "pre-start cancellation is queued, not raced against registration"
        );
        assert!(a
            .active_message_stream()
            .is_some_and(|stream| stream.cancellation_requested && !stream.started));
        assert_eq!(
            a.apply_message_stream_update(MessageStreamUpdate::Event {
                request_id: "request-exact".into(),
                agent_id: "agent-exact".into(),
                event: MessageStreamEvent::Started,
            }),
            Some(UiAction::CancelMessageStream {
                request_id: "request-exact".into(),
                agent_id: "agent-exact".into(),
            }),
            "server start acknowledgement releases the exact queued cancellation"
        );
        assert_eq!(
            a.on_key(Key::Char('C')),
            None,
            "duplicate cancellation is suppressed"
        );

        a.message_stream_cancellation_failed(
            "request-exact",
            "agent-exact",
            "temporary transport loss",
        );
        assert_eq!(
            a.on_key(Key::Char('C')),
            Some(UiAction::CancelMessageStream {
                request_id: "request-exact".into(),
                agent_id: "agent-exact".into(),
            }),
            "failure re-enables cancellation without retargeting selection"
        );
    }

    #[test]
    fn second_stream_and_message_editor_are_refused_while_one_turn_is_active() {
        let mut a = app();
        a.agents = vec![dummy_agent("agent-1", "first")];
        a.start_message_stream("request-1".into(), "agent-1".into())
            .unwrap();

        assert_eq!(a.on_key(Key::Char('m')), None);
        assert_eq!(a.mode, Mode::Normal);
        assert!(a.status.contains("already active"));
        assert!(a
            .start_message_stream("request-2".into(), "agent-1".into())
            .is_err());
        assert_eq!(
            a.active_message_stream()
                .map(|stream| stream.request_id.as_str()),
            Some("request-1")
        );

        a.begin_operation("refreshing operator data");
        a.finish_operation();
        assert_eq!(a.operator_state.label(), "WORKING: streaming agent turn");
    }

    #[test]
    fn stream_projection_is_bounded_and_stale_terminal_updates_are_ignored() {
        let mut a = app();
        a.start_message_stream("request-1".into(), "agent-1".into())
            .unwrap();

        a.apply_message_stream_update(MessageStreamUpdate::Event {
            request_id: "stale-request".into(),
            agent_id: "agent-1".into(),
            event: MessageStreamEvent::Token {
                delta: "must not appear".into(),
            },
        });
        assert_eq!(a.last_output, None);
        a.apply_message_stream_update(MessageStreamUpdate::Event {
            request_id: "request-1".into(),
            agent_id: "agent-1".into(),
            event: MessageStreamEvent::Started,
        });
        a.apply_message_stream_update(MessageStreamUpdate::Event {
            request_id: "request-1".into(),
            agent_id: "agent-1".into(),
            event: MessageStreamEvent::Token {
                delta: "é".repeat(MAX_MESSAGE_PREVIEW_BYTES),
            },
        });
        assert!(a.last_output_truncated);
        assert_eq!(
            a.last_output.as_ref().map(String::len),
            Some(MAX_MESSAGE_PREVIEW_BYTES)
        );
        assert!(a
            .last_output
            .as_ref()
            .is_some_and(|output| output.is_char_boundary(output.len())));
        a.apply_message_stream_update(MessageStreamUpdate::EventsOmitted {
            request_id: "request-1".into(),
            agent_id: "agent-1".into(),
            count: 7,
        });

        a.apply_message_stream_update(MessageStreamUpdate::Completed {
            request_id: "request-older".into(),
            agent_id: "agent-1".into(),
            content: "stale".into(),
            tool_calls: 0,
            tokens: 1,
        });
        assert!(a.has_active_message_stream());
        a.apply_message_stream_update(MessageStreamUpdate::Completed {
            request_id: "request-1".into(),
            agent_id: "agent-1".into(),
            content: "界".repeat(MAX_MESSAGE_PREVIEW_BYTES),
            tool_calls: 2,
            tokens: 42,
        });

        assert!(!a.has_active_message_stream());
        assert!(a.last_output_truncated);
        assert!(a
            .last_output
            .as_ref()
            .is_some_and(|output| output.len() <= MAX_MESSAGE_PREVIEW_BYTES
                && output.is_char_boundary(output.len())));
        assert!(a.status.contains("7 omitted"));
        assert!(a.status.contains("output truncated"));
        assert_eq!(a.operator_state.operation, None);
    }

    #[test]
    fn lifecycle_keys_target_the_selected_agent() {
        let mut a = app();
        a.agents = vec![dummy_agent("running", "a"), dummy_agent("paused", "b")];
        a.agents[1].state = "Paused".into();

        assert_eq!(
            a.on_key(Key::Char('p')),
            Some(UiAction::PauseAgent {
                agent_id: "running".into()
            })
        );
        assert_eq!(
            a.on_key(Key::Char('s')),
            Some(UiAction::StopAgent {
                agent_id: "running".into()
            })
        );
        a.selected = 1;
        assert_eq!(
            a.on_key(Key::Char('p')),
            Some(UiAction::ResumeAgent {
                agent_id: "paused".into()
            })
        );
        assert_eq!(a.on_key(Key::Char('X')), None);
        assert_eq!(a.mode, Mode::ConfirmKill);
        assert!(a.status.contains("paused"));
        assert_eq!(
            a.on_key(Key::Char('X')),
            Some(UiAction::KillAgent {
                agent_id: "paused".into()
            })
        );
        assert_eq!(a.mode, Mode::Normal);
    }

    #[test]
    fn checkpoint_projection_is_agent_bound_and_filters_cross_agent_entries() {
        let mut a = app();
        a.agents = vec![
            dummy_agent("agent-exact", "first"),
            dummy_agent("agent-other", "second"),
        ];
        a.set_generation_checkpoints(
            "agent-exact".into(),
            vec![
                dummy_checkpoint("checkpoint-exact", "agent-exact", "provider-a"),
                dummy_checkpoint("checkpoint-foreign", "agent-other", "provider-b"),
            ],
        );

        assert_eq!(a.checkpoints.len(), 1);
        assert_eq!(
            a.selected_checkpoint()
                .map(|checkpoint| checkpoint.id.as_str()),
            Some("checkpoint-exact")
        );
        assert!(a.status.contains("rejected 1 cross-agent entry"));
        assert_eq!(
            a.on_key(Key::Char('e')),
            Some(UiAction::ResumeGenerationCheckpoint {
                agent_id: "agent-exact".into(),
                checkpoint_id: "checkpoint-exact".into(),
            })
        );

        a.on_key(Key::Char('j'));
        assert_eq!(a.selected, 1);
        assert!(a.checkpoints.is_empty());
        assert_eq!(a.checkpoint_agent_id, None);
        a.set_generation_checkpoints(
            "agent-exact".into(),
            vec![dummy_checkpoint(
                "stale-checkpoint",
                "agent-exact",
                "provider-a",
            )],
        );
        assert!(a.checkpoints.is_empty());
        assert!(a.status.contains("selected agent changed"));
    }

    #[test]
    fn checkpoint_delete_freezes_agent_and_full_id_before_confirmation() {
        let mut a = app();
        a.agents = vec![
            dummy_agent("agent-exact", "first"),
            dummy_agent("agent-other", "second"),
        ];
        a.set_generation_checkpoints(
            "agent-exact".into(),
            vec![
                dummy_checkpoint("checkpoint-first", "agent-exact", "provider"),
                dummy_checkpoint("checkpoint-second-full-id", "agent-exact", "provider"),
            ],
        );
        a.on_key(Key::Char(')'));
        assert_eq!(a.selected_checkpoint, 1);
        assert_eq!(a.on_key(Key::Char('K')), None);
        assert_eq!(a.mode, Mode::ConfirmCheckpointDelete);
        assert_eq!(
            a.pending_checkpoint_delete(),
            Some(("agent-exact", "checkpoint-second-full-id"))
        );

        a.selected = 1;
        for character in "checkpoint-first".chars() {
            a.on_key(Key::Char(character));
        }
        assert_eq!(a.on_key(Key::Enter), None);
        assert_eq!(a.mode, Mode::ConfirmCheckpointDelete);
        assert!(a.status.contains("checkpoint-second-full-id"));
        while !a.input.is_empty() {
            a.on_key(Key::Backspace);
        }
        for character in "checkpoint-second-full-id".chars() {
            a.on_key(Key::Char(character));
        }
        assert_eq!(
            a.on_key(Key::Enter),
            Some(UiAction::DeleteGenerationCheckpoint {
                agent_id: "agent-exact".into(),
                checkpoint_id: "checkpoint-second-full-id".into(),
            })
        );
        assert_eq!(a.mode, Mode::Normal);

        a.checkpoint_deleted("agent-exact", "checkpoint-second-full-id", true);
        assert_eq!(a.checkpoints.len(), 1);
        assert_eq!(a.checkpoints[0].id, "checkpoint-first");
    }

    #[test]
    fn checkpoint_resume_bounds_output_and_removes_the_consumed_projection() {
        let mut a = app();
        a.agents = vec![dummy_agent("agent-exact", "first")];
        a.set_generation_checkpoints(
            "agent-exact".into(),
            vec![dummy_checkpoint(
                "checkpoint-exact",
                "agent-exact",
                "provider",
            )],
        );

        a.checkpoint_resumed(
            "agent-exact",
            "checkpoint-exact",
            LifecycleResult {
                state: "Running".into(),
                checkpoint_id: None,
                resumed_content: Some("界".repeat(MAX_MESSAGE_PREVIEW_BYTES)),
                resumed_tool_calls: Some(2),
                resumed_tokens: Some(42),
            },
        );

        assert!(a.checkpoints.is_empty());
        assert!(a.last_output_truncated);
        assert!(a
            .last_output
            .as_ref()
            .is_some_and(|output| output.len() <= MAX_MESSAGE_PREVIEW_BYTES
                && output.is_char_boundary(output.len())));
        assert_eq!(a.last_output_agent_id.as_deref(), Some("agent-exact"));
        assert!(a.status.contains("tools=2"));
        assert!(a.status.contains("tokens=42"));
    }

    #[test]
    fn kill_confirmation_is_target_bound_and_cancellable() {
        let mut a = app();
        a.agents = vec![
            dummy_agent("agent-exact", "critical-agent"),
            dummy_agent("agent-other", "other-agent"),
        ];

        assert_eq!(a.on_key(Key::Char('X')), None);
        assert_eq!(a.mode, Mode::ConfirmKill);
        assert!(a.status.contains("critical-agent"));
        assert!(a.status.contains("agent-exact"));
        a.selected = 1;
        assert_eq!(a.on_key(Key::Char('j')), None);
        assert_eq!(a.mode, Mode::ConfirmKill);
        assert_eq!(a.on_key(Key::Esc), None);
        assert_eq!(a.mode, Mode::Normal);
        a.selected = 0;
        assert_eq!(a.on_key(Key::Char('X')), None);
        a.selected = 1;
        assert_eq!(
            a.on_key(Key::Char('X')),
            Some(UiAction::KillAgent {
                agent_id: "agent-exact".into()
            })
        );
    }

    #[test]
    fn service_controls_freeze_the_selected_target_and_require_its_exact_name() {
        let mut a = app();
        a.services = vec![dummy_service("database"), dummy_service("worker")];
        a.on_key(Key::Char(']'));
        assert_eq!(a.selected_service, 1);
        assert_eq!(
            a.on_key(Key::Char('u')),
            Some(UiAction::StartService {
                name: "worker".into()
            })
        );

        assert_eq!(a.on_key(Key::Char('d')), None);
        assert_eq!(a.mode, Mode::ConfirmServiceControl);
        assert_eq!(
            a.pending_service_control(),
            Some(("stop", "worker", Some("service-agent")))
        );
        assert!(a.status.contains("may block dependent services"));
        a.selected_service = 0;
        for character in "database".chars() {
            assert_eq!(a.on_key(Key::Char(character)), None);
        }
        assert_eq!(a.on_key(Key::Enter), None);
        assert_eq!(a.mode, Mode::ConfirmServiceControl);
        assert!(a.status.contains("must exactly match worker"));
        assert_eq!(a.on_key(Key::Esc), None);
        assert_eq!(a.mode, Mode::Normal);

        a.selected_service = 1;
        assert_eq!(a.on_key(Key::Char('R')), None);
        assert_eq!(a.mode, Mode::ConfirmServiceControl);
        assert!(a.status.contains("can interrupt in-flight work"));
        a.selected_service = 0;
        for character in "worker".chars() {
            assert_eq!(a.on_key(Key::Char(character)), None);
        }
        assert_eq!(
            a.on_key(Key::Enter),
            Some(UiAction::RestartService {
                name: "worker".into()
            })
        );
        assert_eq!(a.mode, Mode::Normal);
        assert_eq!(a.on_key(Key::Char('L')), Some(UiAction::ReloadServices));
    }

    #[test]
    fn tunable_update_freezes_name_revision_and_enforces_bounds() {
        let mut a = app();
        a.tunables = vec![
            dummy_tunable("kernel.max_agents", 10, 2),
            dummy_tunable("kernel.max_turns", 20, 4),
        ];

        assert_eq!(a.on_key(Key::Char('v')), None);
        assert_eq!(a.mode, Mode::SetTunable);
        assert_eq!(
            a.pending_tunable_control(),
            Some(("kernel.max_agents", 10, 2, 1, 100))
        );
        a.selected_tunable = 1;
        for character in "101".chars() {
            assert_eq!(a.on_key(Key::Char(character)), None);
        }
        assert_eq!(a.on_key(Key::Enter), None);
        assert_eq!(a.mode, Mode::SetTunable);
        assert!(a.status.contains("within 1..=100"));
        for _ in 0..3 {
            a.on_key(Key::Backspace);
        }
        for character in "25".chars() {
            a.on_key(Key::Char(character));
        }
        assert_eq!(
            a.on_key(Key::Enter),
            Some(UiAction::SetOperatorTunable {
                name: "kernel.max_agents".into(),
                value: 25,
                expected_revision: 2,
            })
        );
        assert_eq!(a.mode, Mode::Normal);
    }

    #[test]
    fn tunable_rollback_requires_exact_frozen_name_and_older_revision() {
        let mut a = app();
        a.tunables = vec![
            dummy_tunable("kernel.max_agents", 10, 3),
            dummy_tunable("kernel.max_turns", 20, 5),
        ];

        assert_eq!(a.on_key(Key::Char('B')), None);
        assert_eq!(a.mode, Mode::ConfirmTunableRollback);
        a.selected_tunable = 1;
        for character in "2|kernel.max_turns".chars() {
            a.on_key(Key::Char(character));
        }
        assert_eq!(a.on_key(Key::Enter), None);
        assert_eq!(a.mode, Mode::ConfirmTunableRollback);
        assert!(a.status.contains("exactly match kernel.max_agents"));
        while !a.input.is_empty() {
            a.on_key(Key::Backspace);
        }
        for character in "3|kernel.max_agents".chars() {
            a.on_key(Key::Char(character));
        }
        assert_eq!(a.on_key(Key::Enter), None);
        assert!(a.status.contains("within 1..3"));
        while !a.input.is_empty() {
            a.on_key(Key::Backspace);
        }
        for character in "1|kernel.max_agents".chars() {
            a.on_key(Key::Char(character));
        }
        assert_eq!(
            a.on_key(Key::Enter),
            Some(UiAction::RollbackOperatorTunable {
                name: "kernel.max_agents".into(),
                target_revision: 1,
                expected_revision: 3,
            })
        );
        assert_eq!(a.mode, Mode::Normal);
    }

    #[test]
    fn tunable_selection_audit_and_cancellation_keep_exact_target() {
        let mut a = app();
        a.tunables = vec![
            dummy_tunable("kernel.max_agents", 10, 2),
            dummy_tunable("kernel.max_turns", 20, 4),
        ];

        assert_eq!(a.on_key(Key::Char('.')), None);
        assert_eq!(a.selected_tunable, 1);
        assert_eq!(
            a.on_key(Key::Char('a')),
            Some(UiAction::LoadOperatorTunableAudit {
                name: "kernel.max_turns".into(),
            })
        );
        assert_eq!(a.on_key(Key::Char('v')), None);
        assert_eq!(
            a.pending_tunable_control(),
            Some(("kernel.max_turns", 20, 4, 1, 100))
        );
        a.selected_tunable = 0;
        assert_eq!(a.on_key(Key::Esc), None);
        assert_eq!(a.mode, Mode::Normal);
        assert_eq!(a.pending_tunable_control(), None);
        assert!(a.status.contains("cancelled"));
    }

    #[test]
    fn package_install_and_run_actions_use_the_selected_public_package() {
        let mut a = app();
        assert_eq!(a.on_key(Key::Char('i')), None);
        assert_eq!(a.mode, Mode::InstallPackage);
        for character in "reviewer|^1.2".chars() {
            a.on_key(Key::Char(character));
        }
        assert_eq!(
            a.on_key(Key::Enter),
            Some(UiAction::InstallPackage {
                name: "reviewer".into(),
                requirement: "^1.2".into(),
            })
        );

        a.installed_packages = vec![
            dummy_installed_package("reviewer", "1.2.3", "sha256:reviewer"),
            dummy_installed_package("planner", "2.0.0", "sha256:planner"),
        ];
        assert_eq!(a.on_key(Key::Char('}')), None);
        assert_eq!(a.selected_package, 1);
        assert_eq!(
            a.on_key(Key::Char('P')),
            Some(UiAction::RunInstalledPackage {
                name: "planner".into(),
            })
        );
    }

    #[test]
    fn package_mutations_freeze_version_digest_and_require_exact_target() {
        let mut a = app();
        a.installed_packages = vec![
            dummy_installed_package("reviewer", "1.2.3", "sha256:reviewed-artifact"),
            dummy_installed_package("planner", "2.0.0", "sha256:other-artifact"),
        ];

        assert_eq!(a.on_key(Key::Char('b')), None);
        assert_eq!(a.mode, Mode::ConfirmPackageMutation);
        assert_eq!(
            a.pending_package_mutation(),
            Some(("rollback", "reviewer", "1.2.3", "sha256:reviewed-artifact"))
        );
        a.selected_package = 1;
        for character in "2.0.0|planner".chars() {
            a.on_key(Key::Char(character));
        }
        assert_eq!(a.on_key(Key::Enter), None);
        assert!(a.status.contains("must exactly match 1.2.3|reviewer"));
        while !a.input.is_empty() {
            a.on_key(Key::Backspace);
        }
        for character in "1.2.3|reviewer".chars() {
            a.on_key(Key::Char(character));
        }
        assert_eq!(
            a.on_key(Key::Enter),
            Some(UiAction::RollbackInstalledPackage {
                name: "reviewer".into(),
                expected_version: "1.2.3".into(),
                expected_digest: "sha256:reviewed-artifact".into(),
            })
        );

        a.selected_package = 0;
        assert_eq!(a.on_key(Key::Char('D')), None);
        assert!(a.status.contains("prevents new package runs"));
        for character in "1.2.3|reviewer".chars() {
            a.on_key(Key::Char(character));
        }
        assert_eq!(
            a.on_key(Key::Enter),
            Some(UiAction::RemoveInstalledPackage {
                name: "reviewer".into(),
                expected_version: "1.2.3".into(),
                expected_digest: "sha256:reviewed-artifact".into(),
            })
        );
    }
}
