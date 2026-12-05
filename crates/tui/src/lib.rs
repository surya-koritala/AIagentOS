//! `starlings-tui` — Rust terminal UI for Starlings.
//!
//! The library exposes the render-free [`app`] state machine (so it can be
//! unit/integration tested); the `starlings-tui` binary (`src/main.rs`) wires it to
//! a terminal and the kernel syscall server.

use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use starlings_sdk::{
    ConnectionProfile, KernelClient, MessageResult, MessageStreamEvent, SdkError,
    ServerRequestAnswer, ThreadStartOptions, TurnEvent, TurnOptions, TurnOutcome,
};
use tokio::sync::Mutex;

pub mod app;
pub mod conversation;

/// The TUI's typed connection to the public syscall service.
///
/// Keeping connection and authentication here makes the render-free UI usable
/// against protected servers and gives conformance tests the exact same entry
/// path as the binary.
pub struct TuiClient {
    inner: KernelClient,
    messages: TuiMessageClient,
}

/// Cloneable message-stream handle backed by two dedicated public-wire
/// connections: one for the ordered stream and one for exact cancellation.
///
/// The ordinary [`TuiClient`] connection therefore remains available for
/// refreshes and lifecycle/operator actions while one turn is active.
#[derive(Clone)]
pub struct TuiMessageClient {
    stream: Arc<Mutex<KernelClient>>,
    cancellation: Arc<Mutex<KernelClient>>,
}

impl TuiClient {
    /// Connect to `addr` and optionally authenticate before the first refresh.
    pub async fn connect(addr: &str, token: Option<&str>) -> Result<Self, SdkError> {
        Self::connect_profile(&ConnectionProfile::plaintext(addr), token).await
    }

    pub async fn connect_profile(
        profile: &ConnectionProfile,
        token: Option<&str>,
    ) -> Result<Self, SdkError> {
        let (inner, stream, cancellation) = tokio::try_join!(
            profile.connect(token),
            profile.connect(token),
            profile.connect(token)
        )?;
        Ok(Self {
            inner,
            messages: TuiMessageClient {
                stream: Arc::new(Mutex::new(stream)),
                cancellation: Arc::new(Mutex::new(cancellation)),
            },
        })
    }

    pub async fn rotate_auth(&mut self, token: impl Into<String>) -> Result<(), SdkError> {
        let token = token.into();
        self.inner.authenticate(token.clone()).await?;
        self.messages
            .stream
            .lock()
            .await
            .authenticate(token.clone())
            .await?;
        self.messages
            .cancellation
            .lock()
            .await
            .authenticate(token)
            .await
    }

    pub fn message_client(&self) -> TuiMessageClient {
        self.messages.clone()
    }
}

impl TuiMessageClient {
    /// Drive one ordered turn on the dedicated stream connection.
    pub async fn send_message_stream<F>(
        &self,
        request_id: impl Into<String>,
        agent_id: impl Into<String>,
        message: impl Into<String>,
        on_event: F,
    ) -> Result<MessageResult, SdkError>
    where
        F: FnMut(&MessageStreamEvent),
    {
        self.stream
            .lock()
            .await
            .send_message_stream(request_id, agent_id, message, on_event)
            .await
    }

    /// Run one conversation turn on the dedicated stream connection. The
    /// thread is started on the agent first (idempotent), over the control
    /// connection, so the stream connection carries only the turn.
    pub async fn run_turn<F>(
        &self,
        agent_id: impl Into<String>,
        input: impl Into<String>,
        options: TurnOptions,
        mut on_event: F,
    ) -> Result<TurnOutcome, SdkError>
    where
        F: FnMut(&TurnEvent),
    {
        let agent_id = agent_id.into();
        self.cancellation
            .lock()
            .await
            .thread_start(ThreadStartOptions {
                agent_id: Some(agent_id.clone()),
                ..ThreadStartOptions::default()
            })
            .await?;
        self.stream
            .lock()
            .await
            .run_turn(agent_id, input, options, move |_, event| on_event(event))
            .await
    }

    /// Run an operator command on a thread over the control connection and
    /// render its result as transcript lines. The thread is started on the
    /// agent first (idempotent), as for a turn.
    pub async fn run_command(
        &self,
        thread_id: impl Into<String>,
        command: conversation::ThreadCommand,
    ) -> Result<Vec<String>, SdkError> {
        use conversation::{render_checkpoints, render_rewind, render_skills, ThreadCommand};
        let thread_id = thread_id.into();
        let mut control = self.cancellation.lock().await;
        control
            .thread_start(ThreadStartOptions {
                agent_id: Some(thread_id.clone()),
                ..ThreadStartOptions::default()
            })
            .await?;
        Ok(match command {
            ThreadCommand::Checkpoints => {
                render_checkpoints(&control.thread_checkpoints(thread_id).await?)
            }
            ThreadCommand::Rewind { to, scope, force } => render_rewind(
                &control
                    .thread_rewind(
                        thread_id,
                        starlings_sdk::RewindRequest {
                            to,
                            scope,
                            force,
                            preview: false,
                        },
                    )
                    .await?,
            ),
            ThreadCommand::Undo { force } => {
                render_rewind(&control.thread_undo(thread_id, force, false).await?)
            }
            ThreadCommand::Skills => render_skills(&control.thread_skills(thread_id).await?),
            ThreadCommand::SetSkill {
                name,
                scope,
                enabled,
            } => render_skills(&[control
                .thread_skill_set_enabled(thread_id, name, scope, enabled)
                .await?]),
        })
    }

    /// Answer a server request over the control connection.
    pub async fn answer_request(
        &self,
        thread_id: impl Into<String>,
        request_id: impl Into<String>,
        answer: ServerRequestAnswer,
    ) -> Result<String, SdkError> {
        self.cancellation
            .lock()
            .await
            .answer_server_request(thread_id, request_id, answer)
            .await
    }

    /// Queue a message for the running turn over the control connection.
    pub async fn steer_turn(
        &self,
        thread_id: impl Into<String>,
        turn_id: impl Into<String>,
        text: impl Into<String>,
    ) -> Result<bool, SdkError> {
        self.cancellation
            .lock()
            .await
            .turn_steer(thread_id, turn_id, text)
            .await
    }

    /// Stop the running or waiting turn over the control connection.
    pub async fn interrupt_turn(
        &self,
        thread_id: impl Into<String>,
        turn_id: impl Into<String>,
    ) -> Result<bool, SdkError> {
        self.cancellation
            .lock()
            .await
            .turn_interrupt(thread_id, turn_id)
            .await
    }

    /// Cooperatively cancel one exact stream without taking the stream lock.
    pub async fn cancel_request(
        &self,
        request_id: impl Into<String>,
        agent_id: impl Into<String>,
    ) -> Result<bool, SdkError> {
        self.cancellation
            .lock()
            .await
            .cancel_request(request_id, agent_id)
            .await
    }
}

impl Deref for TuiClient {
    type Target = KernelClient;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for TuiClient {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

/// What the terminal UI can do, for the parity matrix (`docs/PARITY.md`).
pub fn surface_capabilities() -> starlings_sdk::parity::SurfaceCapabilities {
    use starlings_sdk::parity::{Feature, Support, SurfaceCapabilities, UnbuiltReasons};
    SurfaceCapabilities::new(
        "TUI",
        "starlings-tui",
        "`starlings-tui`, a wire client of `starlings-server`; covered by the reducer tests in `crates/tui/src/conversation.rs` and `crates/harness-server/tests/tui.rs`",
    )
    .with(Feature::Streaming, Support::Supported)
    .with(Feature::Interrupt, Support::Supported)
    .with(
        Feature::Steering,
        Support::Partial("direct turns only, as on the server"),
    )
    .with(Feature::UserQuestions, Support::Supported)
    .with(Feature::ToolApprovals, Support::Supported)
    .with(
        Feature::PlanMode,
        Support::Partial("plans and reports are shown and decided in the conversation view; session files are not browsable"),
    )
    .with(Feature::SubagentVisibility, Support::Supported)
    .with(
        Feature::MemoryCommands,
        Support::Pending("no memory view; use `starlingsctl memory`"),
    )
    .with(
        Feature::Receipts,
        Support::Partial("a turn's receipt id is shown; listing and verifying is `starlingsctl receipts`"),
    )
    .with_unbuilt(UnbuiltReasons::NOT_CALLED_YET)
    .with(Feature::Rewind, Support::Supported)
    .with(Feature::DryRun, Support::Supported)
    .with(
        Feature::Compaction,
        Support::Partial("automatic compaction is shown as a note in the conversation view; the TUI has no `/compact` command, so compacting by hand is `thread_compact` through the SDK"),
    )
    .with(
        Feature::Skills,
        Support::Partial(starlings_sdk::parity::SKILLS_OVER_THE_WIRE),
    )
    .with(
        Feature::SessionApprovalRules,
        Support::Partial("`s` at an approval prompt installs the rule the server suggests; the prefix cannot be edited and rules are not listed in the TUI"),
    )
}
