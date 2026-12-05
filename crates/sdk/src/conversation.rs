//! Typed client of the conversation layer: threads, turns, items and
//! server-initiated requests.
//!
//! The wire carries one ordered stream per connection, so a conversation
//! uses two authenticated connections: one that the running turn's
//! [`TurnStream`] owns until `turn_completed`, and a control connection for
//! steering, interrupting and answering. [`ThreadClient`] bundles the two.
//!
//! ```no_run
//! # async fn demo() -> Result<(), starlings_sdk::SdkError> {
//! use starlings_sdk::{KernelClient, ThreadClient, ThreadStartOptions, TurnEvent, TurnOptions};
//! let control = KernelClient::connect("127.0.0.1:7777").await?;
//! let stream = KernelClient::connect("127.0.0.1:7777").await?;
//! let mut thread = ThreadClient::start(control, stream, ThreadStartOptions::default()).await?;
//! let mut turn = thread.start_turn("list the files", TurnOptions::interactive()).await?;
//! while let Some(event) = turn.next().await? {
//!     match event {
//!         TurnEvent::Request(request) => thread.approve(&request.request_id).await?,
//!         TurnEvent::Item(item) => println!("{item:?}"),
//!     }
//! }
//! # Ok(()) }
//! ```

use std::sync::{Arc, Mutex};

use kernel::conversation::{
    ClientCapabilities, ServerRequest, ServerRequestAnswer, StopReason, ThreadFile, ThreadInfo,
    ThreadSkill, TurnItem, TurnMode, TurnStatus, TurnUsage,
};
use kernel::file_checkpoints::{CheckpointId, CheckpointSummary, RewindReport, RewindScope};

/// Arguments of [`KernelClient::thread_rewind`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RewindRequest {
    /// Checkpoint to rewind to; the start of the latest turn when unset.
    pub to: Option<CheckpointId>,
    /// Files, conversation, or both (the default).
    pub scope: RewindScope,
    /// Overwrite files changed outside the checkpointed steps.
    pub force: bool,
    /// Report what would happen without changing anything.
    pub preview: bool,
}
use kernel::syscall_server::{Syscall, SyscallReply};

use crate::{unexpected, KernelClient, SdkError};

/// Arguments of [`KernelClient::thread_start`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThreadStartOptions {
    /// Attach the thread to this existing agent instead of creating one.
    pub agent_id: Option<String>,
    /// Display title.
    pub title: Option<String>,
    /// Provider of a new agent; the server's default when unset.
    pub provider: Option<String>,
    /// Permission profile of a new agent; the server's default when unset.
    pub profile: Option<String>,
}

/// Arguments of a turn.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TurnOptions {
    /// How the turn is driven.
    pub mode: TurnMode,
    /// What this client will answer.
    pub client: ClientCapabilities,
    /// Turn id; a fresh UUID when unset.
    pub turn_id: Option<String>,
    /// Run a direct turn in dry-run mode: read-only tools execute, every
    /// other call is judged by the gate and not executed.
    pub dry_run: bool,
}

impl TurnOptions {
    /// A direct turn from a client that answers questions and approvals.
    pub fn interactive() -> Self {
        Self {
            client: ClientCapabilities::interactive(),
            ..Self::default()
        }
    }

    /// A headless direct turn: questions go unanswered and a call that needs
    /// approval is reported to the model as denied.
    pub fn headless() -> Self {
        Self::default()
    }

    /// The same options in another mode.
    pub fn with_mode(mut self, mode: TurnMode) -> Self {
        self.mode = mode;
        self
    }

    /// The same options in dry-run mode (direct turns only).
    pub fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    /// The same options with an explicit turn id.
    pub fn with_turn_id(mut self, turn_id: impl Into<String>) -> Self {
        self.turn_id = Some(turn_id.into());
        self
    }
}

/// One thing a [`TurnStream`] yields.
#[derive(Debug, Clone, PartialEq)]
pub enum TurnEvent {
    /// An item of the turn.
    Item(TurnItem),
    /// The server needs an answer before the turn can go on. Answer it on
    /// the control connection ([`ThreadClient::answer`]).
    Request(ServerRequest),
}

/// How a turn ended, collected by [`TurnStream::finish`].
#[derive(Debug, Clone, PartialEq)]
pub struct TurnOutcome {
    /// Why the turn ended.
    pub stop_reason: StopReason,
    /// The final answer.
    pub content: String,
    /// Token accounting.
    pub usage: TurnUsage,
    /// The signed run receipt, when one was written.
    pub receipt_id: Option<String>,
}

enum TurnReadError {
    /// The server answered with an error; the connection is still in step.
    Refused(SdkError),
    /// The connection is lost or out of step.
    Broken(SdkError),
}

fn outcome_of(event: &TurnEvent) -> Option<TurnOutcome> {
    match event {
        TurnEvent::Item(TurnItem::TurnCompleted {
            stop_reason,
            content,
            usage,
            receipt_id,
        }) => Some(TurnOutcome {
            stop_reason: *stop_reason,
            content: content.clone(),
            usage: *usage,
            receipt_id: receipt_id.clone(),
        }),
        _ => None,
    }
}

/// Read the next frame of a turn stream, skipping keepalives.
async fn read_turn_event(
    client: &mut KernelClient,
    thread_id: &str,
    turn_id: &str,
    last_sequence: &mut Option<u64>,
) -> Result<TurnEvent, TurnReadError> {
    loop {
        let reply = match client.inner.read_reply().await {
            Ok(reply) => reply,
            Err(source) => {
                client.needs_reconnect = true;
                return Err(TurnReadError::Broken(SdkError::Transport(source)));
            }
        };
        match reply {
            SyscallReply::TurnKeepalive { .. } => continue,
            SyscallReply::TurnItem {
                thread_id: thread,
                turn_id: turn,
                sequence,
                item,
            } if thread == thread_id
                && turn == turn_id
                && last_sequence.is_none_or(|last| sequence > last) =>
            {
                *last_sequence = Some(sequence);
                return Ok(match item {
                    TurnItem::ServerRequest { request } => TurnEvent::Request(request),
                    item => TurnEvent::Item(item),
                });
            }
            SyscallReply::Error { message } => {
                return Err(TurnReadError::Refused(SdkError::Kernel(message)))
            }
            SyscallReply::TypedError {
                code,
                message,
                retryable,
            } => {
                return Err(TurnReadError::Refused(SdkError::Wire {
                    code,
                    message,
                    retryable,
                }))
            }
            other => {
                client.needs_reconnect = true;
                return Err(TurnReadError::Broken(unexpected(
                    "ordered turn item",
                    &other,
                )));
            }
        }
    }
}

type StreamSlot = Arc<Mutex<Option<KernelClient>>>;

fn slot_lock(slot: &StreamSlot) -> std::sync::MutexGuard<'_, Option<KernelClient>> {
    slot.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The ordered items of one turn. Owns its connection until the terminal
/// item has been read.
pub struct TurnStream {
    client: Option<KernelClient>,
    home: Option<StreamSlot>,
    thread_id: String,
    turn_id: String,
    last_sequence: Option<u64>,
    outcome: Option<TurnOutcome>,
}

impl TurnStream {
    /// The thread.
    pub fn thread_id(&self) -> &str {
        &self.thread_id
    }

    /// The turn.
    pub fn turn_id(&self) -> &str {
        &self.turn_id
    }

    /// Sequence number of the last item read; pass it to
    /// [`KernelClient::attach_turn`] after a lost connection.
    pub fn last_sequence(&self) -> Option<u64> {
        self.last_sequence
    }

    /// The outcome, once `turn_completed` has been read.
    pub fn outcome(&self) -> Option<&TurnOutcome> {
        self.outcome.as_ref()
    }

    fn release(&mut self) {
        if let Some(client) = self.client.take() {
            if let Some(home) = self.home.as_ref() {
                *slot_lock(home) = Some(client);
            } else {
                self.client = Some(client);
            }
        }
    }

    /// The next item or server request; `None` after `turn_completed`.
    ///
    /// Sequence numbers must increase. A gap means the server dropped live
    /// frames this client was too slow to read; `agent_message` and
    /// `turn_completed` still carry the complete text.
    pub async fn next(&mut self) -> Result<Option<TurnEvent>, SdkError> {
        if self.outcome.is_some() {
            return Ok(None);
        }
        let Some(client) = self.client.as_mut() else {
            return Ok(None);
        };
        match read_turn_event(
            client,
            &self.thread_id,
            &self.turn_id,
            &mut self.last_sequence,
        )
        .await
        {
            Ok(event) => {
                if let Some(outcome) = outcome_of(&event) {
                    self.outcome = Some(outcome);
                    self.release();
                }
                Ok(Some(event))
            }
            Err(TurnReadError::Refused(error)) => {
                self.release();
                Err(error)
            }
            // The turn keeps running on the server. Reconnect and
            // `attach_turn` with `last_sequence` to follow it again.
            Err(TurnReadError::Broken(error)) => {
                self.client = None;
                Err(error)
            }
        }
    }

    /// Read to the end of a turn that needs no answers and return its
    /// outcome and items. A server request is returned as an error: use
    /// [`next`](Self::next) for interactive turns.
    pub async fn finish(mut self) -> Result<(TurnOutcome, Vec<TurnItem>), SdkError> {
        let mut items = Vec::new();
        while let Some(event) = self.next().await? {
            match event {
                TurnEvent::Item(item) => items.push(item),
                TurnEvent::Request(request) => {
                    return Err(SdkError::Configuration(format!(
                        "the turn raised a {} request; read it with TurnStream::next and answer it",
                        request.body.kind()
                    )))
                }
            }
        }
        let outcome = self.outcome.take().ok_or_else(|| {
            SdkError::Configuration("the turn stream ended without a terminal item".into())
        })?;
        Ok((outcome, items))
    }

    /// The connection, once the turn has completed (and the stream was not
    /// started through a [`ThreadClient`], which takes it back itself).
    pub fn into_client(mut self) -> Option<KernelClient> {
        self.outcome.as_ref()?;
        self.client.take()
    }
}

impl KernelClient {
    async fn thread_reply(&mut self, call: Syscall) -> Result<ThreadInfo, SdkError> {
        match self.call(call).await? {
            SyscallReply::Thread { thread } => Ok(thread),
            other => Err(unexpected("Thread", &other)),
        }
    }

    /// Start a thread: a conversation with an agent.
    pub async fn thread_start(
        &mut self,
        options: ThreadStartOptions,
    ) -> Result<ThreadInfo, SdkError> {
        self.thread_reply(Syscall::ThreadStart {
            agent_id: options.agent_id,
            title: options.title,
            provider: options.provider,
            profile: options.profile,
        })
        .await
    }

    /// Describe a thread, its current turn and its pending server requests.
    pub async fn thread_resume(
        &mut self,
        thread_id: impl Into<String>,
    ) -> Result<ThreadInfo, SdkError> {
        self.thread_reply(Syscall::ThreadResume {
            thread_id: thread_id.into(),
        })
        .await
    }

    /// Fork a thread into a new agent with a copy of the conversation.
    pub async fn thread_fork(
        &mut self,
        thread_id: impl Into<String>,
        title: Option<String>,
    ) -> Result<ThreadInfo, SdkError> {
        self.thread_reply(Syscall::ThreadFork {
            thread_id: thread_id.into(),
            title,
        })
        .await
    }

    /// Compact a thread's conversation now, between turns: older messages
    /// are spilled losslessly and summarised by the agent's model, with an
    /// optional focus. Refused while a turn is running.
    pub async fn thread_compact(
        &mut self,
        thread_id: impl Into<String>,
        focus: Option<String>,
    ) -> Result<kernel::execution::CompactionReport, SdkError> {
        match self
            .call(Syscall::ThreadCompact {
                thread_id: thread_id.into(),
                focus,
            })
            .await?
        {
            SyscallReply::ThreadCompacted { report } => Ok(report),
            other => Err(unexpected("ThreadCompacted", &other)),
        }
    }

    /// List the threads visible to this connection.
    pub async fn thread_list(&mut self) -> Result<Vec<ThreadInfo>, SdkError> {
        match self.call(Syscall::ThreadList).await? {
            SyscallReply::Threads { threads } => Ok(threads),
            other => Err(unexpected("Threads", &other)),
        }
    }

    /// Queue a user message for the running turn. Returns whether the turn
    /// took it.
    pub async fn turn_steer(
        &mut self,
        thread_id: impl Into<String>,
        turn_id: impl Into<String>,
        text: impl Into<String>,
    ) -> Result<bool, SdkError> {
        match self
            .call(Syscall::TurnSteer {
                thread_id: thread_id.into(),
                turn_id: turn_id.into(),
                text: text.into(),
            })
            .await?
        {
            SyscallReply::TurnControl { accepted } => Ok(accepted),
            other => Err(unexpected("TurnControl", &other)),
        }
    }

    /// Stop the running or waiting turn. Returns whether a turn was stopped.
    pub async fn turn_interrupt(
        &mut self,
        thread_id: impl Into<String>,
        turn_id: impl Into<String>,
    ) -> Result<bool, SdkError> {
        match self
            .call(Syscall::TurnInterrupt {
                thread_id: thread_id.into(),
                turn_id: turn_id.into(),
            })
            .await?
        {
            SyscallReply::TurnControl { accepted } => Ok(accepted),
            other => Err(unexpected("TurnControl", &other)),
        }
    }

    /// Status of the thread's current or most recent turn.
    pub async fn turn_status(
        &mut self,
        thread_id: impl Into<String>,
    ) -> Result<Option<TurnStatus>, SdkError> {
        match self
            .call(Syscall::TurnStatus {
                thread_id: thread_id.into(),
            })
            .await?
        {
            SyscallReply::TurnStatus { turn } => Ok(turn),
            other => Err(unexpected("TurnStatus", &other)),
        }
    }

    /// Answer a server request. Returns how it was resolved. A request is
    /// answered at most once; a second answer is refused.
    pub async fn answer_server_request(
        &mut self,
        thread_id: impl Into<String>,
        request_id: impl Into<String>,
        answer: ServerRequestAnswer,
    ) -> Result<String, SdkError> {
        match self
            .call(Syscall::ServerRequestAnswer {
                thread_id: thread_id.into(),
                request_id: request_id.into(),
                answer,
            })
            .await?
        {
            SyscallReply::ServerRequestAnswered { resolution, .. } => Ok(resolution),
            other => Err(unexpected("ServerRequestAnswered", &other)),
        }
    }

    /// List a thread's session documents.
    pub async fn thread_files(
        &mut self,
        thread_id: impl Into<String>,
    ) -> Result<Vec<ThreadFile>, SdkError> {
        match self
            .call(Syscall::ThreadFilesList {
                thread_id: thread_id.into(),
            })
            .await?
        {
            SyscallReply::ThreadFiles { files } => Ok(files),
            other => Err(unexpected("ThreadFiles", &other)),
        }
    }

    /// Read one session document.
    pub async fn thread_file(
        &mut self,
        thread_id: impl Into<String>,
        name: impl Into<String>,
    ) -> Result<(ThreadFile, String), SdkError> {
        match self
            .call(Syscall::ThreadFilesRead {
                thread_id: thread_id.into(),
                name: name.into(),
            })
            .await?
        {
            SyscallReply::ThreadFile { file, content } => Ok((file, content)),
            other => Err(unexpected("ThreadFile", &other)),
        }
    }

    /// List a thread's live session approval rules.
    pub async fn approval_rules(
        &mut self,
        thread_id: impl Into<String>,
    ) -> Result<Vec<crate::ApprovalRule>, SdkError> {
        match self
            .call(Syscall::ApprovalRulesList {
                thread_id: thread_id.into(),
            })
            .await?
        {
            SyscallReply::ApprovalRules { rules } => Ok(rules),
            other => Err(unexpected("ApprovalRules", &other)),
        }
    }

    /// Revoke one session approval rule of a thread. Returns whether the
    /// thread held it.
    pub async fn revoke_approval_rule(
        &mut self,
        thread_id: impl Into<String>,
        rule_id: impl Into<String>,
    ) -> Result<bool, SdkError> {
        match self
            .call(Syscall::ApprovalRuleRevoke {
                thread_id: thread_id.into(),
                rule_id: rule_id.into(),
            })
            .await?
        {
            SyscallReply::ApprovalRuleRevoked { revoked } => Ok(revoked),
            other => Err(unexpected("ApprovalRuleRevoked", &other)),
        }
    }

    /// The file checkpoints of a thread's conversation, oldest first.
    pub async fn thread_checkpoints(
        &mut self,
        thread_id: impl Into<String>,
    ) -> Result<Vec<CheckpointSummary>, SdkError> {
        match self
            .call(Syscall::ThreadCheckpointsList {
                thread_id: thread_id.into(),
            })
            .await?
        {
            SyscallReply::ThreadCheckpoints { checkpoints } => Ok(checkpoints),
            other => Err(unexpected("ThreadCheckpoints", &other)),
        }
    }

    /// Rewind a thread's files and/or conversation. Refused while a turn
    /// runs, and for anyone but the thread's owner, a tenant administrator
    /// or the system operator.
    pub async fn thread_rewind(
        &mut self,
        thread_id: impl Into<String>,
        request: RewindRequest,
    ) -> Result<RewindReport, SdkError> {
        match self
            .call(Syscall::ThreadRewind {
                thread_id: thread_id.into(),
                to: request.to.map(|id| id.0),
                scope: request.scope,
                force: request.force,
                preview: request.preview,
            })
            .await?
        {
            SyscallReply::ThreadRewound { report } => Ok(report),
            other => Err(unexpected("ThreadRewound", &other)),
        }
    }

    /// Undo a thread's latest checkpointed step (files).
    pub async fn thread_undo(
        &mut self,
        thread_id: impl Into<String>,
        force: bool,
        preview: bool,
    ) -> Result<RewindReport, SdkError> {
        match self
            .call(Syscall::ThreadUndo {
                thread_id: thread_id.into(),
                force,
                preview,
            })
            .await?
        {
            SyscallReply::ThreadRewound { report } => Ok(report),
            other => Err(unexpected("ThreadRewound", &other)),
        }
    }

    /// What the syscall gate would do with one tool call of the thread's
    /// agent: `{would, read_only, resource, capabilities_required}`.
    /// Nothing executes.
    pub async fn thread_dry_run_tool(
        &mut self,
        thread_id: impl Into<String>,
        tool: impl Into<String>,
        arguments: serde_json::Value,
    ) -> Result<serde_json::Value, SdkError> {
        match self
            .call(Syscall::ThreadDryRunTool {
                thread_id: thread_id.into(),
                tool: tool.into(),
                arguments,
            })
            .await?
        {
            SyscallReply::ToolDryRun { verdict } => Ok(verdict),
            other => Err(unexpected("ToolDryRun", &other)),
        }
    }

    /// The skills that apply to a thread's agent.
    pub async fn thread_skills(
        &mut self,
        thread_id: impl Into<String>,
    ) -> Result<Vec<ThreadSkill>, SdkError> {
        match self
            .call(Syscall::ThreadSkillsList {
                thread_id: thread_id.into(),
            })
            .await?
        {
            SyscallReply::ThreadSkills { skills } => Ok(skills),
            other => Err(unexpected("ThreadSkills", &other)),
        }
    }

    /// Enable or disable a skill that applies to a thread's agent. `scope`
    /// (`global`, `project:KEY`, `agent:UUID`) is needed only when the name
    /// exists in several scopes.
    pub async fn thread_skill_set_enabled(
        &mut self,
        thread_id: impl Into<String>,
        name: impl Into<String>,
        scope: Option<String>,
        enabled: bool,
    ) -> Result<ThreadSkill, SdkError> {
        match self
            .call(Syscall::ThreadSkillSet {
                thread_id: thread_id.into(),
                name: name.into(),
                scope,
                enabled,
            })
            .await?
        {
            SyscallReply::ThreadSkill { skill } => Ok(skill),
            other => Err(unexpected("ThreadSkill", &other)),
        }
    }

    async fn open_turn_stream(
        mut self,
        call: Syscall,
        thread_id: String,
        turn_id: String,
        after_sequence: Option<u64>,
        home: Option<StreamSlot>,
    ) -> Result<TurnStream, (SdkError, Option<KernelClient>)> {
        if let Err(error) = self.ensure_connected().await {
            return Err((error, Some(self)));
        }
        if let Err(source) = self.inner.send(&call).await {
            self.needs_reconnect = true;
            let error = if matches!(call, Syscall::TurnStart { .. }) && self.reconnect.is_some() {
                SdkError::IndeterminateMutation {
                    operation: "conversation turn",
                    source,
                }
            } else {
                SdkError::Transport(source)
            };
            return Err((error, Some(self)));
        }
        Ok(TurnStream {
            client: Some(self),
            home,
            thread_id,
            turn_id,
            last_sequence: after_sequence,
            outcome: None,
        })
    }

    /// Run one turn on this connection, calling `on_event` for every item
    /// and server request, and return its outcome. This is
    /// [`start_turn`](Self::start_turn) for a caller that keeps the
    /// connection borrowed; answers still go over another connection.
    ///
    /// If the connection is lost the turn keeps running on the server:
    /// reconnect and call [`follow_turn`](Self::follow_turn) with the last
    /// sequence seen.
    pub async fn run_turn<F>(
        &mut self,
        thread_id: impl Into<String>,
        input: impl Into<String>,
        options: TurnOptions,
        on_event: F,
    ) -> Result<TurnOutcome, SdkError>
    where
        F: FnMut(u64, &TurnEvent),
    {
        let thread_id = thread_id.into();
        let turn_id = options
            .turn_id
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let call = Syscall::TurnStart {
            thread_id: thread_id.clone(),
            turn_id: turn_id.clone(),
            input: input.into(),
            mode: options.mode,
            client: options.client,
            dry_run: options.dry_run,
        };
        self.drive_turn(call, &thread_id, &turn_id, None, on_event)
            .await
    }

    /// [`attach_turn`](Self::attach_turn) for a caller that keeps the
    /// connection borrowed: replay the turn after `after_sequence` and
    /// follow it to its end.
    pub async fn follow_turn<F>(
        &mut self,
        thread_id: impl Into<String>,
        turn_id: impl Into<String>,
        after_sequence: Option<u64>,
        on_event: F,
    ) -> Result<TurnOutcome, SdkError>
    where
        F: FnMut(u64, &TurnEvent),
    {
        let thread_id = thread_id.into();
        let turn_id = turn_id.into();
        let call = Syscall::TurnAttach {
            thread_id: thread_id.clone(),
            turn_id: turn_id.clone(),
            after_sequence,
        };
        self.drive_turn(call, &thread_id, &turn_id, after_sequence, on_event)
            .await
    }

    async fn drive_turn<F>(
        &mut self,
        call: Syscall,
        thread_id: &str,
        turn_id: &str,
        mut last_sequence: Option<u64>,
        mut on_event: F,
    ) -> Result<TurnOutcome, SdkError>
    where
        F: FnMut(u64, &TurnEvent),
    {
        self.ensure_connected().await?;
        if let Err(source) = self.inner.send(&call).await {
            self.needs_reconnect = true;
            return Err(
                if matches!(call, Syscall::TurnStart { .. }) && self.reconnect.is_some() {
                    SdkError::IndeterminateMutation {
                        operation: "conversation turn",
                        source,
                    }
                } else {
                    SdkError::Transport(source)
                },
            );
        }
        loop {
            match read_turn_event(self, thread_id, turn_id, &mut last_sequence).await {
                Ok(event) => {
                    on_event(last_sequence.unwrap_or_default(), &event);
                    if let Some(outcome) = outcome_of(&event) {
                        return Ok(outcome);
                    }
                }
                Err(TurnReadError::Refused(error) | TurnReadError::Broken(error)) => {
                    return Err(error)
                }
            }
        }
    }

    /// Start a turn on this connection and return its item stream. The
    /// connection belongs to the stream until `turn_completed`; steer,
    /// interrupt and answer from another connection.
    ///
    /// A request the server refuses (authorization, an unknown thread, a
    /// turn already in progress) is reported by the first
    /// [`TurnStream::next`].
    pub async fn start_turn(
        self,
        thread_id: impl Into<String>,
        input: impl Into<String>,
        options: TurnOptions,
    ) -> Result<TurnStream, SdkError> {
        let thread_id = thread_id.into();
        let turn_id = options
            .turn_id
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let call = Syscall::TurnStart {
            thread_id: thread_id.clone(),
            turn_id: turn_id.clone(),
            input: input.into(),
            mode: options.mode,
            client: options.client,
            dry_run: options.dry_run,
        };
        self.open_turn_stream(call, thread_id, turn_id, None, None)
            .await
            .map_err(|(error, _)| error)
    }

    /// Re-attach to a turn after a lost connection. Items after
    /// `after_sequence` are delivered again, including a pending server
    /// request, followed by live ones.
    pub async fn attach_turn(
        self,
        thread_id: impl Into<String>,
        turn_id: impl Into<String>,
        after_sequence: Option<u64>,
    ) -> Result<TurnStream, SdkError> {
        let thread_id = thread_id.into();
        let turn_id = turn_id.into();
        let call = Syscall::TurnAttach {
            thread_id: thread_id.clone(),
            turn_id: turn_id.clone(),
            after_sequence,
        };
        self.open_turn_stream(call, thread_id, turn_id, after_sequence, None)
            .await
            .map_err(|(error, _)| error)
    }
}

/// A thread driven over two connections: one for the running turn's stream,
/// one for control.
pub struct ThreadClient {
    info: ThreadInfo,
    control: KernelClient,
    stream: StreamSlot,
    turn_id: Option<String>,
}

impl ThreadClient {
    fn new(info: ThreadInfo, control: KernelClient, stream: KernelClient) -> Self {
        Self {
            info,
            control,
            stream: Arc::new(Mutex::new(Some(stream))),
            turn_id: None,
        }
    }

    /// Start a thread. `control` and `stream` are two connections to the
    /// same server, authenticated as the same principal.
    pub async fn start(
        mut control: KernelClient,
        stream: KernelClient,
        options: ThreadStartOptions,
    ) -> Result<Self, SdkError> {
        let info = control.thread_start(options).await?;
        Ok(Self::new(info, control, stream))
    }

    /// Resume an existing thread. [`info`](Self::info) lists the requests
    /// that are waiting for an answer; [`attach_turn`](Self::attach_turn)
    /// follows a turn that is still in progress.
    pub async fn resume(
        mut control: KernelClient,
        stream: KernelClient,
        thread_id: impl Into<String>,
    ) -> Result<Self, SdkError> {
        let info = control.thread_resume(thread_id).await?;
        let turn_id = info.turn.as_ref().map(|turn| turn.turn_id.clone());
        let mut thread = Self::new(info, control, stream);
        thread.turn_id = turn_id;
        Ok(thread)
    }

    /// Fork this thread; the fork is driven over the given connections.
    pub async fn fork(
        &mut self,
        control: KernelClient,
        stream: KernelClient,
        title: Option<String>,
    ) -> Result<Self, SdkError> {
        let info = self
            .control
            .thread_fork(self.info.thread_id.clone(), title)
            .await?;
        Ok(Self::new(info, control, stream))
    }

    /// Compact this thread's conversation now (see
    /// [`KernelClient::thread_compact`]).
    pub async fn compact(
        &mut self,
        focus: Option<String>,
    ) -> Result<kernel::execution::CompactionReport, SdkError> {
        self.control
            .thread_compact(self.info.thread_id.clone(), focus)
            .await
    }

    /// The thread as last described by the server.
    pub fn info(&self) -> &ThreadInfo {
        &self.info
    }

    /// The thread id.
    pub fn thread_id(&self) -> &str {
        &self.info.thread_id
    }

    /// The id of the turn started or attached most recently.
    pub fn turn_id(&self) -> Option<&str> {
        self.turn_id.as_deref()
    }

    /// The control connection, for other kernel operations on the thread's
    /// agent (memory, receipts, …).
    pub fn control(&mut self) -> &mut KernelClient {
        &mut self.control
    }

    /// Replace the stream connection after it was lost mid-turn.
    pub fn replace_stream_connection(&mut self, stream: KernelClient) {
        *slot_lock(&self.stream) = Some(stream);
    }

    fn take_stream(&self) -> Result<KernelClient, SdkError> {
        slot_lock(&self.stream).take().ok_or_else(|| {
            SdkError::Configuration(
                "the stream connection is in use by a turn that has not completed; read that turn to its end or call replace_stream_connection".into(),
            )
        })
    }

    async fn open(
        &mut self,
        call: Syscall,
        turn_id: String,
        after_sequence: Option<u64>,
    ) -> Result<TurnStream, SdkError> {
        let client = self.take_stream()?;
        match client
            .open_turn_stream(
                call,
                self.info.thread_id.clone(),
                turn_id.clone(),
                after_sequence,
                Some(Arc::clone(&self.stream)),
            )
            .await
        {
            Ok(stream) => {
                self.turn_id = Some(turn_id);
                Ok(stream)
            }
            Err((error, client)) => {
                *slot_lock(&self.stream) = client;
                Err(error)
            }
        }
    }

    /// Start a turn with user input and return its stream of typed items
    /// and server requests.
    pub async fn start_turn(
        &mut self,
        input: impl Into<String>,
        options: TurnOptions,
    ) -> Result<TurnStream, SdkError> {
        let turn_id = options
            .turn_id
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let call = Syscall::TurnStart {
            thread_id: self.info.thread_id.clone(),
            turn_id: turn_id.clone(),
            input: input.into(),
            mode: options.mode,
            client: options.client,
            dry_run: options.dry_run,
        };
        self.open(call, turn_id, None).await
    }

    /// Follow a turn again after a lost connection (or after
    /// [`resume`](Self::resume)). A pending server request is delivered
    /// again.
    pub async fn attach_turn(
        &mut self,
        turn_id: impl Into<String>,
        after_sequence: Option<u64>,
    ) -> Result<TurnStream, SdkError> {
        let turn_id = turn_id.into();
        let call = Syscall::TurnAttach {
            thread_id: self.info.thread_id.clone(),
            turn_id: turn_id.clone(),
            after_sequence,
        };
        self.open(call, turn_id, after_sequence).await
    }

    /// Refresh [`info`](Self::info) from the server.
    pub async fn refresh(&mut self) -> Result<&ThreadInfo, SdkError> {
        self.info = self
            .control
            .thread_resume(self.info.thread_id.clone())
            .await?;
        Ok(&self.info)
    }

    fn current_turn(&self) -> Result<String, SdkError> {
        self.turn_id.clone().ok_or_else(|| {
            SdkError::Configuration("no turn has been started on this thread".into())
        })
    }

    /// Queue a user message for the running turn.
    pub async fn steer(&mut self, text: impl Into<String>) -> Result<bool, SdkError> {
        let turn_id = self.current_turn()?;
        self.control
            .turn_steer(self.info.thread_id.clone(), turn_id, text)
            .await
    }

    /// Stop the running or waiting turn.
    pub async fn interrupt(&mut self) -> Result<bool, SdkError> {
        let turn_id = self.current_turn()?;
        self.control
            .turn_interrupt(self.info.thread_id.clone(), turn_id)
            .await
    }

    /// Status of the current or most recent turn.
    pub async fn status(&mut self) -> Result<Option<TurnStatus>, SdkError> {
        self.control.turn_status(self.info.thread_id.clone()).await
    }

    /// The thread's file checkpoints, oldest first.
    pub async fn checkpoints(&mut self) -> Result<Vec<CheckpointSummary>, SdkError> {
        self.control
            .thread_checkpoints(self.info.thread_id.clone())
            .await
    }

    /// Rewind the thread's files and/or conversation.
    pub async fn rewind(&mut self, request: RewindRequest) -> Result<RewindReport, SdkError> {
        self.control
            .thread_rewind(self.info.thread_id.clone(), request)
            .await
    }

    /// Undo the thread's latest checkpointed step (files).
    pub async fn undo(&mut self, force: bool) -> Result<RewindReport, SdkError> {
        self.control
            .thread_undo(self.info.thread_id.clone(), force, false)
            .await
    }

    /// What the gate would do with one tool call of the thread's agent.
    pub async fn dry_run_tool(
        &mut self,
        tool: impl Into<String>,
        arguments: serde_json::Value,
    ) -> Result<serde_json::Value, SdkError> {
        self.control
            .thread_dry_run_tool(self.info.thread_id.clone(), tool, arguments)
            .await
    }

    /// The skills that apply to the thread's agent.
    pub async fn skills(&mut self) -> Result<Vec<ThreadSkill>, SdkError> {
        self.control
            .thread_skills(self.info.thread_id.clone())
            .await
    }

    /// Enable or disable a skill that applies to the thread's agent.
    pub async fn set_skill_enabled(
        &mut self,
        name: impl Into<String>,
        scope: Option<String>,
        enabled: bool,
    ) -> Result<ThreadSkill, SdkError> {
        self.control
            .thread_skill_set_enabled(self.info.thread_id.clone(), name, scope, enabled)
            .await
    }

    /// Answer a server request.
    pub async fn answer(
        &mut self,
        request_id: &str,
        answer: ServerRequestAnswer,
    ) -> Result<String, SdkError> {
        self.control
            .answer_server_request(self.info.thread_id.clone(), request_id, answer)
            .await
    }

    /// Answer a `user_question`.
    pub async fn answer_question(
        &mut self,
        request_id: &str,
        text: impl Into<String>,
    ) -> Result<(), SdkError> {
        self.answer(
            request_id,
            ServerRequestAnswer::Answer { text: text.into() },
        )
        .await
        .map(|_| ())
    }

    /// Approve a `tool_approval` or `plan_approval`.
    pub async fn approve(&mut self, request_id: &str) -> Result<(), SdkError> {
        self.answer(request_id, ServerRequestAnswer::Approve)
            .await
            .map(|_| ())
    }

    /// Deny a `tool_approval`.
    pub async fn deny(&mut self, request_id: &str, reason: Option<String>) -> Result<(), SdkError> {
        self.answer(request_id, ServerRequestAnswer::Deny { reason })
            .await
            .map(|_| ())
    }

    /// Send a `plan_approval` back for another plan.
    pub async fn request_changes(
        &mut self,
        request_id: &str,
        feedback: impl Into<String>,
    ) -> Result<(), SdkError> {
        self.answer(
            request_id,
            ServerRequestAnswer::RequestChanges {
                feedback: feedback.into(),
            },
        )
        .await
        .map(|_| ())
    }

    /// Reject a `plan_approval`.
    pub async fn reject(&mut self, request_id: &str) -> Result<(), SdkError> {
        self.answer(request_id, ServerRequestAnswer::Reject)
            .await
            .map(|_| ())
    }

    /// List the thread's session documents.
    pub async fn files(&mut self) -> Result<Vec<ThreadFile>, SdkError> {
        self.control.thread_files(self.info.thread_id.clone()).await
    }

    /// Read one session document.
    pub async fn read_file(&mut self, name: &str) -> Result<(ThreadFile, String), SdkError> {
        self.control
            .thread_file(self.info.thread_id.clone(), name)
            .await
    }
    /// Approve a `tool_approval` for the rest of the session with `rule`.
    /// Later calls of the same tool on this thread that the rule covers run
    /// without asking. Only requests that carry a `session_rule` offer
    /// accept this answer.
    pub async fn approve_for_session(
        &mut self,
        request_id: &str,
        rule: crate::SessionRuleRequest,
    ) -> Result<(), SdkError> {
        self.answer(
            request_id,
            ServerRequestAnswer::ApproveSession {
                rule,
                approved_by: String::new(),
            },
        )
        .await
        .map(|_| ())
    }

    /// This thread's live session approval rules.
    pub async fn approval_rules(&mut self) -> Result<Vec<crate::ApprovalRule>, SdkError> {
        self.control
            .approval_rules(self.info.thread_id.clone())
            .await
    }

    /// Revoke one of this thread's session approval rules.
    pub async fn revoke_approval_rule(&mut self, rule_id: &str) -> Result<bool, SdkError> {
        self.control
            .revoke_approval_rule(self.info.thread_id.clone(), rule_id)
            .await
    }
}
