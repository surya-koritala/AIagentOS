//! In-process use of a [`ConversationHub`]: the same threads, turns and
//! server requests a wire client gets, called as the trusted local operator.
//!
//! This is how the surfaces that boot their own kernel (the `starlings` CLI,
//! `starlings acp`) run on the single runtime instead of building an
//! executor of their own.

use kernel::conversation::ThreadSkill;
use kernel::conversation::{
    ClientCapabilities, ConversationCaller, ConversationError, ConversationHost,
    ConversationRequest, ConversationResponse, ServerRequest, ServerRequestAnswer, StopReason,
    ThreadFile, ThreadInfo, TurnFrame, TurnItem, TurnMode, TurnOpen, TurnStatus, TurnUsage,
};
use kernel::file_checkpoints::{
    CheckpointId, CheckpointSummary, RewindOptions, RewindReport, RewindScope,
};
use kernel::AgentId;
use tokio::sync::mpsc;

use crate::ConversationHub;

fn unexpected(response: ConversationResponse) -> ConversationError {
    ConversationError::unavailable(format!(
        "the conversation host returned an unexpected response: {response:?}"
    ))
}

/// One event of a [`LocalTurn`].
#[derive(Debug, Clone, PartialEq)]
pub enum LocalEvent {
    /// An item of the turn.
    Item(TurnItem),
    /// The turn waits for an answer; give it with
    /// [`ConversationHub::answer`].
    Request(ServerRequest),
}

/// How a turn ended.
#[derive(Debug, Clone, PartialEq)]
pub struct LocalOutcome {
    /// Why the turn ended.
    pub stop_reason: StopReason,
    /// The final answer.
    pub content: String,
    /// Token accounting.
    pub usage: TurnUsage,
    /// The signed run receipt, when one was written.
    pub receipt_id: Option<String>,
}

/// The item stream of a turn started in process.
pub struct LocalTurn {
    thread: AgentId,
    turn_id: String,
    frames: mpsc::Receiver<TurnFrame>,
    outcome: Option<LocalOutcome>,
    last_sequence: Option<u64>,
}

impl LocalTurn {
    /// The thread.
    pub fn thread(&self) -> AgentId {
        self.thread
    }

    /// The turn id.
    pub fn turn_id(&self) -> &str {
        &self.turn_id
    }

    /// The sequence number of the event [`next`](Self::next) returned last,
    /// as a wire client sees it on the `turn_item` frame.
    pub fn last_sequence(&self) -> Option<u64> {
        self.last_sequence
    }

    /// The outcome, once the terminal item has been read.
    pub fn outcome(&self) -> Option<&LocalOutcome> {
        self.outcome.as_ref()
    }

    /// The next item or server request; `None` after `turn_completed`.
    pub async fn next(&mut self) -> Option<LocalEvent> {
        if self.outcome.is_some() {
            return None;
        }
        let frame = self.frames.recv().await?;
        self.last_sequence = Some(frame.sequence);
        if let TurnItem::TurnCompleted {
            stop_reason,
            content,
            usage,
            receipt_id,
        } = &frame.item
        {
            self.outcome = Some(LocalOutcome {
                stop_reason: *stop_reason,
                content: content.clone(),
                usage: *usage,
                receipt_id: receipt_id.clone(),
            });
        }
        Some(match frame.item {
            TurnItem::ServerRequest { request } => LocalEvent::Request(request),
            item => LocalEvent::Item(item),
        })
    }
}

impl ConversationHub {
    async fn local(
        &self,
        request: ConversationRequest,
    ) -> Result<ConversationResponse, ConversationError> {
        ConversationHost::request(self, &ConversationCaller::system(), request).await
    }

    /// Start a thread on a new agent, or on `agent` when given (idempotent
    /// for an agent that already has one).
    pub async fn start_thread(
        &self,
        agent: Option<AgentId>,
        title: Option<String>,
    ) -> Result<ThreadInfo, ConversationError> {
        match self
            .local(ConversationRequest::ThreadStart {
                agent_id: agent,
                title,
                provider: None,
                profile: None,
            })
            .await?
        {
            ConversationResponse::Thread(info) => Ok(info),
            other => Err(unexpected(other)),
        }
    }

    /// Describe a thread, its current turn and its pending requests.
    pub async fn thread(&self, thread: AgentId) -> Result<ThreadInfo, ConversationError> {
        match self
            .local(ConversationRequest::ThreadResume { thread })
            .await?
        {
            ConversationResponse::Thread(info) => Ok(info),
            other => Err(unexpected(other)),
        }
    }

    /// Fork a thread into a new agent with a copy of the conversation.
    pub async fn fork_thread(
        &self,
        thread: AgentId,
        title: Option<String>,
    ) -> Result<ThreadInfo, ConversationError> {
        match self
            .local(ConversationRequest::ThreadFork { thread, title })
            .await?
        {
            ConversationResponse::Thread(info) => Ok(info),
            other => Err(unexpected(other)),
        }
    }

    /// Compact a thread's conversation now, optionally focusing the summary
    /// (`thread_compact`; the CLI's `/compact`).
    pub async fn compact_thread(
        &self,
        thread: AgentId,
        focus: Option<String>,
    ) -> Result<kernel::execution::CompactionReport, ConversationError> {
        match self
            .local(ConversationRequest::ThreadCompact { thread, focus })
            .await?
        {
            ConversationResponse::Compacted(report) => Ok(report),
            other => Err(unexpected(other)),
        }
    }

    /// Every thread.
    pub async fn threads(&self) -> Result<Vec<ThreadInfo>, ConversationError> {
        match self.local(ConversationRequest::ThreadList).await? {
            ConversationResponse::Threads(threads) => Ok(threads),
            other => Err(unexpected(other)),
        }
    }

    /// Start a turn and return its item stream.
    pub async fn start_local_turn(
        &self,
        thread: AgentId,
        input: impl Into<String>,
        mode: TurnMode,
        client: ClientCapabilities,
    ) -> Result<LocalTurn, ConversationError> {
        self.start_local_turn_with(thread, input, mode, client, false)
            .await
    }

    /// [`start_local_turn`](Self::start_local_turn), optionally in dry-run
    /// mode (direct turns only): read-only tools execute, every other call
    /// is judged by the gate and not executed.
    pub async fn start_local_turn_with(
        &self,
        thread: AgentId,
        input: impl Into<String>,
        mode: TurnMode,
        client: ClientCapabilities,
        dry_run: bool,
    ) -> Result<LocalTurn, ConversationError> {
        let turn_id = uuid::Uuid::new_v4().to_string();
        let frames = ConversationHost::open_turn(
            self,
            &ConversationCaller::system(),
            TurnOpen::Start {
                thread,
                turn_id: turn_id.clone(),
                input: input.into(),
                mode,
                client,
                dry_run,
            },
        )
        .await?;
        Ok(LocalTurn {
            thread,
            turn_id,
            frames,
            outcome: None,
            last_sequence: None,
        })
    }

    /// Follow a turn again from `after_sequence` (from its start for `None`).
    pub async fn attach_local_turn(
        &self,
        thread: AgentId,
        turn_id: impl Into<String>,
        after_sequence: Option<u64>,
    ) -> Result<LocalTurn, ConversationError> {
        let turn_id = turn_id.into();
        let frames = ConversationHost::open_turn(
            self,
            &ConversationCaller::system(),
            TurnOpen::Attach {
                thread,
                turn_id: turn_id.clone(),
                after_sequence,
            },
        )
        .await?;
        Ok(LocalTurn {
            thread,
            turn_id,
            frames,
            outcome: None,
            last_sequence: None,
        })
    }

    /// Answer a server request. Returns how it was resolved.
    pub async fn answer(
        &self,
        thread: AgentId,
        request_id: impl Into<String>,
        answer: ServerRequestAnswer,
    ) -> Result<String, ConversationError> {
        match self
            .local(ConversationRequest::Answer {
                thread,
                request_id: request_id.into(),
                answer,
            })
            .await?
        {
            ConversationResponse::Answered { resolution, .. } => Ok(resolution),
            other => Err(unexpected(other)),
        }
    }

    /// Queue a user message for the running direct turn.
    pub async fn steer_turn(
        &self,
        thread: AgentId,
        turn_id: impl Into<String>,
        text: impl Into<String>,
    ) -> Result<bool, ConversationError> {
        match self
            .local(ConversationRequest::TurnSteer {
                thread,
                turn_id: turn_id.into(),
                text: text.into(),
            })
            .await?
        {
            ConversationResponse::Accepted { accepted } => Ok(accepted),
            other => Err(unexpected(other)),
        }
    }

    /// Stop the running or waiting turn.
    pub async fn interrupt_turn(
        &self,
        thread: AgentId,
        turn_id: impl Into<String>,
    ) -> Result<bool, ConversationError> {
        match self
            .local(ConversationRequest::TurnInterrupt {
                thread,
                turn_id: turn_id.into(),
            })
            .await?
        {
            ConversationResponse::Accepted { accepted } => Ok(accepted),
            other => Err(unexpected(other)),
        }
    }

    /// Status of the thread's current or most recent turn.
    pub async fn turn_status(
        &self,
        thread: AgentId,
    ) -> Result<Option<TurnStatus>, ConversationError> {
        match self
            .local(ConversationRequest::TurnStatus { thread })
            .await?
        {
            ConversationResponse::Turn(turn) => Ok(turn),
            other => Err(unexpected(other)),
        }
    }

    /// The thread's session documents.
    pub async fn thread_files(
        &self,
        thread: AgentId,
    ) -> Result<Vec<ThreadFile>, ConversationError> {
        match self
            .local(ConversationRequest::FilesList { thread })
            .await?
        {
            ConversationResponse::Files(files) => Ok(files),
            other => Err(unexpected(other)),
        }
    }

    /// One session document.
    pub async fn thread_file(
        &self,
        thread: AgentId,
        name: impl Into<String>,
    ) -> Result<(ThreadFile, String), ConversationError> {
        match self
            .local(ConversationRequest::FilesRead {
                thread,
                name: name.into(),
            })
            .await?
        {
            ConversationResponse::File { file, content } => Ok((file, content)),
            other => Err(unexpected(other)),
        }
    }

    /// The thread's file checkpoints, oldest first.
    pub async fn thread_checkpoints(
        &self,
        thread: AgentId,
    ) -> Result<Vec<CheckpointSummary>, ConversationError> {
        match self
            .local(ConversationRequest::CheckpointsList { thread })
            .await?
        {
            ConversationResponse::Checkpoints(checkpoints) => Ok(checkpoints),
            other => Err(unexpected(other)),
        }
    }

    /// Rewind the thread's files and/or conversation to just before `to`
    /// (the start of the latest turn for `None`).
    pub async fn rewind_thread(
        &self,
        thread: AgentId,
        to: Option<CheckpointId>,
        scope: RewindScope,
        options: RewindOptions,
    ) -> Result<RewindReport, ConversationError> {
        match self
            .local(ConversationRequest::Rewind {
                thread,
                to,
                scope,
                options,
            })
            .await?
        {
            ConversationResponse::Rewound(report) => Ok(report),
            other => Err(unexpected(other)),
        }
    }

    /// Undo the thread's latest checkpointed step (files).
    pub async fn undo_thread(
        &self,
        thread: AgentId,
        options: RewindOptions,
    ) -> Result<RewindReport, ConversationError> {
        match self
            .local(ConversationRequest::Undo { thread, options })
            .await?
        {
            ConversationResponse::Rewound(report) => Ok(report),
            other => Err(unexpected(other)),
        }
    }

    /// The skills that apply to the thread's agent.
    pub async fn thread_skills(
        &self,
        thread: AgentId,
    ) -> Result<Vec<ThreadSkill>, ConversationError> {
        match self
            .local(ConversationRequest::SkillsList { thread })
            .await?
        {
            ConversationResponse::Skills(skills) => Ok(skills),
            other => Err(unexpected(other)),
        }
    }

    /// Enable or disable a skill that applies to the thread's agent.
    pub async fn set_thread_skill(
        &self,
        thread: AgentId,
        name: impl Into<String>,
        scope: Option<String>,
        enabled: bool,
    ) -> Result<ThreadSkill, ConversationError> {
        match self
            .local(ConversationRequest::SkillSetEnabled {
                thread,
                name: name.into(),
                scope,
                enabled,
            })
            .await?
        {
            ConversationResponse::Skill(skill) => Ok(skill),
            other => Err(unexpected(other)),
        }
    }
}
