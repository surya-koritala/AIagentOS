//! The conversation hub: threads, and the drivers of direct and orchestrated
//! turns.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use dashmap::DashMap;
use harness::render::{render_final, render_report};
use harness::state::{OrchestratorCommand, Outcome, RunResult};
use harness::{
    ApprovalDecision, HarnessConfig, InProcessKernel, KernelPort, Mode, Orchestrator,
    OrchestratorEvent, SessionWorkspace, ToolApprovalRequest, ToolApprover,
};
use kernel::agent::AgentKernel as _;
use kernel::conversation::{
    approval_policy_name, authorize_thread_access, AgentInteraction, ApprovalOrigin,
    ConversationCaller, ConversationError, ConversationHost, ConversationRequest,
    ConversationResponse, ServerRequestAnswer, ServerRequestBody, StopReason, ThreadAccess,
    ThreadFile, ThreadInfo, ThreadOwnership, ThreadSkill, TimeoutPolicy, TurnFrame, TurnItem,
    TurnMode, TurnOpen, TurnOwner, TurnUsage,
};
use kernel::execution::{
    AgentOutput, SteeringHandle, StreamEvent, ToolApprovalDecision, ToolGateDecision, UserQuestion,
    TOOL_APPROVAL_PAUSE,
};
use kernel::receipt::{redacted_preview, ReceiptRange};
use kernel::tools::ApprovalPolicy;
use kernel::{AgentConfig, AgentId, AgentKernelImpl, KernelError, Priority};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::journal::{self, Journal};
use crate::turn::{now, Resolution, Turn};
use crate::THREAD_META_KEY;

/// Settings of a [`ConversationHub`].
#[derive(Debug, Clone)]
pub struct HubConfig {
    /// Provider of agents created by `thread_start`.
    pub default_provider: String,
    /// Permission profile of agents created by `thread_start`.
    pub default_profile: String,
    /// How long a `user_question` waits. Afterwards the agent is told nobody
    /// answered and proceeds on stated assumptions.
    pub question_timeout: Duration,
    /// How long a `tool_approval` waits. Afterwards the call is denied.
    pub tool_approval_timeout: Duration,
    /// How long a `plan_approval` waits. Afterwards the turn ends with the
    /// plan still pending and nothing changed.
    pub plan_approval_timeout: Duration,
    /// Frames of a turn kept for re-attaching clients.
    pub retained_frames: usize,
    /// Orchestrator settings (`[orchestrator]` in the configuration file).
    pub harness: HarnessConfig,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            default_provider: "azure-openai".into(),
            default_profile: "standard".into(),
            question_timeout: Duration::from_secs(30 * 60),
            tool_approval_timeout: Duration::from_secs(10 * 60),
            plan_approval_timeout: Duration::from_secs(60 * 60),
            retained_frames: 8192,
            harness: HarnessConfig::default(),
        }
    }
}

impl HubConfig {
    /// Settings taken from the kernel configuration.
    pub fn from_config(config: &kernel::config::Config) -> Result<Self, String> {
        let mut harness = HarnessConfig::from_settings(&config.orchestrator)?;
        // Triage goes to the smaller model when `[models] auxiliary` names
        // one; the provider registers it under this id.
        harness.auxiliary_provider = config
            .models
            .auxiliary()
            .map(|_| kernel::config::AUXILIARY_PROVIDER_ID.to_string());
        Ok(Self {
            default_provider: config.llm_provider.clone(),
            default_profile: config.permission_profile.clone(),
            harness,
            ..Self::default()
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ThreadMeta {
    title: String,
    created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    forked_from: Option<String>,
    /// Who started (or forked) the thread. `None` for a thread started
    /// before owners were recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner: Option<TurnOwner>,
}

struct OrchestratorSlot {
    orchestrator: Orchestrator,
    events: mpsc::UnboundedReceiver<OrchestratorEvent>,
}

struct ThreadState {
    turn: Mutex<Option<Arc<Turn>>>,
    steering: tokio::sync::Mutex<Option<SteeringHandle>>,
    orchestrator: tokio::sync::Mutex<Option<OrchestratorSlot>>,
    /// The hub switched the agent into dry-run mode for the current turn.
    turn_dry_run: std::sync::atomic::AtomicBool,
}

impl ThreadState {
    fn turn(&self) -> Option<Arc<Turn>> {
        self.turn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

struct Inner {
    kernel: Weak<AgentKernelImpl>,
    config: HubConfig,
    threads: DashMap<AgentId, Arc<ThreadState>>,
}

/// Host of the conversation layer for one kernel.
///
/// Cheap to clone. Use [`install`](Self::install) to create one and register
/// it with the kernel, then either let wire clients reach it through
/// `SyscallServer`, or call it in process through the
/// [`ConversationHost`] trait it implements.
#[derive(Clone)]
pub struct ConversationHub {
    inner: Arc<Inner>,
}

type TurnFuture<'a> = Pin<Box<dyn Future<Output = Result<AgentOutput, KernelError>> + Send + 'a>>;

/// What to run next in a direct turn.
enum Segment {
    Message(String),
    Answer {
        question_id: String,
        text: String,
    },
    Approval {
        call_id: String,
        decision: ToolApprovalDecision,
        level: ApprovalPolicy,
    },
    /// Approve for the session: install a rule, then resume.
    SessionRule {
        call_id: String,
        rule: kernel::syscall_gate::SessionRuleRequest,
        level: ApprovalPolicy,
        approved_by: String,
    },
}

fn kernel_error(error: impl std::fmt::Display) -> ConversationError {
    ConversationError::from_message(error.to_string())
}

fn tag<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => text,
        Ok(other) => other.to_string(),
        Err(_) => String::new(),
    }
}

impl ConversationHub {
    /// Create a hub for `kernel` and register it as the kernel's
    /// conversation host. If a host is already registered the new hub is
    /// still returned (and usable in process), but wire operations keep
    /// going to the first one.
    pub fn install(kernel: &Arc<AgentKernelImpl>, config: HubConfig) -> Self {
        let hub = Self {
            inner: Arc::new(Inner {
                kernel: Arc::downgrade(kernel),
                config,
                threads: DashMap::new(),
            }),
        };
        kernel.set_conversation_host(Arc::new(hub.clone()));
        hub
    }

    /// Stop every turn and drop the per-thread state, including each
    /// thread's orchestrator.
    ///
    /// An attached orchestrator holds the kernel, and the kernel holds its
    /// conversation host, so a hub that has run an orchestrated turn keeps
    /// its kernel alive until this is called. A process that exits does not
    /// need it; an embedder that wants to drop the kernel (and release its
    /// database lock) does. Saved runs are unaffected: they resume from the
    /// agent's durable session documents.
    pub async fn shutdown(&self) {
        let states: Vec<Arc<ThreadState>> = self
            .inner
            .threads
            .iter()
            .map(|entry| Arc::clone(entry.value()))
            .collect();
        self.inner.threads.clear();
        for state in states {
            if let Some(turn) = state.turn() {
                turn.interrupt.cancel();
            }
            // Waits for a turn that is still unwinding to release the slot.
            state.orchestrator.lock().await.take();
        }
    }

    /// Drop the per-thread state without stopping any turn, as a process
    /// that exits does. Turns keep their durable records, so the next server
    /// on the same data directory puts them back with
    /// [`recover`](Self::recover). Use this instead of
    /// [`shutdown`](Self::shutdown) (which interrupts every turn) when the
    /// runtime the turns ran on is already gone and the kernel must be
    /// released, as in an embedder that restarts its server in process.
    pub fn detach(&self) {
        self.inner.threads.clear();
    }

    fn kernel(&self) -> Result<Arc<AgentKernelImpl>, ConversationError> {
        self.inner
            .kernel
            .upgrade()
            .ok_or_else(|| ConversationError::unavailable("the kernel has shut down"))
    }

    fn thread_state(&self, agent: AgentId) -> Arc<ThreadState> {
        Arc::clone(
            self.inner
                .threads
                .entry(agent)
                .or_insert_with(|| {
                    Arc::new(ThreadState {
                        turn: Mutex::new(None),
                        steering: tokio::sync::Mutex::new(None),
                        orchestrator: tokio::sync::Mutex::new(None),
                        turn_dry_run: std::sync::atomic::AtomicBool::new(false),
                    })
                })
                .value(),
        )
    }

    fn meta(
        &self,
        kernel: &AgentKernelImpl,
        agent: AgentId,
    ) -> Result<Option<ThreadMeta>, ConversationError> {
        let Some(text) = kernel
            .context_manager
            .kv_get(agent, THREAD_META_KEY)
            .map_err(kernel_error)?
        else {
            return Ok(None);
        };
        Ok(serde_json::from_str(&text).ok())
    }

    fn info(
        &self,
        kernel: &AgentKernelImpl,
        agent: AgentId,
    ) -> Result<ThreadInfo, ConversationError> {
        let meta = self.meta(kernel, agent)?.ok_or_else(|| {
            ConversationError::not_found("no thread has been started on this agent")
        })?;
        let state = kernel
            .get_agent_status(agent)
            .map(|state| format!("{state:?}"))
            .map_err(kernel_error)?;
        let turn = self
            .inner
            .threads
            .get(&agent)
            .and_then(|entry| entry.turn());
        Ok(ThreadInfo {
            thread_id: agent.to_string(),
            agent_id: agent.to_string(),
            title: meta.title,
            created_at: meta.created_at,
            forked_from: meta.forked_from,
            agent_state: state,
            pending_requests: turn
                .as_ref()
                .map(|turn| turn.pending_requests())
                .unwrap_or_default(),
            turn: turn.map(|turn| turn.status()),
        })
    }

    fn write_meta(
        &self,
        kernel: &AgentKernelImpl,
        agent: AgentId,
        meta: &ThreadMeta,
    ) -> Result<(), ConversationError> {
        let text = serde_json::to_string(meta).map_err(kernel_error)?;
        kernel
            .context_manager
            .kv_put(agent, THREAD_META_KEY, &text)
            .map_err(kernel_error)
    }

    async fn thread_start(
        &self,
        caller: &ConversationCaller,
        agent_id: Option<AgentId>,
        title: Option<String>,
        provider: Option<String>,
        profile: Option<String>,
    ) -> Result<ThreadInfo, ConversationError> {
        let kernel = self.kernel()?;
        let agent = match agent_id {
            Some(agent) => {
                // Attaching to an existing agent is idempotent.
                if self.meta(&kernel, agent)?.is_some() {
                    return self.info(&kernel, agent);
                }
                kernel.get_agent_status(agent).map_err(kernel_error)?;
                agent
            }
            None => {
                let config = AgentConfig {
                    name: title.clone().unwrap_or_else(|| "thread".into()),
                    task: "conversation".into(),
                    llm_provider: provider
                        .unwrap_or_else(|| self.inner.config.default_provider.clone()),
                    permission_profile: profile
                        .unwrap_or_else(|| self.inner.config.default_profile.clone()),
                    priority: Priority::default(),
                    sandbox_config: None,
                };
                let handle = match caller.principal.as_ref() {
                    Some(principal) => {
                        kernel
                            .create_agent_for_tenant(&principal.tenant_id, config)
                            .await
                    }
                    None => kernel.create_agent_full(config).await,
                }
                .map_err(kernel_error)?;
                handle.id
            }
        };
        let meta = ThreadMeta {
            title: title.unwrap_or_else(|| "Untitled thread".into()),
            created_at: now(),
            forked_from: None,
            owner: Some(caller.owner()),
        };
        self.write_meta(&kernel, agent, &meta)?;
        self.info(&kernel, agent)
    }

    /// Compact the thread's conversation between turns (`thread_compact`).
    async fn thread_compact(
        &self,
        thread: AgentId,
        focus: Option<String>,
    ) -> Result<kernel::execution::CompactionReport, ConversationError> {
        let kernel = self.kernel()?;
        self.meta(&kernel, thread)?.ok_or_else(|| {
            ConversationError::not_found("no thread has been started on this agent")
        })?;
        if self
            .inner
            .threads
            .get(&thread)
            .and_then(|entry| entry.turn())
            .is_some_and(|turn| !turn.is_completed())
        {
            return Err(ConversationError::conflict(
                "a thread cannot be compacted while a turn is in progress",
            ));
        }
        kernel
            .compact_conversation(thread, focus.as_deref())
            .await
            .map_err(kernel_error)
    }

    async fn thread_fork(
        &self,
        caller: &ConversationCaller,
        thread: AgentId,
        title: Option<String>,
    ) -> Result<ThreadInfo, ConversationError> {
        let kernel = self.kernel()?;
        let parent = self.meta(&kernel, thread)?.ok_or_else(|| {
            ConversationError::not_found("no thread has been started on this agent")
        })?;
        if self
            .inner
            .threads
            .get(&thread)
            .and_then(|entry| entry.turn())
            .is_some_and(|turn| !turn.is_completed())
        {
            return Err(ConversationError::conflict(
                "a thread cannot be forked while a turn is in progress",
            ));
        }
        let title = title.unwrap_or_else(|| format!("{} (fork)", parent.title));
        let child = uuid::Uuid::new_v4();
        let name: String = title.chars().take(200).collect();
        let result = kernel
            .clone_agent(thread, child, name, Vec::new())
            .await
            .map_err(kernel_error)?;
        self.write_meta(
            &kernel,
            result.child_id,
            &ThreadMeta {
                title,
                created_at: now(),
                forked_from: Some(thread.to_string()),
                owner: Some(caller.owner()),
            },
        )?;
        self.info(&kernel, result.child_id)
    }

    fn thread_list(
        &self,
        caller: &ConversationCaller,
    ) -> Result<Vec<ThreadInfo>, ConversationError> {
        let kernel = self.kernel()?;
        let agents: Vec<AgentId> = match caller.principal.as_ref() {
            Some(principal) => kernel
                .context_manager
                .list_agents_for_tenant(&principal.tenant_id)
                .map_err(kernel_error)?,
            None => kernel
                .agent_manager
                .list_agents(None)
                .into_iter()
                .map(|agent| agent.id)
                .collect(),
        };
        let mut threads = Vec::new();
        for agent in agents {
            if self.meta(&kernel, agent)?.is_some() {
                if let Ok(info) = self.info(&kernel, agent) {
                    threads.push(info);
                }
            }
        }
        threads.sort_by(|left, right| left.created_at.cmp(&right.created_at));
        Ok(threads)
    }

    fn turn_of(&self, thread: AgentId, turn_id: &str) -> Result<Arc<Turn>, ConversationError> {
        self.inner
            .threads
            .get(&thread)
            .and_then(|entry| entry.turn())
            .filter(|turn| turn.id == turn_id)
            .ok_or_else(|| ConversationError::not_found("no such turn on this thread"))
    }

    async fn steer(
        &self,
        thread: AgentId,
        turn_id: &str,
        text: String,
    ) -> Result<bool, ConversationError> {
        let turn = self.turn_of(thread, turn_id)?;
        if turn.mode != TurnMode::Direct {
            return Err(ConversationError::conflict(
                "steering applies to direct turns; an orchestrated turn takes feedback through its plan approval",
            ));
        }
        if !turn.is_running() {
            return Ok(false);
        }
        let state = self.thread_state(thread);
        let steering = state.steering.lock().await;
        let Some(handle) = steering.as_ref() else {
            return Ok(false);
        };
        handle
            .push(text)
            .map_err(|error| ConversationError::invalid(error.to_string()))?;
        Ok(true)
    }

    fn interrupt(&self, thread: AgentId, turn_id: &str) -> Result<bool, ConversationError> {
        let turn = self.turn_of(thread, turn_id)?;
        if turn.is_completed() {
            return Ok(false);
        }
        turn.interrupt.cancel();
        if let Ok(kernel) = self.kernel() {
            kernel.interrupt_agent_turn(thread);
        }
        Ok(true)
    }

    async fn workspace(&self, thread: AgentId) -> Result<SessionWorkspace, ConversationError> {
        let kernel = self.kernel()?;
        if self.meta(&kernel, thread)?.is_none() {
            return Err(ConversationError::not_found(
                "no thread has been started on this agent",
            ));
        }
        let conversation = kernel
            .agent_conversation_id(thread)
            .await
            .map_err(kernel_error)?;
        let port: Arc<dyn KernelPort> = Arc::new(InProcessKernel::new(kernel));
        Ok(SessionWorkspace::open(port, thread, conversation))
    }

    async fn files(&self, thread: AgentId) -> Result<Vec<ThreadFile>, ConversationError> {
        let workspace = self.workspace(thread).await?;
        let manifest = workspace.manifest().map_err(kernel_error)?;
        Ok(manifest
            .files
            .into_iter()
            .map(|(name, version)| ThreadFile {
                name,
                version: version.version,
                digest: version.digest,
                updated_at: version.updated_at,
            })
            .collect())
    }

    async fn file(
        &self,
        thread: AgentId,
        name: &str,
    ) -> Result<(ThreadFile, String), ConversationError> {
        let workspace = self.workspace(thread).await?;
        // Only the fixed set of session documents is readable: the name is
        // matched against that set, never used as a path or a key.
        let file = harness::docs::SessionFile::ALL
            .into_iter()
            .find(|file| file.file_name() == name)
            .ok_or_else(|| ConversationError::not_found("no such session document"))?;
        let version = workspace
            .version(file)
            .map_err(kernel_error)?
            .ok_or_else(|| ConversationError::not_found("that document has not been written"))?;
        let content = workspace
            .read_markdown(file)
            .map_err(kernel_error)?
            .unwrap_or_default();
        Ok((
            ThreadFile {
                name: name.to_string(),
                version: version.version,
                digest: version.digest,
                updated_at: version.updated_at,
            },
            content,
        ))
    }

    /// Put back the turns that were in progress when the server last
    /// stopped, so a client that reconnects finds them. Call once after
    /// [`install`](Self::install), before serving clients. Returns the
    /// number of turns put back.
    ///
    /// For each thread whose agent has a turn record:
    ///
    /// - a direct turn that was waiting for a `user_question` or
    ///   `tool_approval` raises the same request again, under the same
    ///   request id, and continues once it is answered. Only the wait is
    ///   restored: a tool approval that had been granted before the restart
    ///   is not, so the call is approved again or not at all;
    /// - an orchestrated turn resumes its saved run. A plan waiting for
    ///   approval is asked for again (same request id when the plan version
    ///   and digest are unchanged); a run that was executing asks for
    ///   approval again, because a plan approval never survives a restart;
    /// - a direct turn that was running, with nothing to wait on, cannot be
    ///   continued: it ends `interrupted` with a retryable `unavailable`
    ///   error, and its partial work stays in the conversation.
    ///
    /// The timeout of a request raised again starts afresh. Items produced
    /// before the restart are not replayed.
    pub async fn recover(&self) -> Result<usize, ConversationError> {
        let kernel = self.kernel()?;
        let mut recovered = 0;
        for agent in kernel.agent_manager.list_agents(None) {
            let thread = agent.id;
            let Some(record) = journal::read(&kernel, thread) else {
                continue;
            };
            let live = matches!(
                kernel.get_agent_status(thread),
                Ok(kernel::AgentState::Running | kernel::AgentState::Paused)
            );
            if !live || self.meta(&kernel, thread)?.is_none() {
                journal::clear(&kernel, thread);
                continue;
            }
            let state = self.thread_state(thread);
            let turn = {
                let mut current = state
                    .turn
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if current.is_some() {
                    continue;
                }
                let turn = Arc::new(Turn::recovered(
                    record,
                    thread.to_string(),
                    self.inner.config.retained_frames,
                    Journal::new(&kernel, thread),
                ));
                *current = Some(Arc::clone(&turn));
                turn
            };
            let driver = TurnDriver {
                hub: self.clone(),
                kernel: Arc::clone(&kernel),
                thread,
                state,
                turn: Arc::clone(&turn),
            };
            tokio::spawn(async move {
                driver.recover().await;
                driver.finish(
                    StopReason::Failed,
                    String::new(),
                    TurnUsage::default(),
                    None,
                );
            });
            turn.settled(Duration::from_secs(10)).await;
            recovered += 1;
        }
        Ok(recovered)
    }

    async fn start_turn(
        &self,
        caller: &ConversationCaller,
        thread: AgentId,
        request: NewTurn,
    ) -> Result<mpsc::Receiver<TurnFrame>, ConversationError> {
        let NewTurn {
            turn_id,
            input,
            mode,
            client,
            dry_run,
        } = request;
        let kernel = self.kernel()?;
        if dry_run && mode != TurnMode::Direct {
            return Err(ConversationError::invalid(
                "dry_run applies to direct turns; an orchestrated turn already waits for plan approval before changing anything",
            ));
        }
        if self.meta(&kernel, thread)?.is_none() {
            return Err(ConversationError::not_found(
                "no thread has been started on this agent",
            ));
        }
        if mode == TurnMode::Direct && input.trim().is_empty() {
            return Err(ConversationError::invalid("the input is empty"));
        }
        let state = self.thread_state(thread);
        let turn = {
            let mut current = state
                .turn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(active) = current.as_ref() {
                if !active.is_completed() {
                    return Err(ConversationError::conflict(
                        "a turn is already in progress on this thread",
                    ));
                }
                if active.id == turn_id {
                    return Err(ConversationError::conflict(
                        "that turn id was used by the previous turn",
                    ));
                }
            }
            let turn = Arc::new(
                Turn::new(
                    turn_id,
                    thread.to_string(),
                    mode,
                    caller.owner(),
                    client,
                    self.inner.config.retained_frames,
                )
                .with_journal(Journal::new(&kernel, thread)),
            );
            *current = Some(Arc::clone(&turn));
            // A turn's dry run is set and cleared under this lock, so the
            // end of one turn cannot clear the next turn's setting. A thread
            // already in dry-run mode (the CLI's `--dry-run`) stays in it.
            let hub_set = state.turn_dry_run.load(std::sync::atomic::Ordering::SeqCst);
            if hub_set && !dry_run {
                kernel.set_dry_run(thread, false);
            }
            let set_now = dry_run && (hub_set || !kernel.dry_run(thread));
            if dry_run {
                kernel.set_dry_run(thread, true);
            }
            state
                .turn_dry_run
                .store(set_now, std::sync::atomic::Ordering::SeqCst);
            turn
        };
        let frames = turn.subscribe(None);
        turn.push(TurnItem::TurnStarted { mode });
        let hub = self.clone();
        tokio::spawn(async move {
            let restore = (Arc::clone(&kernel), Arc::clone(&state), Arc::clone(&turn));
            let driver = TurnDriver {
                hub,
                kernel,
                thread,
                state,
                turn: Arc::clone(&turn),
            };
            match mode {
                TurnMode::Direct => driver.run_direct(Some(input)).await,
                TurnMode::Orchestrate | TurnMode::Auto => driver.run_orchestrated(input).await,
            }
            let (kernel, state, turn) = restore;
            {
                let current = state
                    .turn
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if current
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, &turn))
                    && state
                        .turn_dry_run
                        .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    kernel.set_dry_run(thread, false);
                }
            }
            // A driver always ends its turn; this is the backstop.
            driver.finish(
                StopReason::Failed,
                String::new(),
                TurnUsage::default(),
                None,
            );
        });
        Ok(frames)
    }
}

fn skill_store(kernel: &AgentKernelImpl) -> kernel::skills::SkillStore {
    kernel::skills::SkillStore::from_store(Arc::clone(&kernel.context_manager))
}

fn thread_skill(record: kernel::skills::SkillRecord, visible: bool) -> ThreadSkill {
    ThreadSkill {
        name: record.name,
        version: record.version.to_string(),
        description: record.description,
        scope: record.scope.label(),
        enabled: record.enabled,
        visible,
        trust: record.trust,
        source: record.source,
        signer: record.signer.label(),
        digest: record.digest,
    }
}

fn checkpoint_error(error: kernel::file_checkpoints::CheckpointError) -> ConversationError {
    use kernel::file_checkpoints::CheckpointError;
    match error {
        CheckpointError::NotFound => ConversationError::not_found(error.to_string()),
        CheckpointError::AgentBusy | CheckpointError::NoWorkspace => {
            ConversationError::conflict(error.to_string())
        }
        CheckpointError::Invalid(_) => ConversationError::invalid(error.to_string()),
        CheckpointError::Conversation(_) | CheckpointError::Io(_) => {
            ConversationError::unavailable(error.to_string())
        }
    }
}

/// Operator operations on a thread's history, workspace and skills. The
/// wire has authorized the caller against the thread's recorded owner
/// before any of these runs (see [`ConversationHost::thread_owner`]); a skill
/// shared by the whole tenant additionally needs a tenant administrator.
impl ConversationHub {
    fn authorize_thread(
        &self,
        kernel: &AgentKernelImpl,
        caller: &ConversationCaller,
        thread: AgentId,
        access: ThreadAccess,
    ) -> Result<(), ConversationError> {
        let meta = self.meta(kernel, thread)?.ok_or_else(|| {
            ConversationError::not_found("no thread has been started on this agent")
        })?;
        authorize_thread_access(meta.owner.as_ref(), caller, access)
            .map_err(|denied| ConversationError::denied(denied.to_string()))
    }

    fn ensure_idle(&self, thread: AgentId) -> Result<(), ConversationError> {
        if self
            .inner
            .threads
            .get(&thread)
            .and_then(|entry| entry.turn())
            .is_some_and(|turn| !turn.is_completed())
        {
            return Err(ConversationError::conflict(
                "a turn is in progress on this thread; rewind when it has ended",
            ));
        }
        Ok(())
    }

    async fn checkpoints(
        &self,
        thread: AgentId,
    ) -> Result<Vec<kernel::file_checkpoints::CheckpointSummary>, ConversationError> {
        let kernel = self.kernel()?;
        let conversation = kernel
            .agent_conversation_id(thread)
            .await
            .map_err(kernel_error)?;
        Ok(kernel.list_checkpoints(thread, Some(&conversation)))
    }

    async fn rewind(
        &self,
        thread: AgentId,
        to: Option<kernel::file_checkpoints::CheckpointId>,
        scope: kernel::file_checkpoints::RewindScope,
        options: kernel::file_checkpoints::RewindOptions,
    ) -> Result<kernel::file_checkpoints::RewindReport, ConversationError> {
        let kernel = self.kernel()?;
        self.ensure_idle(thread)?;
        let conversation = kernel
            .agent_conversation_id(thread)
            .await
            .map_err(kernel_error)?;
        let to = match to {
            Some(to) => to,
            None => kernel::file_checkpoints::latest_turn_start(
                &kernel.list_checkpoints(thread, Some(&conversation)),
            )
            .ok_or_else(|| ConversationError::not_found("no checkpoints in this conversation"))?,
        };
        kernel
            .rewind(thread, &conversation, to, scope, options)
            .await
            .map_err(checkpoint_error)
    }

    async fn undo(
        &self,
        thread: AgentId,
        options: kernel::file_checkpoints::RewindOptions,
    ) -> Result<kernel::file_checkpoints::RewindReport, ConversationError> {
        let kernel = self.kernel()?;
        self.ensure_idle(thread)?;
        let conversation = kernel
            .agent_conversation_id(thread)
            .await
            .map_err(kernel_error)?;
        kernel
            .undo_last_step(thread, Some(&conversation), options)
            .await
            .map_err(checkpoint_error)
    }

    fn set_skill_enabled(
        &self,
        caller: &ConversationCaller,
        thread: AgentId,
        name: &str,
        scope: Option<&str>,
        enabled: bool,
    ) -> Result<ThreadSkill, ConversationError> {
        let kernel = self.kernel()?;
        let store = skill_store(&kernel);
        let (tenant, records) = store.applicable_to_agent(thread).map_err(kernel_error)?;
        let mut matches: Vec<_> = records
            .into_iter()
            .filter(|(record, _)| {
                record.name == name && scope.is_none_or(|scope| record.scope.label() == scope)
            })
            .collect();
        let record = match matches.len() {
            0 => {
                return Err(ConversationError::not_found(
                    "no skill of that name applies to this thread",
                ))
            }
            1 => matches.remove(0).0,
            _ => {
                return Err(ConversationError::invalid(
                    "that name exists in several scopes; give the scope",
                ))
            }
        };
        // A skill scoped to this agent belongs to the thread; a global or
        // project skill is shared by every agent of the tenant.
        let access = match record.scope {
            kernel::skills::SkillScope::Agent(owner) if owner == thread => ThreadAccess::Change,
            _ => ThreadAccess::TenantAdmin,
        };
        self.authorize_thread(&kernel, caller, thread, access)?;
        let actor = caller.principal.as_ref().map_or_else(
            || "operator".to_string(),
            |principal| principal.user_id.clone(),
        );
        store
            .set_enabled(&tenant, &actor, Some(&record.scope), name, enabled)
            .map_err(kernel_error)?;
        let (_, records) = store.applicable_to_agent(thread).map_err(kernel_error)?;
        records
            .into_iter()
            .find(|(candidate, _)| candidate.name == name && candidate.scope == record.scope)
            .map(|(record, visible)| thread_skill(record, visible))
            .ok_or_else(|| ConversationError::unavailable("the skill disappeared after the change"))
    }
}

#[async_trait::async_trait]
impl ConversationHost for ConversationHub {
    async fn request(
        &self,
        caller: &ConversationCaller,
        request: ConversationRequest,
    ) -> Result<ConversationResponse, ConversationError> {
        match request {
            ConversationRequest::ThreadStart {
                agent_id,
                title,
                provider,
                profile,
            } => self
                .thread_start(caller, agent_id, title, provider, profile)
                .await
                .map(ConversationResponse::Thread),
            ConversationRequest::ThreadResume { thread } => {
                let kernel = self.kernel()?;
                self.info(&kernel, thread).map(ConversationResponse::Thread)
            }
            ConversationRequest::ThreadFork { thread, title } => self
                .thread_fork(caller, thread, title)
                .await
                .map(ConversationResponse::Thread),
            ConversationRequest::ThreadCompact { thread, focus } => self
                .thread_compact(thread, focus)
                .await
                .map(ConversationResponse::Compacted),
            ConversationRequest::ThreadList => {
                self.thread_list(caller).map(ConversationResponse::Threads)
            }
            ConversationRequest::TurnSteer {
                thread,
                turn_id,
                text,
            } => self
                .steer(thread, &turn_id, text)
                .await
                .map(|accepted| ConversationResponse::Accepted { accepted }),
            ConversationRequest::TurnInterrupt { thread, turn_id } => self
                .interrupt(thread, &turn_id)
                .map(|accepted| ConversationResponse::Accepted { accepted }),
            ConversationRequest::TurnStatus { thread } => Ok(ConversationResponse::Turn(
                self.inner
                    .threads
                    .get(&thread)
                    .and_then(|entry| entry.turn())
                    .map(|turn| turn.status()),
            )),
            ConversationRequest::Answer {
                thread,
                request_id,
                answer,
            } => {
                let turn = self
                    .inner
                    .threads
                    .get(&thread)
                    .and_then(|entry| entry.turn())
                    .ok_or_else(|| {
                        ConversationError::not_found(
                            "no such pending request (it may already have been answered)",
                        )
                    })?;
                let mut answer = answer;
                if let ServerRequestAnswer::ApproveSession { .. } = &answer {
                    turn.check_answer(caller, &request_id, &answer)?;
                }
                if let ServerRequestAnswer::ApproveSession { rule, approved_by } = &mut answer {
                    // Refuse a rule the kernel would not install before the
                    // answer is accepted, so a bad prefix can be corrected.
                    let call_id = turn
                        .pending_requests()
                        .into_iter()
                        .find(|request| request.request_id == request_id)
                        .and_then(|request| match request.body {
                            ServerRequestBody::ToolApproval { call_id, .. } => Some(call_id),
                            _ => None,
                        });
                    if let Some(call_id) = call_id {
                        self.kernel()?
                            .validate_approval_rule(thread, &call_id, rule)
                            .await
                            .map_err(|error| ConversationError::invalid(error.to_string()))?;
                    }
                    *approved_by = caller.describe();
                }
                let resolution = turn.answer(caller, &request_id, answer)?;
                Ok(ConversationResponse::Answered {
                    request_id,
                    resolution: resolution.to_string(),
                })
            }
            ConversationRequest::FilesList { thread } => {
                self.files(thread).await.map(ConversationResponse::Files)
            }
            ConversationRequest::FilesRead { thread, name } => self
                .file(thread, &name)
                .await
                .map(|(file, content)| ConversationResponse::File { file, content }),
            ConversationRequest::CheckpointsList { thread } => self
                .checkpoints(thread)
                .await
                .map(ConversationResponse::Checkpoints),
            ConversationRequest::Rewind {
                thread,
                to,
                scope,
                options,
            } => self
                .rewind(thread, to, scope, options)
                .await
                .map(ConversationResponse::Rewound),
            ConversationRequest::Undo { thread, options } => self
                .undo(thread, options)
                .await
                .map(ConversationResponse::Rewound),
            ConversationRequest::DryRunTool {
                thread,
                tool,
                arguments,
            } => {
                let kernel = self.kernel()?;
                let verdict = kernel.dry_run_tool_call(thread, &tool, &arguments).await;
                Ok(ConversationResponse::DryRun(verdict.to_json()))
            }
            ConversationRequest::SkillsList { thread } => {
                let kernel = self.kernel()?;
                let (_, records) = skill_store(&kernel)
                    .applicable_to_agent(thread)
                    .map_err(kernel_error)?;
                Ok(ConversationResponse::Skills(
                    records
                        .into_iter()
                        .map(|(record, visible)| thread_skill(record, visible))
                        .collect(),
                ))
            }
            ConversationRequest::SkillSetEnabled {
                thread,
                name,
                scope,
                enabled,
            } => self
                .set_skill_enabled(caller, thread, &name, scope.as_deref(), enabled)
                .map(ConversationResponse::Skill),
        }
    }

    async fn open_turn(
        &self,
        caller: &ConversationCaller,
        open: TurnOpen,
    ) -> Result<mpsc::Receiver<TurnFrame>, ConversationError> {
        match open {
            TurnOpen::Start {
                thread,
                turn_id,
                input,
                mode,
                client,
                dry_run,
            } => {
                let request = NewTurn {
                    turn_id,
                    input,
                    mode,
                    client,
                    dry_run,
                };
                self.start_turn(caller, thread, request).await
            }
            TurnOpen::Attach {
                thread,
                turn_id,
                after_sequence,
            } => Ok(self.turn_of(thread, &turn_id)?.subscribe(after_sequence)),
        }
    }

    fn thread_owner(&self, agent: AgentId) -> Result<ThreadOwnership, ConversationError> {
        let kernel = self.kernel()?;
        let Some(text) = kernel
            .context_manager
            .kv_get(agent, THREAD_META_KEY)
            .map_err(kernel_error)?
        else {
            return Ok(ThreadOwnership::NoThread);
        };
        // A record that cannot be read is treated as unowned (tenant
        // administrators only), never as no thread at all.
        Ok(
            match serde_json::from_str::<ThreadMeta>(&text)
                .ok()
                .and_then(|meta| meta.owner)
            {
                Some(owner) => ThreadOwnership::Owned(owner),
                None => ThreadOwnership::Unrecorded,
            },
        )
    }
}

struct TurnDriver {
    hub: ConversationHub,
    kernel: Arc<AgentKernelImpl>,
    thread: AgentId,
    state: Arc<ThreadState>,
    turn: Arc<Turn>,
}

impl TurnDriver {
    fn finish(
        &self,
        stop_reason: StopReason,
        content: String,
        usage: TurnUsage,
        receipt_id: Option<String>,
    ) {
        self.turn.push(TurnItem::TurnCompleted {
            stop_reason,
            content,
            usage,
            receipt_id,
        });
    }

    fn fail(&self, error: ConversationError) {
        self.turn.push(TurnItem::Error {
            code: tag(&error.code),
            message: error.message,
            retryable: error.retryable,
        });
        self.finish(
            StopReason::Failed,
            String::new(),
            TurnUsage::default(),
            None,
        );
    }

    fn last_receipt(&self, known: usize) -> Option<String> {
        let receipts = self
            .kernel
            .list_receipts(self.thread, &ReceiptRange::default())
            .ok()?;
        (receipts.len() > known)
            .then(|| receipts.last().map(|entry| entry.receipt_id.clone()))
            .flatten()
    }

    fn map_event(&self, event: StreamEvent, announced: &mut HashSet<String>) {
        let item = match event {
            StreamEvent::Token(delta) => TurnItem::AgentMessageDelta { delta },
            StreamEvent::ToolCallStarted {
                call_id,
                name,
                arguments,
            } => {
                // A call resumed after an approval pause is announced again
                // by the executor; the client has already seen it.
                if !announced.insert(call_id.clone()) {
                    return;
                }
                TurnItem::ToolCallStarted {
                    call_id,
                    read_only: self.kernel.tool_registry.is_read_only(&name),
                    name,
                    arguments: redacted_preview(&arguments),
                }
            }
            StreamEvent::ToolCallResult {
                name,
                result,
                receipt,
            } => {
                let (decision, reason) = match receipt.decision {
                    ToolGateDecision::Allowed => ("allowed", None),
                    ToolGateDecision::Denied { reason } => ("denied", Some(reason)),
                    ToolGateDecision::NotEvaluated { reason } => ("not_evaluated", Some(reason)),
                };
                TurnItem::ToolCallCompleted {
                    call_id: receipt.call_id,
                    name,
                    decision: decision.into(),
                    reason,
                    duration_ms: receipt.duration_ms,
                    result_preview: redacted_preview(&result),
                    arguments_digest: receipt.arguments_digest,
                    result_digest: receipt.result_digest,
                    error: receipt.failure.as_deref().map(redacted_preview),
                }
            }
            StreamEvent::ContextPressure {
                active_tokens,
                budget_tokens,
                evicted_messages,
                spill_key,
            } => TurnItem::ContextPressure {
                active_tokens,
                budget_tokens,
                evicted_messages,
                spill_key,
            },
            StreamEvent::ContextCompacted(report) => TurnItem::ContextCompacted {
                outcome: match report.outcome {
                    kernel::execution::CompactionOutcome::Summarized => "summarized",
                    kernel::execution::CompactionOutcome::Fallback => "fallback",
                    kernel::execution::CompactionOutcome::Nothing => "nothing",
                }
                .into(),
                spill_key: report.spill_key,
                messages: report.messages,
                untrusted: report.untrusted,
                fallback_reason: report.fallback_reason.as_deref().map(redacted_preview),
            },
            StreamEvent::SteeringApplied { message } => TurnItem::SteeringApplied { message },
            StreamEvent::RateLimited {
                reason,
                retry_at_unix_ms,
            } => TurnItem::Waiting {
                reason,
                until: i64::try_from(retry_at_unix_ms)
                    .ok()
                    .and_then(chrono::DateTime::<chrono::Utc>::from_timestamp_millis)
                    .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
                    .unwrap_or_default(),
            },
            // Requests are raised from the kernel's pending state once the
            // segment has paused, so they carry a request id and survive a
            // reconnect; the remaining events are represented by the
            // terminal item.
            StreamEvent::Started { .. }
            | StreamEvent::UserQuestion { .. }
            | StreamEvent::ToolApprovalRequested { .. }
            | StreamEvent::Done(_)
            | StreamEvent::Cancelled { .. }
            | StreamEvent::Paused { .. }
            | StreamEvent::Error(_) => return,
        };
        self.turn.push(item);
    }

    /// Run one kernel segment, forwarding its events as items.
    async fn run_segment(
        &self,
        segment: Segment,
        announced: &mut HashSet<String>,
    ) -> Result<AgentOutput, KernelError> {
        let (sender, mut events) = mpsc::channel(64);
        let kernel = &self.kernel;
        let agent = self.thread;
        let turn_id = self.turn.id.clone();
        let run: TurnFuture<'_> = match segment {
            Segment::Message(message) => Box::pin(async move {
                kernel
                    .send_message_stream(agent, &message, &turn_id, sender)
                    .await
            }),
            Segment::Answer { question_id, text } => Box::pin(async move {
                kernel
                    .answer_user_question_stream(agent, &question_id, &text, sender)
                    .await
            }),
            Segment::Approval {
                call_id,
                decision,
                level,
            } => Box::pin(async move {
                kernel
                    .answer_tool_approval(agent, &call_id, decision, level, Some(sender))
                    .await
            }),
            Segment::SessionRule {
                call_id,
                rule,
                level,
                approved_by,
            } => Box::pin(async move {
                kernel
                    .answer_tool_approval_with_rule(
                        agent,
                        &call_id,
                        &rule,
                        level,
                        &approved_by,
                        Some(sender),
                    )
                    .await
            }),
        };
        tokio::pin!(run);
        let result = loop {
            tokio::select! {
                biased;
                event = events.recv() => match event {
                    Some(event) => self.map_event(event, announced),
                    None => break run.await,
                },
                result = &mut run => break result,
            }
        };
        while let Ok(event) = events.try_recv() {
            self.map_event(event, announced);
        }
        result
    }

    async fn abandon(&self, question: &UserQuestion, reason: &str) {
        if let Err(error) = self
            .kernel
            .abandon_user_question(self.thread, &question.id, reason)
            .await
        {
            tracing::warn!(agent = %self.thread, %error, "could not abandon a paused turn");
        }
    }

    /// Continue a turn put back after a restart (see
    /// [`ConversationHub::recover`]).
    async fn recover(&self) {
        match self.turn.mode {
            TurnMode::Direct => {
                if self.kernel.pending_user_question(self.thread).is_some() {
                    self.run_direct(None).await;
                } else {
                    self.turn.push(TurnItem::Error {
                        code: tag(&kernel::syscall_server::WireErrorCode::Unavailable),
                        message: "the server restarted while this turn was running; its work so far is in the conversation, and the request can be sent again".into(),
                        retryable: true,
                    });
                    self.finish(
                        StopReason::Interrupted,
                        String::new(),
                        TurnUsage::default(),
                        None,
                    );
                }
            }
            // An empty input resumes the thread's saved run.
            TurnMode::Orchestrate | TurnMode::Auto => self.run_orchestrated(String::new()).await,
        }
    }

    /// Run a direct turn. `None` continues a turn whose agent is already
    /// paused on a question or approval (after a restart).
    async fn run_direct(&self, input: Option<String>) {
        let config = &self.hub.inner.config;
        self.kernel.set_agent_interaction(
            self.thread,
            AgentInteraction {
                user_questions: self.turn.client.user_questions,
                tool_approvals: self.turn.client.tool_approvals,
                // A turn waits out an exhausted quota window, as an
                // orchestrated run does, instead of failing part-way.
                quota_wait: Some(config.harness.max_rate_limit_wait).filter(|wait| !wait.is_zero()),
            },
        );
        match self.kernel.agent_steering_handle(self.thread).await {
            Ok(handle) => *self.state.steering.lock().await = Some(handle),
            Err(error) => return self.fail(kernel_error(error)),
        }
        let known_receipts = self
            .kernel
            .list_receipts(self.thread, &ReceiptRange::default())
            .map(|receipts| receipts.len())
            .unwrap_or(0);
        let mut announced = HashSet::new();
        let mut next = input.map(Segment::Message);
        loop {
            let interrupted;
            let output = match next.take() {
                None => {
                    interrupted = false;
                    None
                }
                Some(segment) => {
                    let result = self.run_segment(segment, &mut announced).await;
                    interrupted = self.turn.interrupt.is_cancelled();
                    Some(result)
                }
            };
            let output = match output {
                None => None,
                Some(Ok(output)) => Some(output),
                Some(Err(error)) => {
                    // A segment that was cancelled while resumed leaves its
                    // request pending in the kernel; close it.
                    if let Some(question) = self.kernel.pending_user_question(self.thread) {
                        self.abandon(&question, "the turn was interrupted").await;
                    }
                    if interrupted {
                        self.finish(
                            StopReason::Interrupted,
                            String::new(),
                            TurnUsage::default(),
                            self.last_receipt(known_receipts),
                        );
                    } else {
                        self.fail(kernel_error(error));
                    }
                    return;
                }
            };
            let usage = output
                .as_ref()
                .map(TurnUsage::from_output)
                .unwrap_or_default();
            let Some(question) = self.kernel.pending_user_question(self.thread) else {
                let content = output
                    .as_ref()
                    .map(|output| output.content.clone())
                    .unwrap_or_default();
                self.turn.push(TurnItem::AgentMessage {
                    content: content.clone(),
                });
                self.finish(
                    if interrupted {
                        StopReason::Interrupted
                    } else {
                        StopReason::Completed
                    },
                    content,
                    usage,
                    self.last_receipt(known_receipts),
                );
                return;
            };
            next = Some(if question.tool == TOOL_APPROVAL_PAUSE {
                let policy = question.approval_policy.unwrap_or(ApprovalPolicy::User);
                let mut body = tool_approval_body(
                    &self.kernel,
                    self.thread,
                    &question.id,
                    &question.target_tool,
                    &question.arguments,
                    policy,
                    None,
                );
                // The thread's own call may be approved for the session.
                if let ServerRequestBody::ToolApproval { session_rule, .. } = &mut body {
                    *session_rule = self
                        .kernel
                        .approval_rule_offer(self.thread, &question.id)
                        .await;
                }
                match self
                    .turn
                    .ask(body, config.tool_approval_timeout, TimeoutPolicy::Deny)
                    .await
                {
                    Resolution::Answered(ServerRequestAnswer::Approve, level) => {
                        Segment::Approval {
                            call_id: question.id.clone(),
                            decision: ToolApprovalDecision::Approved,
                            level,
                        }
                    }
                    Resolution::Answered(
                        ServerRequestAnswer::ApproveSession { rule, approved_by },
                        level,
                    ) => Segment::SessionRule {
                        call_id: question.id.clone(),
                        rule,
                        level,
                        approved_by,
                    },
                    Resolution::Answered(ServerRequestAnswer::Deny { reason }, level) => {
                        Segment::Approval {
                            call_id: question.id.clone(),
                            decision: ToolApprovalDecision::Denied {
                                reason: reason.unwrap_or_default(),
                            },
                            level,
                        }
                    }
                    Resolution::TimedOut => Segment::Approval {
                        call_id: question.id.clone(),
                        decision: ToolApprovalDecision::Denied {
                            reason: "nobody answered the approval request in time".into(),
                        },
                        level: ApprovalPolicy::None,
                    },
                    Resolution::Interrupted | Resolution::Answered(..) => {
                        self.abandon(&question, "the turn was interrupted").await;
                        self.finish(
                            StopReason::Interrupted,
                            String::new(),
                            usage,
                            self.last_receipt(known_receipts),
                        );
                        return;
                    }
                }
            } else if question.tool == "ask_user" {
                let body = ServerRequestBody::UserQuestion {
                    question: question.question.clone(),
                    choices: question.choices.clone(),
                };
                match self
                    .turn
                    .ask(
                        body,
                        config.question_timeout,
                        TimeoutPolicy::ProceedUnanswered,
                    )
                    .await
                {
                    Resolution::Answered(ServerRequestAnswer::Answer { text }, _) => {
                        Segment::Answer {
                            question_id: question.id.clone(),
                            text,
                        }
                    }
                    Resolution::TimedOut => Segment::Answer {
                        question_id: question.id.clone(),
                        text: "(the user gave no answer)".into(),
                    },
                    Resolution::Interrupted | Resolution::Answered(..) => {
                        self.abandon(&question, "the turn was interrupted").await;
                        self.finish(
                            StopReason::Interrupted,
                            String::new(),
                            usage,
                            self.last_receipt(known_receipts),
                        );
                        return;
                    }
                }
            } else {
                // `ask_parent` / `spawn_agent` pause only supervised agents,
                // which are driven by an orchestrator, not by a direct turn.
                self.abandon(&question, "no orchestrator is attached to this turn")
                    .await;
                self.fail(ConversationError::conflict(format!(
                    "the agent paused for '{}', which a direct turn cannot serve",
                    question.tool
                )));
                return;
            });
        }
    }

    fn map_orchestrator_event(&self, event: OrchestratorEvent, usage: &mut TurnUsage) {
        let item = match event {
            OrchestratorEvent::ModeChosen { mode, reason } => TurnItem::ModeChosen {
                mode: mode.to_string(),
                reason,
            },
            OrchestratorEvent::PhaseChanged { from, to } => TurnItem::PhaseChanged {
                from: tag(&from),
                to: tag(&to),
            },
            OrchestratorEvent::FileWritten {
                file,
                version,
                digest,
            } => match file.as_str() {
                "brief.md" | "done.md" => TurnItem::BriefUpdated {
                    file,
                    version,
                    digest,
                },
                "plan.md" => TurnItem::PlanUpdated { version, digest },
                _ => TurnItem::FileUpdated {
                    file,
                    version,
                    digest,
                },
            },
            OrchestratorEvent::SubagentStarted {
                step_id,
                role,
                agent,
                read_only,
            } => TurnItem::SubagentStarted {
                step_id,
                role,
                agent_id: agent.to_string(),
                read_only,
            },
            OrchestratorEvent::SubagentFinished { result } => {
                usage.total_tokens = usage.total_tokens.saturating_add(result.tokens);
                usage.tool_calls = usage
                    .tool_calls
                    .saturating_add(u32::try_from(result.tool_calls).unwrap_or(u32::MAX));
                TurnItem::SubagentFinished {
                    step_id: result.step_id,
                    role: result.role,
                    status: tag(&result.status),
                    summary: result.summary,
                    tool_calls: result.tool_calls as u64,
                    tokens: u64::from(result.tokens),
                }
            }
            OrchestratorEvent::ToolDenied {
                agent,
                tool,
                reason,
            } => TurnItem::ToolDenied {
                agent_id: agent.to_string(),
                tool,
                reason,
            },
            OrchestratorEvent::Report { report } => TurnItem::Report {
                report: serde_json::to_value(&report).unwrap_or_default(),
            },
            OrchestratorEvent::PlanApproved {
                plan_version,
                automatic,
            } => TurnItem::PlanApproved {
                plan_version,
                automatic,
            },
            OrchestratorEvent::Waiting { reason, until } => TurnItem::Waiting { reason, until },
            OrchestratorEvent::VerifierStarted { agent, round } => TurnItem::VerifierStarted {
                agent_id: agent.to_string(),
                round,
            },
            OrchestratorEvent::Verified { verdict, checks } => TurnItem::Verified {
                verdict: verdict.as_str().to_string(),
                checks: serde_json::to_value(&checks).unwrap_or_default(),
            },
            OrchestratorEvent::RepairStarted { round, failing } => TurnItem::RepairStarted {
                round,
                failing: serde_json::to_value(&failing).unwrap_or_default(),
            },
            OrchestratorEvent::Final { report } => TurnItem::Verification {
                result: tag(&report.result),
                verified: serde_json::to_value(&report.verified).unwrap_or_default(),
                failed: serde_json::to_value(&report.failed).unwrap_or_default(),
                not_verified: serde_json::to_value(&report.not_verified).unwrap_or_default(),
                manual_checks: serde_json::to_value(&report.manual_checks).unwrap_or_default(),
                verification: report
                    .verification
                    .as_ref()
                    .and_then(|summary| serde_json::to_value(summary).ok()),
            },
            // Questions and approval requests are raised as server requests
            // from the command outcome; a sub-agent's question to its
            // orchestrator is internal to the run.
            OrchestratorEvent::Questions { .. }
            | OrchestratorEvent::ApprovalRequested { .. }
            | OrchestratorEvent::ToolApprovalDecided { .. }
            | OrchestratorEvent::SubagentQuestion { .. } => return,
        };
        self.turn.push(item);
    }

    async fn run_orchestrated(&self, input: String) {
        let config = &self.hub.inner.config;
        let mut slot = self.state.orchestrator.lock().await;
        if slot.is_none() {
            let (sender, events) = mpsc::unbounded_channel();
            let port: Arc<dyn KernelPort> =
                Arc::new(InProcessKernel::new(Arc::clone(&self.kernel)));
            match Orchestrator::attach(port, self.thread, config.harness.clone(), Some(sender))
                .await
            {
                Ok(orchestrator) => {
                    *slot = Some(OrchestratorSlot {
                        orchestrator,
                        events,
                    })
                }
                Err(error) => return self.fail(kernel_error(error)),
            }
        }
        let Some(OrchestratorSlot {
            orchestrator,
            events,
        }) = slot.as_mut()
        else {
            return;
        };
        // A sub-agent's call that needs approval is put to this turn's
        // client when it can answer; otherwise the kernel refuses the call.
        orchestrator.set_tool_approver(self.turn.client.tool_approvals.then(|| {
            Arc::new(TurnApprover {
                kernel: Arc::clone(&self.kernel),
                turn: Arc::clone(&self.turn),
                timeout: config.tool_approval_timeout,
                serial: tokio::sync::Mutex::new(()),
            }) as Arc<dyn ToolApprover>
        }));
        // `orchestrate` always plans; `auto` lets triage answer directly.
        let forced = match self.turn.mode {
            TurnMode::Orchestrate => Some(match config.harness.force_mode {
                Some(Mode::Light) => Mode::Light,
                _ => Mode::Full,
            }),
            _ => None,
        };
        let mut command = if input.trim().is_empty() {
            // An empty input continues the thread's run: a plan or question
            // left waiting is delivered again.
            OrchestratorCommand::Resume
        } else {
            OrchestratorCommand::Request {
                text: input,
                mode: forced,
            }
        };
        let mut usage = TurnUsage::default();
        loop {
            let outcome = {
                let handle = orchestrator.handle(command);
                tokio::pin!(handle);
                loop {
                    tokio::select! {
                        biased;
                        Some(event) = events.recv() => {
                            self.map_orchestrator_event(event, &mut usage)
                        }
                        outcome = &mut handle => break Some(outcome),
                        _ = self.turn.interrupt.cancelled() => break None,
                    }
                }
            };
            while let Ok(event) = events.try_recv() {
                self.map_orchestrator_event(event, &mut usage);
            }
            let outcome = match outcome {
                // Dropping the command leaves the run saved at its last
                // phase; an empty-input turn resumes it.
                None => {
                    self.finish(StopReason::Interrupted, String::new(), usage, None);
                    return;
                }
                Some(Err(error)) => return self.fail(kernel_error(error)),
                Some(Ok(outcome)) => outcome,
            };
            command = match outcome {
                Outcome::Finished { report } => {
                    let content = render_final(&report);
                    self.turn.push(TurnItem::AgentMessage {
                        content: content.clone(),
                    });
                    let stop_reason = match report.result {
                        RunResult::Rejected => StopReason::Rejected,
                        _ => StopReason::Completed,
                    };
                    self.finish(stop_reason, content, usage, None);
                    return;
                }
                Outcome::NeedsAnswers { questions } => {
                    let mut answers = Vec::new();
                    if self.turn.client.user_questions {
                        for item in questions {
                            let body = ServerRequestBody::UserQuestion {
                                question: item.question.clone(),
                                choices: item.choices.clone(),
                            };
                            match self
                                .turn
                                .ask(
                                    body,
                                    config.question_timeout,
                                    TimeoutPolicy::ProceedUnanswered,
                                )
                                .await
                            {
                                Resolution::Answered(ServerRequestAnswer::Answer { text }, _) => {
                                    answers.push((item.id, text))
                                }
                                Resolution::TimedOut => break,
                                Resolution::Interrupted | Resolution::Answered(..) => {
                                    self.finish(
                                        StopReason::Interrupted,
                                        String::new(),
                                        usage,
                                        None,
                                    );
                                    return;
                                }
                            }
                        }
                    }
                    // Questions left out are recorded as assumptions.
                    OrchestratorCommand::Answer { answers }
                }
                Outcome::NeedsApproval { report, request } => {
                    let rendered = render_report(&report);
                    if !self.turn.client.plan_approvals {
                        self.turn.push(TurnItem::AgentMessage {
                            content: rendered.clone(),
                        });
                        self.finish(StopReason::AwaitingApproval, rendered, usage, None);
                        return;
                    }
                    let body = ServerRequestBody::PlanApproval {
                        report: serde_json::to_value(&report).unwrap_or_default(),
                        plan_version: request.plan_version,
                        digest: request.digest.clone(),
                        prompt: request.prompt.clone(),
                    };
                    match self
                        .turn
                        .ask(
                            body,
                            config.plan_approval_timeout,
                            TimeoutPolicy::LeavePending,
                        )
                        .await
                    {
                        Resolution::Answered(ServerRequestAnswer::Approve, _) => {
                            OrchestratorCommand::Approve
                        }
                        Resolution::Answered(
                            ServerRequestAnswer::RequestChanges { feedback },
                            _,
                        ) => OrchestratorCommand::RequestChanges { feedback },
                        Resolution::Answered(ServerRequestAnswer::Reject, _) => {
                            OrchestratorCommand::Reject
                        }
                        Resolution::TimedOut => {
                            self.finish(StopReason::AwaitingApproval, rendered, usage, None);
                            return;
                        }
                        Resolution::Interrupted | Resolution::Answered(..) => {
                            self.finish(StopReason::Interrupted, String::new(), usage, None);
                            return;
                        }
                    }
                }
            };
        }
    }
}

/// The `tool_approval` request for one paused call of `agent`: the thread's
/// own agent in a direct turn (`origin` is `None`), or a sub-agent of an
/// orchestrated run.
fn tool_approval_body(
    kernel: &AgentKernelImpl,
    agent: AgentId,
    call_id: &str,
    tool: &str,
    arguments: &str,
    policy: ApprovalPolicy,
    origin: Option<ApprovalOrigin>,
) -> ServerRequestBody {
    ServerRequestBody::ToolApproval {
        call_id: call_id.to_string(),
        tool: tool.to_string(),
        arguments_summary: approval_summary(kernel, agent, tool, arguments),
        arguments_digest: kernel::conversation::arguments_digest(arguments),
        action: Some(kernel::syscall_gate::classify_tool(tool).action.to_string()),
        policy: approval_policy_name(policy).to_string(),
        origin,
        session_rule: None,
    }
}

/// Puts the tool approvals of an orchestrated run's agents to the client of
/// one turn, as the same `tool_approval` server request a direct turn
/// raises. The request is authorized, redelivered after a reconnect and
/// timed out like any other; the answer goes back to the orchestrator,
/// which hands it to the kernel for the agent that asked.
struct TurnApprover {
    kernel: Arc<AgentKernelImpl>,
    turn: Arc<Turn>,
    timeout: Duration,
    /// A turn has one request open at a time; sub-agents that run side by
    /// side ask in turn.
    serial: tokio::sync::Mutex<()>,
}

#[async_trait::async_trait]
impl ToolApprover for TurnApprover {
    async fn decide(&self, request: &ToolApprovalRequest) -> ApprovalDecision {
        let _serial = self.serial.lock().await;
        let body = tool_approval_body(
            &self.kernel,
            request.agent,
            &request.call_id,
            &request.tool,
            &request.arguments,
            request.policy,
            Some(ApprovalOrigin {
                agent_id: request.agent.to_string(),
                step_id: request.step_id.clone(),
                role: request.role.clone(),
            }),
        );
        match self.turn.ask(body, self.timeout, TimeoutPolicy::Deny).await {
            Resolution::Answered(ServerRequestAnswer::Approve, level) => {
                ApprovalDecision::Approved { level }
            }
            Resolution::Answered(ServerRequestAnswer::Deny { reason }, _) => {
                ApprovalDecision::Denied {
                    reason: reason
                        .filter(|reason| !reason.trim().is_empty())
                        .unwrap_or_else(|| "the user denied this call".into()),
                }
            }
            Resolution::TimedOut => ApprovalDecision::Denied {
                reason: "nobody answered the approval request in time".into(),
            },
            Resolution::Interrupted | Resolution::Answered(..) => ApprovalDecision::Denied {
                reason: "the turn was interrupted before the call was decided".into(),
            },
        }
    }
}

/// Longest element name shown in an approval summary.
const APPROVAL_TARGET_NAME_CHARS: usize = 80;

/// What an approval request shows for one call: the masked arguments and,
/// for a browser or desktop action, what the call resolves to right now.
///
/// The arguments of such a call are only an element ref (`{"ref":"e2"}`),
/// which tells the person deciding nothing. The kernel's own preview names
/// the action class, the deciding rule and the element.
fn approval_summary(
    kernel: &AgentKernelImpl,
    agent: AgentId,
    tool: &str,
    arguments: &str,
) -> String {
    let summary = redacted_preview(arguments);
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(arguments) else {
        return summary;
    };
    let preview = kernel
        .browser_action_preview(agent, tool, &parsed)
        .or_else(|_| kernel.desktop_action_preview(agent, tool, &parsed));
    match preview.ok().as_ref().and_then(describe_action) {
        Some(target) => format!("{summary}\n  Target: {target}"),
        None => summary,
    }
}

/// One line for a classified browser or desktop action, or `None` when the
/// preview names no class. Element text comes from a page or a window, so
/// it is bounded, stripped of control characters and quoted.
fn describe_action(preview: &serde_json::Value) -> Option<String> {
    let class = preview.get("class")?.as_str()?;
    let element = &preview["element"];
    let text = |key: &str| {
        element[key]
            .as_str()
            .unwrap_or_default()
            .chars()
            .filter(|character| !character.is_control())
            .take(APPROVAL_TARGET_NAME_CHARS)
            .collect::<String>()
    };
    let mut line = format!("{class} action");
    let (role, name) = (text("role"), text("name"));
    if !role.is_empty() || !name.is_empty() {
        line.push_str(&format!(" on {role} {name:?}"));
    }
    let place = [text("page_host"), text("app")]
        .into_iter()
        .find(|place| !place.is_empty());
    if let Some(place) = place {
        line.push_str(&format!(" in {place}"));
    }
    if let Some(rule) = preview.get("rule").and_then(|rule| rule.as_str()) {
        line.push_str(&format!(" (rule {rule})"));
    }
    Some(line)
}

/// The fields of a `TurnOpen::Start` after the thread is known.
struct NewTurn {
    turn_id: String,
    input: String,
    mode: TurnMode,
    client: kernel::conversation::ClientCapabilities,
    dry_run: bool,
}

#[cfg(test)]
mod approval_summary_tests {
    use super::describe_action;

    #[test]
    fn a_classified_action_names_its_class_element_and_place() {
        let preview = serde_json::json!({
            "class": "delete",
            "rule": "delete.keyword",
            "consequential": true,
            "element": {"role": "button", "name": "Delete account", "page_host": "shop.example:8931"},
        });
        assert_eq!(
            describe_action(&preview).as_deref(),
            Some("delete action on button \"Delete account\" in shop.example:8931 (rule delete.keyword)")
        );
        let desktop = serde_json::json!({
            "class": "delete",
            "rule": "desktop.delete.keyword",
            "element": {"role": "push button", "name": "Delete everything", "app": "kestrel-notes"},
        });
        assert_eq!(
            describe_action(&desktop).as_deref(),
            Some("delete action on push button \"Delete everything\" in kestrel-notes (rule desktop.delete.keyword)")
        );
    }

    #[test]
    fn element_text_is_bounded_and_cannot_forge_lines() {
        let preview = serde_json::json!({
            "class": "unknown",
            "element": {"role": "button", "name": format!("ok\n  [y]es approved{}", "x".repeat(500))},
        });
        let line = describe_action(&preview).expect("a line");
        assert!(!line.contains('\n'));
        assert!(line.chars().count() < 140, "{line}");
        assert_eq!(describe_action(&serde_json::json!({"element": {}})), None);
    }
}
