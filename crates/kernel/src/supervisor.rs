//! Supervised agents: the kernel half of user-space orchestration.
//!
//! Linux analogue: a supervisor attached with seccomp user notification
//! (`SECCOMP_RET_USER_NOTIF`). A supervised agent's `ask_parent` and
//! `spawn_agent` calls stop the turn at the call; the supervisor (a user-space
//! orchestrator such as the `harness` crate) reads the pending request,
//! decides, and resumes the turn with the result — the same pause/resume
//! machinery `ask_user` uses. Spawning a supervised sub-agent is `clone(2)`
//! with a bounding set: the child never holds a capability its parent lacks.
//!
//! The kernel enforces; it holds no orchestration policy. What to plan, when
//! to ask and when to delegate live outside the kernel.

use crate::agent_struct::CapabilitySet;
use crate::sandbox::SandboxManager;
use crate::syscall_gate::{PlanApprovalError, RunModeStatus};
use crate::{AgentConfig, AgentError, AgentId, AgentKernelImpl, KernelError};

/// Prefix of the per-agent KV keys that hold session workspace documents and
/// orchestration state. Agent tools cannot write keys under it.
pub const SESSION_KV_PREFIX: &str = "session:";
/// KV key recording that an agent is under a run mode, so a restart restores
/// the lockdown instead of silently lifting it.
const RUN_MODE_KV_KEY: &str = "session:run-mode";
/// Workspace-relative directory session documents are mirrored into.
pub const SESSION_MIRROR_DIR: &str = ".starlings/session";

/// What to start a supervised sub-agent with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentSpec {
    /// Agent name (shown in listings and audit records).
    pub name: String,
    /// One-line task description stored on the agent record.
    pub task: String,
    /// Give the child the `read-only` permission profile.
    pub read_only: bool,
    /// Capability names to drop in addition to everything the parent lacks.
    pub drop_capabilities: Vec<String>,
    /// Give a write-capable child (`read_only == false`) its own copy of the
    /// parent's workspace instead of the parent's workspace itself, so
    /// parallel writers cannot collide. Its changes are read with
    /// [`AgentKernelImpl::subagent_workspace_changes`] and never applied by
    /// the kernel. Ignored for read-only children, which share the parent's
    /// workspace (read-only by their profile).
    pub private_workspace: bool,
}

/// What to start an independent verifier with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierSpec {
    /// Agent name (shown in listings and audit records).
    pub name: String,
    /// One-line task description stored on the agent record.
    pub task: String,
    /// Provider to run the verifier on; `None` uses the parent's.
    pub llm_provider: Option<String>,
    /// Model the verifier must be served by; `None` accepts the provider's
    /// configured model. A provider serves one configured model, so this is
    /// checked, not selected: a mismatch refuses the spawn.
    pub model: Option<String>,
}

/// Per-turn limits applied to one agent's executor. `None` keeps the kernel
/// default for that limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TurnLimits {
    /// Model rounds allowed in one turn.
    pub max_steps: Option<u32>,
    /// Tool calls allowed in one turn.
    pub max_tool_calls: Option<u32>,
    /// Wall-clock budget for one turn.
    pub deadline: Option<std::time::Duration>,
}

fn policy(message: impl Into<String>) -> KernelError {
    KernelError::Policy(message.into())
}

fn approval_error(error: PlanApprovalError) -> KernelError {
    policy(error.to_string())
}

impl AgentKernelImpl {
    /// Attach or detach a supervisor for `agent_id`. While attached, the
    /// agent's `ask_parent` and `spawn_agent` calls pause its turn; the
    /// request is read with
    /// [`pending_user_question`](Self::pending_user_question) and answered
    /// with [`answer_user_question`](Self::answer_user_question).
    pub fn set_supervised(&self, agent_id: AgentId, supervised: bool) {
        if supervised {
            self.supervised_agents.insert(agent_id);
        } else {
            self.supervised_agents.remove(&agent_id);
        }
    }

    /// Whether a supervisor is attached to `agent_id`.
    pub fn is_supervised(&self, agent_id: AgentId) -> bool {
        self.supervised_agents.contains(&agent_id)
    }

    /// Start a sub-agent of `parent` in the parent's tenant, namespace group
    /// and workspace. The child is supervised, holds no capability the parent
    /// lacks (and none at all beyond the `read-only` profile when
    /// `spec.read_only`), has its own cgroup leaf, and — when the parent is
    /// under a run mode — starts locked down in the same conversation.
    pub async fn spawn_supervised_agent(
        &self,
        parent: AgentId,
        spec: SubagentSpec,
    ) -> Result<AgentId, KernelError> {
        self.spawn_child(parent, spec, None).await
    }

    /// Start an independent verifier of `parent`'s work. Linux analogue: a
    /// `clone` into a read-only mount namespace with an emptied bounding set.
    ///
    /// The verifier has a fresh conversation, the `read-only` profile, and is
    /// **always** locked down (research mode), whether or not the parent is:
    /// the gate refuses every state-changing tool. It has no supervisor, so
    /// `spawn_agent` and `ask_parent` do nothing. Its sandbox is a
    /// verification view: a command it is allowed to run (see
    /// [`grant_verification_commands`](Self::grant_verification_commands))
    /// runs on a private copy of the workspace, without network.
    pub async fn spawn_verifier_agent(
        &self,
        parent: AgentId,
        spec: VerifierSpec,
    ) -> Result<AgentId, KernelError> {
        let conversation = match self.syscall_gate.run_mode(parent) {
            Some(mode) => mode.conversation,
            None => self.agent_conversation_id(parent).await?,
        };
        let child = self
            .spawn_child(
                parent,
                SubagentSpec {
                    name: spec.name,
                    task: spec.task,
                    read_only: true,
                    drop_capabilities: Vec::new(),
                    private_workspace: false,
                },
                Some((spec.llm_provider, conversation)),
            )
            .await?;
        let finish = async {
            self.sandbox_manager
                .set_verification_view(child)
                .map_err(KernelError::Sandbox)?;
            if let Some(model) = spec.model.as_deref() {
                let executor = self.ensure_executor(child).await?;
                let served = executor.lock().await.model_id().to_string();
                if served != model {
                    return Err(policy(format!(
                        "the verifier provider serves model {served:?}, not the configured {model:?}"
                    )));
                }
            }
            Ok(())
        };
        if let Err(error) = finish.await {
            let _ = self.kill_agent(child).await;
            return Err(error);
        }
        Ok(child)
    }

    /// Let verifier `child` run the done-contract's commands of `parent`'s
    /// approved plan. Refused unless `parent` currently holds a plan
    /// approval; lapses when that approval does. The verifier stays locked
    /// down for everything else, and each command still needs its own exact,
    /// single-use approval ([`approve_tool_call`](Self::approve_tool_call)).
    pub fn grant_verification_commands(
        &self,
        parent: AgentId,
        child: AgentId,
    ) -> Result<(), KernelError> {
        self.syscall_gate
            .delegate_verification(parent, child)
            .map_err(approval_error)
    }

    async fn spawn_child(
        &self,
        parent: AgentId,
        spec: SubagentSpec,
        verifier: Option<(Option<String>, String)>,
    ) -> Result<AgentId, KernelError> {
        if spec.name.is_empty() || spec.name.len() > 256 {
            return Err(policy("invalid sub-agent name"));
        }
        let dropped = crate::cloning::clone_attenuation(&spec.drop_capabilities)?;
        let parent_config = self
            .agent_manager
            .get_agent_config(parent)
            .ok_or(AgentError::NotFound(parent))?;
        let parent_info = self
            .syscall_gate
            .agent_info(parent)
            .ok_or(AgentError::NotFound(parent))?;
        let tenant = self
            .context_manager
            .agent_tenant(parent)?
            .ok_or(AgentError::NotFound(parent))?;
        let group = self.context_manager.agent_namespace_group(parent)?;
        let parent_profile = self
            .permission_manager
            .profile_for_agent(parent)
            .unwrap_or_else(|| parent_config.permission_profile.clone());
        let mut sandbox_config = self
            .sandbox_manager
            .get_sandbox_for_agent(parent)
            .and_then(|sandbox| self.sandbox_manager.sandbox_config(sandbox))
            .ok_or_else(|| policy("sub-agent parent sandbox is unavailable"))?;
        // A private workspace is a managed workspace (owned and removed by
        // the sandbox manager's lifecycle), filled with a copy below.
        let private = spec.private_workspace && !spec.read_only && verifier.is_none();
        let parent_workspace = sandbox_config.workspace_dir.clone();
        let disk_budget = sandbox_config.max_disk_usage_bytes;
        if private {
            // In this kernel's own workspace root, so start-up reconciliation
            // of this store (and no other) owns and removes it.
            sandbox_config.workspace_dir = self.sandbox_manager.new_managed_workspace_path();
        }
        let config = AgentConfig {
            name: spec.name,
            task: spec.task,
            llm_provider: verifier
                .as_ref()
                .and_then(|(provider, _)| provider.clone())
                .unwrap_or_else(|| parent_config.llm_provider.clone()),
            permission_profile: if spec.read_only {
                "read-only".to_string()
            } else {
                parent_profile.clone()
            },
            priority: parent_config.priority,
            sandbox_config: Some(sandbox_config),
        };
        let group = group
            .as_deref()
            .or_else(|| (tenant != crate::context::DEFAULT_TENANT).then_some(tenant.as_str()));
        let handle = self
            .create_agent_grouped_owned(config, group, &tenant, None, private)
            .await?;
        let child = handle.id;
        if private {
            if let Err(error) = self
                .fork_workspace(parent, child, parent_workspace, disk_budget)
                .await
            {
                let _ = self.kill_agent(child).await;
                return Err(error);
            }
        }

        // Bounding set: the child keeps only what its profile grants *and* the
        // parent currently holds, minus the explicit drops.
        let attenuate = || -> Result<(), KernelError> {
            let child_info = self
                .syscall_gate
                .agent_info(child)
                .ok_or(AgentError::NotFound(child))?;
            let mut capabilities = CapabilitySet::none();
            for name in &child_info.capabilities {
                if !parent_info.capabilities.contains(name) {
                    continue;
                }
                let Some(bit) = crate::syscall_gate::capability_bit(name) else {
                    continue;
                };
                if !dropped.contains(&bit) {
                    capabilities.grant(bit);
                }
            }
            match &verifier {
                Some((_, conversation)) => {
                    // The only use a verifier has for CAP_EXEC is a
                    // done-contract command, which the lockdown stage admits
                    // solely under a verification grant.
                    if parent_info
                        .capabilities
                        .iter()
                        .any(|name| name == "CAP_EXEC")
                    {
                        capabilities.grant(CapabilitySet::CAP_EXEC);
                    }
                    self.syscall_gate.set_capabilities(child, capabilities);
                    self.enter_research_mode(child, conversation)?;
                }
                None => {
                    self.syscall_gate.set_capabilities(child, capabilities);
                    if let Some(mode) = self.syscall_gate.run_mode(parent) {
                        self.enter_research_mode(child, &mode.conversation)?;
                    }
                }
            }
            Ok(())
        };
        if let Err(error) = attenuate() {
            let _ = self.kill_agent(child).await;
            return Err(error);
        }
        if verifier.is_some()
            && parent_info
                .capabilities
                .iter()
                .any(|name| name == "CAP_EXEC")
        {
            // A done-contract command is judged by the MAC policy under the
            // label of the agent whose plan contained it: the operator's
            // `exec` rules for that profile decide, as they did for the
            // work itself. The read-only MAC label would deny every command.
            // Capabilities and the lockdown stage, which run first, still
            // confine the verifier to read-only tools plus granted commands.
            if let Some(pid) = self.syscall_gate.pid_of(child) {
                self.syscall_gate
                    .label_mac_agent(pid, format!("profile:{parent_profile}"))
                    .await;
            }
            // Likewise the resource broker's profile check: read-only plus
            // `launch`, and only when the parent may launch programs itself.
            use crate::permissions::PermissionSystem as _;
            let parent_may_launch = self.permission_manager.check_access(
                parent,
                &crate::resources::ResourceType::Application,
                "launch",
                None,
            ) != crate::permissions::AccessDecision::Denied;
            if parent_may_launch {
                self.permission_manager
                    .assign_profile(child, &crate::permissions::VERIFIER_PROFILE.to_string());
            }
        }
        self.set_supervised(child, verifier.is_none());
        // A run's reasoning effort carries to the agents it spawns.
        if let Some(effort) = self
            .agent_reasoning_effort
            .get(&parent)
            .map(|entry| *entry.value())
        {
            self.agent_reasoning_effort.insert(child, effort);
        }
        Ok(child)
    }

    /// Fill `child`'s (empty, managed) workspace with a copy of `source`.
    async fn fork_workspace(
        &self,
        parent: AgentId,
        child: AgentId,
        source: std::path::PathBuf,
        disk_budget: Option<u64>,
    ) -> Result<(), KernelError> {
        let target = self
            .sandbox_manager
            .workspace_dir_for_agent(child)
            .ok_or_else(|| policy("sub-agent workspace is unavailable"))?;
        let fork = tokio::task::spawn_blocking(move || {
            crate::overlay::WorkspaceFork::create(parent, &source, &target, disk_budget)
        })
        .await
        .map_err(|error| policy(format!("sub-agent workspace copy failed: {error}")))?
        .map_err(|error| policy(format!("sub-agent workspace copy failed: {error}")))?;
        self.workspace_forks.insert(child, fork);
        Ok(())
    }

    /// What sub-agent `child` (spawned by `parent` with a private workspace)
    /// changed in its copy: every changed file and an `apply_patch` envelope
    /// for the changes that apply cleanly. Nothing is applied: the parent
    /// applies the patch, if it wants it, through the gated `apply_patch`
    /// tool (and deletions with `delete_file`). Call it before the child is
    /// retired; killing the child removes its workspace. The record of the
    /// fork is in memory, so after a restart this is refused.
    pub async fn subagent_workspace_changes(
        &self,
        parent: AgentId,
        child: AgentId,
    ) -> Result<crate::overlay::WorkspaceChanges, KernelError> {
        let fork = self
            .workspace_forks
            .get(&child)
            .map(|fork| fork.clone())
            .filter(|fork| fork.parent == parent)
            .ok_or_else(|| {
                policy("no private workspace of this sub-agent is recorded for this parent")
            })?;
        tokio::task::spawn_blocking(move || fork.changes())
            .await
            .map_err(|error| policy(format!("sub-agent changes unavailable: {error}")))?
            .map_err(|error| policy(format!("sub-agent changes unavailable: {error}")))
    }

    /// Apply per-turn limits to `agent_id`'s executor (creating it if needed).
    /// Limits can only be set, not read back; they last for the executor's
    /// lifetime.
    pub async fn set_agent_turn_limits(
        &self,
        agent_id: AgentId,
        limits: TurnLimits,
    ) -> Result<(), KernelError> {
        let executor = self.ensure_executor(agent_id).await?;
        let mut executor = executor.lock().await;
        if let Some(max_steps) = limits.max_steps {
            executor.set_max_steps(max_steps);
        }
        if let Some(max_tool_calls) = limits.max_tool_calls {
            executor.set_max_tool_calls(max_tool_calls);
        }
        if let Some(deadline) = limits.deadline {
            executor.set_turn_deadline(deadline);
        }
        Ok(())
    }

    /// The id of the conversation `agent_id`'s turns are recorded in. Stable
    /// across restarts once the first turn has been saved.
    pub async fn agent_conversation_id(&self, agent_id: AgentId) -> Result<String, KernelError> {
        let executor = self.ensure_executor(agent_id).await?;
        let executor = executor.lock().await;
        Ok(executor.conversation_id.clone())
    }

    /// Place `agent_id` in research mode for `conversation`: until a plan is
    /// approved the gate admits only read-only tools. Durable — a restarted
    /// kernel restores the lockdown (never the approval).
    pub fn enter_research_mode(
        &self,
        agent_id: AgentId,
        conversation: &str,
    ) -> Result<(), KernelError> {
        self.syscall_gate
            .enter_research_mode(agent_id, conversation)
            .map_err(approval_error)?;
        self.context_manager
            .kv_put(agent_id, RUN_MODE_KV_KEY, conversation)?;
        Ok(())
    }

    /// Record the conversation's current plan. A plan that differs from the
    /// approved one revokes the approval.
    pub fn record_plan(
        &self,
        agent_id: AgentId,
        conversation: &str,
        plan_version: u64,
        digest: &str,
    ) -> Result<(), KernelError> {
        self.syscall_gate
            .record_plan(agent_id, conversation, plan_version, digest)
            .map_err(approval_error)
    }

    /// Approve exactly the recorded plan: the agent may make state-changing
    /// tool calls until the plan changes or the approval is revoked. Per-tool
    /// approvals, capabilities and MAC still apply to every call.
    ///
    /// This is a local, in-process operator action; no wire syscall, package
    /// or tool reaches it.
    pub fn approve_plan(
        &self,
        agent_id: AgentId,
        conversation: &str,
        plan_version: u64,
        digest: &str,
    ) -> Result<(), KernelError> {
        self.syscall_gate
            .approve_plan(agent_id, conversation, plan_version, digest)
            .map_err(approval_error)
    }

    /// Revoke `agent_id`'s plan approval. Returns whether one was in force.
    pub fn revoke_plan_approval(&self, agent_id: AgentId) -> bool {
        self.syscall_gate.revoke_plan_approval(agent_id)
    }

    /// Let sub-agent `child` change state while it carries out step `step_id`
    /// of `parent`'s approved plan.
    pub fn delegate_plan_step(
        &self,
        parent: AgentId,
        child: AgentId,
        step_id: &str,
    ) -> Result<(), KernelError> {
        self.syscall_gate
            .delegate_plan_step(parent, child, step_id)
            .map_err(approval_error)
    }

    /// End a step delegation; `child` is locked down again.
    pub fn end_plan_step_delegation(&self, child: AgentId) {
        self.syscall_gate.end_plan_step_delegation(child);
    }

    /// Remove `agent_id`'s run mode entirely (the gate's lockdown stage no
    /// longer applies to it).
    pub fn leave_run_mode(&self, agent_id: AgentId) -> Result<(), KernelError> {
        self.syscall_gate.leave_run_mode(agent_id);
        self.context_manager.kv_delete(agent_id, RUN_MODE_KV_KEY)?;
        Ok(())
    }

    /// The run mode the gate enforces for `agent_id`, if any.
    pub fn run_mode(&self, agent_id: AgentId) -> Option<RunModeStatus> {
        self.syscall_gate.run_mode(agent_id)
    }

    /// Restore a durable run mode after a restart. The agent comes back
    /// locked down; approvals are never restored.
    pub(crate) fn restore_run_mode(&self, agent_id: AgentId) {
        match self.context_manager.kv_get(agent_id, RUN_MODE_KV_KEY) {
            Ok(Some(conversation)) => {
                if let Err(error) = self
                    .syscall_gate
                    .enter_research_mode(agent_id, &conversation)
                {
                    tracing::error!(
                        target: "starlings::security",
                        agent = %agent_id,
                        "could not restore research mode after restart: {error}"
                    );
                }
            }
            Ok(None) => {}
            Err(error) => tracing::error!(
                target: "starlings::security",
                agent = %agent_id,
                "could not read the durable run mode: {error}"
            ),
        }
    }

    /// Write one session document into `agent_id`'s sandbox workspace under
    /// [`SESSION_MIRROR_DIR`], so tools and sub-agents can read it. Returns the
    /// path written, or `None` when the agent has no workspace directory.
    ///
    /// `file_name` must be a plain file name. The copy is a convenience
    /// mirror; the durable copy lives in the agent's KV store.
    pub fn mirror_session_file(
        &self,
        agent_id: AgentId,
        file_name: &str,
        content: &str,
    ) -> Result<Option<std::path::PathBuf>, KernelError> {
        if file_name.is_empty()
            || file_name.len() > 128
            || file_name.starts_with('.')
            || !file_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return Err(policy("invalid session file name"));
        }
        let Some(config) = self
            .sandbox_manager
            .get_sandbox_for_agent(agent_id)
            .and_then(|sandbox| self.sandbox_manager.sandbox_config(sandbox))
        else {
            return Ok(None);
        };
        let workspace = config.workspace_dir;
        if !workspace.is_dir() {
            return Ok(None);
        }
        let mut directory = workspace;
        for component in SESSION_MIRROR_DIR.split('/') {
            directory.push(component);
            // Never follow a link an agent may have planted in the workspace.
            match std::fs::symlink_metadata(&directory) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => return Err(policy("session mirror path is not a directory")),
                Err(_) => std::fs::create_dir(&directory)
                    .map_err(|error| policy(format!("cannot create session mirror: {error}")))?,
            }
        }
        let target = directory.join(file_name);
        if let Ok(metadata) = std::fs::symlink_metadata(&target) {
            if !metadata.is_file() {
                return Err(policy("session mirror target is not a regular file"));
            }
        }
        let staged = directory.join(format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4()));
        std::fs::write(&staged, content)
            .and_then(|()| std::fs::rename(&staged, &target))
            .map_err(|error| {
                let _ = std::fs::remove_file(&staged);
                policy(format!("cannot write session mirror: {error}"))
            })?;
        Ok(Some(target))
    }

    /// Copy the session documents of `source` (owned by `parent`) to `target`
    /// (owned by `child`). Used when a conversation is forked. Returns the
    /// number of documents copied.
    pub fn copy_session_files(
        &self,
        parent: AgentId,
        source: &str,
        child: AgentId,
        target: &str,
    ) -> Result<usize, KernelError> {
        let from = format!("{SESSION_KV_PREFIX}{source}:");
        let to = format!("{SESSION_KV_PREFIX}{target}:");
        let mut copied = 0;
        for key in self.context_manager.kv_list(parent)? {
            let Some(name) = key.strip_prefix(&from) else {
                continue;
            };
            if let Some(value) = self.context_manager.kv_get(parent, &key)? {
                self.context_manager
                    .kv_put(child, &format!("{to}{name}"), &value)?;
                copied += 1;
            }
        }
        Ok(copied)
    }
}
