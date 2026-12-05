//! Sandbox Manager — provides isolated execution environments for agents.
//!
//! Creates workspace directories with path canonicalization to prevent traversal,
//! network allowlist checking, and platform-aware isolation.

use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use cap_primitives::fs::FollowSymlinks;
use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};
use dashmap::DashMap;
use tokio_util::sync::CancellationToken;

use crate::vfs::workspace::{
    WorkspaceBinding, WorkspaceCapability, WorkspaceDirectory, WorkspaceExecution, WorkspaceKind,
    WorkspaceRequest, WorkspaceRight, WorkspaceStat, MAX_WORKSPACE_TRANSFER_BYTES,
};
use crate::{AgentId, IsolationLevel, SandboxConfig, SandboxError, SandboxId};

const MAX_FILESYSTEM_PATH_BYTES: usize = 4 * 1024;
const MAX_FILESYSTEM_CONTENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_FILESYSTEM_LIST_ENTRIES: usize = 4_096;
pub(crate) const MAX_NETWORK_URL_BYTES: usize = 4 * 1024;
pub(crate) const MAX_NETWORK_REQUEST_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_NETWORK_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_NETWORK_JSON_DEPTH: usize = 64;
const MAX_NETWORK_JSON_NODES: usize = 65_536;
pub(crate) const MAX_PROCESS_COMMAND_BYTES: usize = 4 * 1024;
pub(crate) const MAX_PROCESS_ARGUMENTS: usize = 1_024;
pub(crate) const MAX_PROCESS_ARGUMENT_BYTES: usize = 64 * 1024;
pub(crate) const MAX_PROCESS_ARGUMENT_BYTES_TOTAL: usize = 1024 * 1024;
#[cfg(test)]
type FilesystemTestPause = (Arc<AtomicBool>, Arc<AtomicBool>, Arc<AtomicBool>);

/// The Sandbox Manager trait.
#[async_trait::async_trait]
pub trait SandboxManager: Send + Sync {
    fn create_sandbox(
        &self,
        agent_id: AgentId,
        config: &SandboxConfig,
    ) -> Result<SandboxId, SandboxError>;
    fn destroy_sandbox(&self, sandbox_id: SandboxId) -> Result<(), SandboxError>;
    fn intercept_action(
        &self,
        sandbox_id: SandboxId,
        action: &SandboxAction,
    ) -> Result<(), SandboxError>;
    /// Intercept one action with exact syscall-gate evidence that a trusted
    /// local operator approved this single call. The default never converts an
    /// approval into ambient peripheral authority: custom managers must still
    /// opt in by overriding this method.
    fn intercept_action_with_operator_grant(
        &self,
        sandbox_id: SandboxId,
        action: &SandboxAction,
        operator_granted: bool,
    ) -> Result<(), SandboxError> {
        if matches!(action, SandboxAction::PeripheralAccess(_)) {
            let _ = operator_granted;
            return Err(SandboxError::BoundaryViolation(
                "peripheral access requires a supported grant-aware sandbox".into(),
            ));
        }
        self.intercept_action(sandbox_id, action)
    }
    /// Resolve the exact filesystem target that a provider may use. Relative
    /// paths are rooted in the sandbox workspace and the returned target has
    /// passed the same traversal/symlink boundary check as `intercept_action`.
    fn resolve_file_path(
        &self,
        sandbox_id: SandboxId,
        path: &Path,
    ) -> Result<PathBuf, SandboxError>;
    /// Execute a filesystem operation through the sandbox's directory
    /// capability. Providers never reopen an authorized host pathname for
    /// non-trusted agents.
    fn execute_filesystem(
        &self,
        sandbox_id: SandboxId,
        operation: &str,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, SandboxError>;
    /// Execute a filesystem operation with cooperative cancellation. Concrete
    /// managers should stop before the next irreversible mutation after
    /// cancellation is observed. The default preserves compatibility for
    /// external managers while failing before dispatch when already cancelled.
    fn execute_filesystem_controlled(
        &self,
        sandbox_id: SandboxId,
        operation: &str,
        parameters: &serde_json::Value,
        cancellation: &CancellationToken,
    ) -> Result<serde_json::Value, SandboxError> {
        if cancellation.is_cancelled() {
            return Err(SandboxError::BoundaryViolation(
                "sandbox filesystem execution cancelled".into(),
            ));
        }
        self.execute_filesystem(sandbox_id, operation, parameters)
    }
    /// Execute a broker-authenticated workspace-capability request. Backends
    /// without this contract fail closed instead of treating it as a pathname.
    fn execute_filesystem_scoped(
        &self,
        sandbox_id: SandboxId,
        operation: &str,
        parameters: &serde_json::Value,
        context: Option<&WorkspaceRequest>,
        cancellation: &CancellationToken,
    ) -> Result<WorkspaceExecution, SandboxError> {
        if context.is_some() {
            return Err(SandboxError::BoundaryViolation(
                "workspace capabilities unsupported".into(),
            ));
        }
        self.execute_filesystem_controlled(sandbox_id, operation, parameters, cancellation)
            .map(|data| WorkspaceExecution { data, opened: None })
    }
    /// Execute HTTP through a client bound to the policy-validated DNS answers.
    /// Redirects and ambient proxy configuration are disabled.
    async fn execute_network(
        &self,
        sandbox_id: SandboxId,
        operation: &str,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, SandboxError>;
    /// Execute an application command in the configured host-isolation
    /// backend. `Process` uses the bubblewrap launcher on Linux and is
    /// refused elsewhere; `Container` uses the hardened rootless OCI backend
    /// on Linux.
    async fn execute_process(
        &self,
        sandbox_id: SandboxId,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, SandboxError>;
    fn isolation_level(&self, sandbox_id: SandboxId) -> Result<IsolationLevel, SandboxError>;
    fn get_sandbox_for_agent(&self, agent_id: AgentId) -> Option<SandboxId>;
}

/// An action that may be intercepted by the sandbox.
#[derive(Debug, Clone)]
pub enum SandboxAction {
    /// File system access to a path.
    FileAccess(PathBuf),
    /// Network access to a host.
    NetworkAccess(String),
    /// Process execution.
    ProcessExec(String),
    /// Browser navigation/download target.
    BrowserAccess(String),
    /// Peripheral operation name.
    PeripheralAccess(String),
    /// Namespace-governed inter-agent communication.
    Ipc,
    /// Access to the caller's kernel-owned persistent data, with no host path.
    AgentData,
}

/// Internal sandbox state.
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct SandboxState {
    id: SandboxId,
    agent_id: AgentId,
    workspace_alias: PathBuf,
    workspace_dir: PathBuf,
    allowed_network_hosts: HashSet<String>,
    isolation_level: IsolationLevel,
    managed_workspace: bool,
    workspace: Arc<Mutex<Option<Dir>>>,
    workspace_directories: Arc<Mutex<Vec<Weak<WorkspaceDirectory>>>>,
    max_disk_usage_bytes: Option<u64>,
    max_memory_bytes: Option<u64>,
    container_image: Option<String>,
    operation_lock: Arc<Mutex<()>>,
    process_lock: Arc<tokio::sync::Semaphore>,
    /// Verifier sandbox: commands run on a private copy of the workspace,
    /// without network, and never with an escalation.
    verification_view: bool,
}

/// Concrete sandbox manager implementation.
pub struct SandboxManagerImpl {
    sandboxes: DashMap<SandboxId, SandboxState>,
    agent_sandboxes: DashMap<AgentId, SandboxId>,
    /// Operator settings for the native process sandbox.
    process_settings: std::sync::RwLock<crate::process_sandbox::ProcessSandboxSettings>,
    /// Directory that holds this kernel's managed workspaces. `None` keeps
    /// the legacy location under the system temporary directory
    /// ([`Self::managed_root`]).
    workspace_root: std::sync::RwLock<Option<PathBuf>>,
    /// Name of this kernel's own directory inside the workspace base: the
    /// store's identity (see [`SandboxManagerImpl::store_root_name`]) or, for
    /// a kernel without a durable store, `instance-<uuid>`. Only that
    /// directory is ever swept ([`SandboxManagerImpl::workspace_root`]).
    store_name: String,
    /// Remove this kernel's own root when the manager is dropped. Set for
    /// per-instance roots, whose workspaces cannot outlive the kernel.
    remove_root_on_drop: bool,
    /// Managed workspaces this manager has created or restored and not yet
    /// destroyed. Reconciliation never removes a path in this set. It is per
    /// manager, so two kernels in one process behave like two processes.
    live_managed: Mutex<HashSet<PathBuf>>,
    /// Syscall gate (escalation approvals, PID lookup) and audit sink.
    gate: std::sync::OnceLock<(
        Arc<crate::syscall_gate::SyscallGate>,
        Arc<dyn crate::syscall_gate::AuditSink>,
    )>,
    #[cfg(test)]
    fail_next_destroy: AtomicBool,
    #[cfg(test)]
    filesystem_pause: Mutex<Option<FilesystemTestPause>>,
}

impl Drop for SandboxManagerImpl {
    fn drop(&mut self) {
        let root = self.workspace_root();
        if !self.remove_root_on_drop {
            // An empty store root is recreated on demand; removing it (never
            // recursively) keeps the workspace base tidy.
            let _ = std::fs::remove_dir(&root);
            return;
        }
        // Close every directory capability first: Windows refuses to remove a
        // directory while a handle to it is open.
        self.agent_sandboxes.clear();
        self.sandboxes.clear();
        if let Err(error) = std::fs::remove_dir_all(&root) {
            if error.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(
                    root = %root.display(),
                    "could not remove the per-instance managed workspace root: {error}"
                );
            }
        }
    }
}

/// Hex characters of the canonical database path digest in a store's
/// managed-workspace root name.
const STORE_ROOT_PATH_DIGEST_CHARS: usize = 16;

impl Default for SandboxManagerImpl {
    fn default() -> Self {
        Self::new()
    }
}

impl SandboxManagerImpl {
    pub(crate) fn sandbox_config(&self, id: SandboxId) -> Option<SandboxConfig> {
        self.sandboxes.get(&id).map(|state| SandboxConfig {
            workspace_dir: state.workspace_dir.clone(),
            allowed_network_hosts: Some(state.allowed_network_hosts.iter().cloned().collect()),
            isolation_level: state.isolation_level.clone(),
            max_disk_usage_bytes: state.max_disk_usage_bytes,
            max_memory_bytes: state.max_memory_bytes,
            container_image: state.container_image.clone(),
        })
    }
    const MANAGED_MARKER: &'static str = ".starlings-managed";
    /// Marker written by builds that predate the Starlings rename. Read-only:
    /// such workspaces stay recognised as managed; new ones get the new marker.
    const LEGACY_MANAGED_MARKER: &'static str = ".aiagentos-managed";

    /// Manager for a kernel without a durable store (an in-memory kernel).
    /// Its managed workspaces go in a fresh `instance-<uuid>` directory of
    /// the workspace base, which is removed, with every workspace in it, when
    /// the manager is dropped.
    pub fn new() -> Self {
        Self::with_store_name(format!("instance-{}", uuid::Uuid::new_v4()), true)
    }

    /// Manager for the persistent store with this `installation_id` whose
    /// database is at `canonical_database_path`. Its managed workspaces go in
    /// [`Self::store_root_name`] inside the workspace base, which survives
    /// the manager so a restarted kernel finds its agents' workspaces again.
    /// The caller must own the store exclusively (the kernel holds the
    /// store's database lease).
    pub fn for_store(installation_id: &str, canonical_database_path: &Path) -> Self {
        Self::with_store_name(
            Self::store_root_name(installation_id, canonical_database_path),
            false,
        )
    }

    pub(crate) fn with_store_name(store_name: String, remove_root_on_drop: bool) -> Self {
        #[cfg(target_os = "linux")]
        {
            static ORPHAN_CLEANUP: std::sync::Once = std::sync::Once::new();
            ORPHAN_CLEANUP.call_once(crate::docker_sandbox::cleanup_orphans_best_effort);
        }
        Self {
            sandboxes: DashMap::new(),
            agent_sandboxes: DashMap::new(),
            process_settings: Default::default(),
            workspace_root: std::sync::RwLock::new(None),
            store_name,
            remove_root_on_drop,
            live_managed: Mutex::new(HashSet::new()),
            gate: std::sync::OnceLock::new(),
            #[cfg(test)]
            fail_next_destroy: AtomicBool::new(false),
            #[cfg(test)]
            filesystem_pause: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn fail_next_destroy_for_test(&self) {
        self.fail_next_destroy.store(true, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn pause_next_filesystem_for_test(
        &self,
    ) -> (Arc<AtomicBool>, Arc<AtomicBool>, Arc<AtomicBool>) {
        let entered = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let cancellation_observed = Arc::new(AtomicBool::new(false));
        *self
            .filesystem_pause
            .lock()
            .expect("filesystem test pause lock") = Some((
            entered.clone(),
            release.clone(),
            cancellation_observed.clone(),
        ));
        (entered, release, cancellation_observed)
    }

    /// Replace the operator settings of the native process sandbox.
    pub fn configure_process_sandbox(
        &self,
        settings: crate::process_sandbox::ProcessSandboxSettings,
    ) {
        if let Ok(mut current) = self.process_settings.write() {
            *current = settings;
        }
    }

    /// Turn `agent_id`'s sandbox into a verification view: from now on its
    /// commands run on a private copy of the workspace that is discarded
    /// afterwards, never reach the network, and cannot carry an escalation.
    /// Only the native process backend can provide that; with any other
    /// isolation level commands are refused. There is no way back.
    pub fn set_verification_view(&self, agent_id: AgentId) -> Result<(), SandboxError> {
        let sandbox = self
            .agent_sandboxes
            .get(&agent_id)
            .map(|entry| *entry.value())
            .ok_or_else(|| SandboxError::BoundaryViolation("Sandbox not found".to_string()))?;
        let mut state = self
            .sandboxes
            .get_mut(&sandbox)
            .ok_or_else(|| SandboxError::BoundaryViolation("Sandbox not found".to_string()))?;
        state.verification_view = true;
        state.allowed_network_hosts.clear();
        Ok(())
    }

    /// Host path of the workspace of the agent's sandbox, when it has one.
    pub fn workspace_dir_for_agent(&self, agent_id: AgentId) -> Option<PathBuf> {
        let sandbox = self.get_sandbox_for_agent(agent_id)?;
        self.sandboxes
            .get(&sandbox)
            .map(|state| state.workspace_dir.clone())
    }

    /// Run one hook program in the native process sandbox (see
    /// [`crate::hooks`]): the same bubblewrap, seccomp and limit contract as
    /// `run_command`, with the agent's workspace bound **read-only**, no
    /// network, the event on standard input, and the hook's own timeout.
    /// An agent without a sandbox gets an empty private directory as its
    /// workspace. Where the process sandbox is unavailable the hook is not
    /// run and the reason is returned; there is no unconfined fallback.
    pub async fn run_hook_process(
        &self,
        invocation: &crate::hooks::HookInvocation,
    ) -> Result<crate::hooks::HookProcessOutput, String> {
        #[cfg(target_os = "linux")]
        {
            use crate::process_sandbox as native;
            let settings = self.process_settings();
            let bwrap = native::availability(&settings)?;
            let state = self
                .get_sandbox_for_agent(invocation.agent_id)
                .and_then(|sandbox| self.sandboxes.get(&sandbox).map(|state| state.clone()));
            let scratch = match &state {
                Some(_) => None,
                None => Some(
                    PrivateDirectory::create()
                        .map_err(|error| format!("hook workspace could not be created: {error}"))?,
                ),
            };
            let workspace = match (&state, &scratch) {
                (Some(state), _) => state.workspace_dir.clone(),
                (None, Some(directory)) => directory.0.clone(),
                (None, None) => return Err("hook workspace unavailable".into()),
            };
            let mut readonly_paths = settings.readonly_paths.clone();
            readonly_paths.extend(invocation.readonly_paths.iter().cloned());
            let mut limits = native::ProcessLimits::for_sandbox(
                state.as_ref().and_then(|state| state.max_memory_bytes),
                Some(crate::hooks::HOOK_MAX_FILE_BYTES),
            );
            limits.timeout = invocation.timeout;
            limits.max_output_bytes = crate::hooks::HOOK_MAX_OUTPUT_BYTES;
            let result = native::execute_with_input(
                native::LaunchSpec {
                    bwrap: &bwrap,
                    workspace: &workspace,
                    program: &invocation.program,
                    arguments: &invocation.arguments,
                    limits,
                    readonly_paths: &readonly_paths,
                    writable_paths: &[],
                    network: None,
                },
                native::LaunchInput {
                    stdin: Some(&invocation.stdin),
                    workspace_read_only: true,
                },
            )
            .await;
            drop(scratch);
            let value = result?;
            Ok(crate::hooks::HookProcessOutput {
                stdout: value
                    .get("stdout")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                exit_code: value
                    .get("exit_code")
                    .and_then(serde_json::Value::as_i64)
                    .and_then(|code| i32::try_from(code).ok()),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = invocation;
            Err(
                "hooks run only in the Linux process sandbox, which this platform does not have"
                    .into(),
            )
        }
    }

    /// Current operator settings of the native process sandbox.
    pub fn process_settings(&self) -> crate::process_sandbox::ProcessSandboxSettings {
        self.process_settings
            .read()
            .map(|settings| settings.clone())
            .unwrap_or_default()
    }

    /// Attach the syscall gate that holds escalation approvals and the audit
    /// sink that receives egress-proxy and escalation decisions. The first
    /// attachment wins; without one, escalations that need approval are
    /// refused and decisions are only traced.
    pub fn attach_gate(
        &self,
        gate: Arc<crate::syscall_gate::SyscallGate>,
        audit: Arc<dyn crate::syscall_gate::AuditSink>,
    ) {
        let _ = self.gate.set((gate, audit));
    }

    /// Sandbox for an agent created without an explicit one:
    /// [`Self::default_config`], with the operator-selected isolation level
    /// and network allow list applied. Process isolation is selected only
    /// where a native backend exists (Linux).
    pub fn default_agent_config(&self) -> SandboxConfig {
        let settings = self.process_settings();
        let mut config = self.default_config();
        if cfg!(target_os = "linux")
            && settings.isolation == crate::process_sandbox::DefaultIsolation::Process
        {
            config.isolation_level = IsolationLevel::Process;
        }
        if !settings.allowed_network_hosts.is_empty() {
            config.allowed_network_hosts = Some(settings.allowed_network_hosts);
        }
        config
    }

    /// Secure default used by all production agent-creation paths that do not
    /// carry an explicit operator sandbox. Network and host process access are
    /// denied; the workspace is a fresh UUID leaf of this kernel's own root
    /// ([`Self::workspace_root`]) and is owned by the sandbox manager.
    pub fn default_config(&self) -> SandboxConfig {
        SandboxConfig {
            workspace_dir: self.new_managed_workspace_path(),
            allowed_network_hosts: Some(Vec::new()),
            max_disk_usage_bytes: Some(100 * 1024 * 1024),
            max_memory_bytes: Some(256 * 1024 * 1024),
            isolation_level: IsolationLevel::Filesystem,
            container_image: None,
        }
    }

    /// The legacy location of managed workspaces:
    /// `<system temporary directory>/starlings-workspaces`. It is also the
    /// workspace base of a kernel with no configured base. Builds before
    /// per-store roots put workspaces directly in it as UUID leaves, shared
    /// by every runtime; those are re-attached for this store's running or
    /// paused agents and removed for its stopped ones, but never swept.
    pub fn managed_root() -> PathBuf {
        std::env::temp_dir().join("starlings-workspaces")
    }

    /// Name of a persistent store's own directory in the workspace base:
    /// `<installation_id>-<digest>`, where the digest is the first 16 hex
    /// characters of the SHA-256 of the canonical database path. The
    /// installation id is immutable for the store; the path digest separates
    /// copies or restores of one database opened at different paths, which
    /// share the installation id. The name never parses as a UUID, so a
    /// build that sweeps UUID leaves of the base never removes it.
    pub fn store_root_name(installation_id: &str, canonical_database_path: &Path) -> String {
        let digest = ring::digest::digest(
            &ring::digest::SHA256,
            canonical_database_path.as_os_str().as_encoded_bytes(),
        );
        let hex = digest
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        format!("{installation_id}-{}", &hex[..STORE_ROOT_PATH_DIGEST_CHARS])
    }

    /// Keep this kernel's managed workspaces under `root` (the
    /// `[sandbox] workspace_root` setting; `<data_dir>/workspaces` by
    /// default), in this kernel's own directory inside it
    /// ([`Self::workspace_root`]). A relative path is made absolute against
    /// the current directory. Call before agents are created or restored.
    /// The directories are created, private to the service user, with the
    /// first workspace.
    pub fn set_workspace_root(&self, root: &Path) -> Result<(), SandboxError> {
        let root = std::path::absolute(root)
            .map_err(|error| SandboxError::CreationFailed(error.to_string()))?;
        if let Ok(mut current) = self.workspace_root.write() {
            *current = Some(root);
        }
        Ok(())
    }

    /// The workspace base: the configured root ([`Self::set_workspace_root`])
    /// or, without one, [`Self::managed_root`]. Several stores may share it.
    pub fn workspace_base(&self) -> PathBuf {
        self.workspace_root
            .read()
            .ok()
            .and_then(|root| root.clone())
            .unwrap_or_else(Self::managed_root)
    }

    /// This kernel's own root: its store's directory in
    /// [`Self::workspace_base`]. New managed workspaces are created here, and
    /// start-up reconciliation never looks anywhere else.
    pub fn workspace_root(&self) -> PathBuf {
        self.workspace_base().join(&self.store_name)
    }

    /// A fresh managed workspace path: a UUID leaf of
    /// [`Self::workspace_root`]. Nothing is created until a sandbox is.
    pub fn new_managed_workspace_path(&self) -> PathBuf {
        self.workspace_root().join(uuid::Uuid::new_v4().to_string())
    }

    /// Roots earlier builds created managed workspaces in, as UUID leaves:
    /// the workspace base itself and the legacy temporary root. Possibly
    /// shared with other stores, so they are never swept.
    fn previous_managed_roots(&self) -> Vec<PathBuf> {
        let mut roots = vec![self.workspace_base()];
        let legacy = Self::managed_root();
        if !roots.contains(&legacy) {
            roots.push(legacy);
        }
        roots
    }

    fn uuid_leaf(path: &Path) -> bool {
        path.file_name()
            .and_then(|leaf| leaf.to_str())
            .is_some_and(|leaf| uuid::Uuid::parse_str(leaf).is_ok())
    }

    /// Whether `config` names a managed workspace of this kernel: a UUID
    /// leaf of its own root ([`Self::workspace_root`]; ownership comes from
    /// that root, derived from the store identity, and the store's agent
    /// rows, never from a file inside the agent-writable workspace), or a
    /// workspace an earlier build created in a previous root. See
    /// [`Self::is_managed_config`].
    pub fn is_managed_workspace(&self, config: &SandboxConfig) -> bool {
        let own = std::fs::canonicalize(self.workspace_root()).ok();
        let parent = config
            .workspace_dir
            .parent()
            .and_then(|parent| std::fs::canonicalize(parent).ok());
        if own.is_some() && parent == own && Self::uuid_leaf(&config.workspace_dir) {
            return true;
        }
        self.previous_managed_roots()
            .iter()
            .any(|root| Self::is_managed_under(root, config))
    }

    /// Whether `config` names a managed workspace under the legacy root
    /// ([`Self::managed_root`]). Prefer [`Self::is_managed_workspace`], which
    /// also knows this kernel's own root.
    pub fn is_managed_config(config: &SandboxConfig) -> bool {
        Self::is_managed_under(&Self::managed_root(), config)
    }

    fn is_managed_under(root: &Path, config: &SandboxConfig) -> bool {
        let reserved_root = std::fs::canonicalize(root).ok();
        let parent = config
            .workspace_dir
            .parent()
            .and_then(|parent| std::fs::canonicalize(parent).ok());
        if reserved_root.is_none()
            || parent != reserved_root
            || !Self::uuid_leaf(&config.workspace_dir)
        {
            return false;
        }
        if config.workspace_dir.join(Self::MANAGED_MARKER).is_file()
            || config
                .workspace_dir
                .join(Self::LEGACY_MANAGED_MARKER)
                .is_file()
        {
            return true;
        }
        // Compatibility for managed workspaces created before the durable
        // marker existed. The internal root is reserved, the leaf is a UUID,
        // and strict ownership/mode must still prove it was service-managed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            std::fs::metadata(&config.workspace_dir).is_ok_and(|metadata| {
                metadata.uid() == unsafe { libc::geteuid() }
                    && metadata.permissions().mode() & 0o077 == 0
            })
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    fn ensure_managed_root_at(root: &Path) -> Result<PathBuf, SandboxError> {
        std::fs::create_dir_all(root)
            .map_err(|error| SandboxError::CreationFailed(error.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};

            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))
                .map_err(|error| SandboxError::CreationFailed(error.to_string()))?;
            let metadata = std::fs::metadata(root)
                .map_err(|error| SandboxError::CreationFailed(error.to_string()))?;
            if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
                return Err(SandboxError::CreationFailed(
                    "managed workspace root must be private to the service user".into(),
                ));
            }
        }
        std::fs::canonicalize(root).map_err(|error| SandboxError::CreationFailed(error.to_string()))
    }

    /// Create the workspace base and this kernel's own root, both private to
    /// the service user, and return the canonical own root.
    fn ensure_own_root(&self) -> Result<PathBuf, SandboxError> {
        Self::ensure_managed_root_at(&self.workspace_base())?;
        Self::ensure_managed_root_at(&self.workspace_root())
    }

    /// Remove UUID-named managed workspaces in this kernel's own root
    /// ([`Self::workspace_root`]) that have no live persisted agent. A crash
    /// may occur before the agent row is written, so the store-owned root
    /// plus a UUID leaf is the cleanup authority. Nothing outside that root
    /// is touched: not another store's root, not another kernel instance's,
    /// and not a previous (possibly shared) root.
    pub fn reconcile_managed_workspaces(
        &self,
        active_workspaces: &HashSet<PathBuf>,
    ) -> Result<usize, SandboxError> {
        // Keep discovery and deletion atomic with managed-workspace creation
        // and destruction. Without this guard, reconciliation can observe a
        // newly created directory before its live registration is published.
        let live = self.live_managed.lock().map_err(|_| {
            SandboxError::DestructionFailed("managed workspace registry unavailable".into())
        })?;
        if std::fs::symlink_metadata(self.workspace_root())
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            // No workspace was ever created here: nothing to sweep.
            return Ok(0);
        }
        let root = self.ensure_own_root()?;
        let mut active = active_workspaces
            .iter()
            .filter_map(|path| std::fs::canonicalize(path).ok())
            .collect::<HashSet<_>>();
        active.extend(live.iter().cloned());
        let mut removed = 0;
        for entry in std::fs::read_dir(&root)
            .map_err(|error| SandboxError::DestructionFailed(error.to_string()))?
        {
            let entry =
                entry.map_err(|error| SandboxError::DestructionFailed(error.to_string()))?;
            removed += usize::from(Self::reconcile_managed_entry(&root, &active, entry)?);
        }
        Ok(removed)
    }

    /// Remove the given managed workspaces of this store's agents that are no
    /// longer live (stopped or failed) when an earlier build created them in
    /// a previous root (the workspace base itself or the legacy temporary
    /// root), which [`Self::reconcile_managed_workspaces`] never sweeps
    /// because other stores may share it. Only UUID leaves directly under a
    /// previous root that this store's database records are touched; paths
    /// still registered live are kept. Returns how many were removed.
    pub fn reclaim_legacy_managed_workspaces(
        &self,
        retired: &HashSet<PathBuf>,
    ) -> Result<usize, SandboxError> {
        let live = self.live_managed.lock().map_err(|_| {
            SandboxError::DestructionFailed("managed workspace registry unavailable".into())
        })?;
        let mut removed = 0;
        for previous in self.previous_managed_roots() {
            let Ok(root) = std::fs::canonicalize(&previous) else {
                continue;
            };
            for path in retired {
                if !Self::uuid_leaf(path) || path.parent() != Some(previous.as_path()) {
                    continue;
                }
                let reclaim = || -> std::io::Result<bool> {
                    if !std::fs::symlink_metadata(path)?.is_dir() {
                        return Ok(false);
                    }
                    let canonical = std::fs::canonicalize(path)?;
                    if canonical.parent() != Some(root.as_path()) || live.contains(&canonical) {
                        return Ok(false);
                    }
                    std::fs::remove_dir_all(&canonical)?;
                    Ok(true)
                };
                match reclaim() {
                    Ok(done) => removed += usize::from(done),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(SandboxError::DestructionFailed(error.to_string())),
                }
            }
        }
        Ok(removed)
    }

    fn reconcile_managed_entry(
        root: &Path,
        active: &HashSet<PathBuf>,
        entry: std::fs::DirEntry,
    ) -> Result<bool, SandboxError> {
        let reconcile = || -> std::io::Result<bool> {
            let file_type = entry.file_type()?;
            if !file_type.is_dir()
                || uuid::Uuid::parse_str(&entry.file_name().to_string_lossy()).is_err()
            {
                return Ok(false);
            }
            let path = entry.path();
            let canonical = std::fs::canonicalize(&path)?;
            if canonical.parent() != Some(root) || active.contains(&canonical) {
                return Ok(false);
            }
            std::fs::remove_dir_all(&canonical)?;
            Ok(true)
        };
        match reconcile() {
            Ok(removed) => Ok(removed),
            // An external cleanup may remove a discovered entry before its
            // metadata or deletion. Absence already satisfies reconciliation.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(SandboxError::DestructionFailed(error.to_string())),
        }
    }

    #[cfg(test)]
    pub(crate) fn structural_counts(&self) -> (usize, usize) {
        (self.sandboxes.len(), self.agent_sandboxes.len())
    }

    /// Create a sandbox whose workspace is owned by this manager: it must be
    /// a UUID leaf of [`Self::workspace_root`] (for example
    /// [`Self::new_managed_workspace_path`]); it is registered live at once
    /// and removed when the sandbox is destroyed.
    pub fn create_managed_sandbox(
        &self,
        agent_id: AgentId,
        config: &SandboxConfig,
    ) -> Result<SandboxId, SandboxError> {
        self.create_sandbox_inner(agent_id, config, true, false)
    }

    /// Restore a persisted agent's managed sandbox. Like
    /// [`Self::create_managed_sandbox`], but also accepts a workspace an
    /// earlier build recorded in a previous root.
    pub(crate) fn restore_managed_sandbox(
        &self,
        agent_id: AgentId,
        config: &SandboxConfig,
    ) -> Result<SandboxId, SandboxError> {
        self.create_sandbox_inner(agent_id, config, true, true)
    }

    fn create_sandbox_inner(
        &self,
        agent_id: AgentId,
        config: &SandboxConfig,
        managed_workspace: bool,
        accept_previous_roots: bool,
    ) -> Result<SandboxId, SandboxError> {
        if self.agent_sandboxes.contains_key(&agent_id) {
            return Err(SandboxError::CreationFailed(
                "agent already has a sandbox".into(),
            ));
        }
        // The Linux backend (bubblewrap) is probed when a command runs, so
        // filesystem tools keep working on a host without it while commands
        // fail closed. Other platforms have no native backend yet.
        #[cfg(not(target_os = "linux"))]
        if config.isolation_level == IsolationLevel::Process {
            return Err(SandboxError::CreationFailed(
                "native process isolation is only available on Linux; macOS is tracked in #335 and Windows in #336"
                    .into(),
            ));
        }
        if config.isolation_level == IsolationLevel::Container {
            #[cfg(not(target_os = "linux"))]
            {
                return Err(SandboxError::CreationFailed(
                    "container isolation is unsupported on this platform".into(),
                ));
            }
            #[cfg(target_os = "linux")]
            {
                let image = config.container_image.as_deref().ok_or_else(|| {
                    SandboxError::CreationFailed(
                        "container isolation requires a digest-pinned image".into(),
                    )
                })?;
                crate::docker_sandbox::validate_digest_image(image)
                    .map_err(SandboxError::CreationFailed)?;
            }
        }
        // Hold the registry guard before touching a managed directory so
        // reconciliation cannot mistake an in-progress creation for an
        // orphan. The guard stays held until the path is published below.
        let mut managed_registry = if managed_workspace {
            Some(self.live_managed.lock().map_err(|_| {
                SandboxError::CreationFailed("managed workspace registry unavailable".into())
            })?)
        } else {
            None
        };
        let managed_root = if managed_workspace {
            let parent = config.workspace_dir.parent().ok_or_else(|| {
                SandboxError::CreationFailed("managed workspace path is invalid".into())
            })?;
            // This kernel's own root always exists. A previous root is
            // accepted only when restoring a workspace recorded under it.
            let mut roots = vec![self.ensure_own_root()?];
            if accept_previous_roots {
                for previous in self.previous_managed_roots() {
                    if parent == previous {
                        roots.push(Self::ensure_managed_root_at(&previous)?);
                    }
                }
            }
            let parent = std::fs::canonicalize(parent)
                .map_err(|error| SandboxError::CreationFailed(error.to_string()))?;
            let valid_leaf = config
                .workspace_dir
                .file_name()
                .and_then(|leaf| leaf.to_str())
                .is_some_and(|leaf| uuid::Uuid::parse_str(leaf).is_ok());
            let root = roots.into_iter().find(|root| *root == parent);
            let Some(root) = root.filter(|_| valid_leaf) else {
                return Err(SandboxError::CreationFailed(
                    "managed workspace must be a UUID leaf of the private managed root".into(),
                ));
            };
            Some(root)
        } else {
            None
        };
        if !config.workspace_dir.is_absolute() {
            return Err(SandboxError::CreationFailed(
                "sandbox workspace must be an absolute path".into(),
            ));
        }
        let workspace_dir = if config.isolation_level == IsolationLevel::Trusted {
            // Trusted operator policy may relax network/process controls, but
            // agent filesystem tools still receive only a directory
            // capability rooted here. Create an absent explicit workspace,
            // then pin its canonical identity before any request is admitted.
            std::fs::create_dir_all(&config.workspace_dir)
                .map_err(|error| SandboxError::CreationFailed(error.to_string()))?;
            std::fs::canonicalize(&config.workspace_dir)
                .map_err(|error| SandboxError::CreationFailed(error.to_string()))?
        } else {
            #[cfg(unix)]
            let existed = config.workspace_dir.exists();
            if managed_workspace
                && std::fs::symlink_metadata(&config.workspace_dir)
                    .is_ok_and(|metadata| metadata.file_type().is_symlink())
            {
                return Err(SandboxError::CreationFailed(
                    "managed workspace cannot be a symbolic link".into(),
                ));
            }
            std::fs::create_dir_all(&config.workspace_dir)
                .map_err(|error| SandboxError::CreationFailed(error.to_string()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};

                let metadata = std::fs::metadata(&config.workspace_dir)
                    .map_err(|error| SandboxError::CreationFailed(error.to_string()))?;
                if metadata.uid() != unsafe { libc::geteuid() } {
                    return Err(SandboxError::CreationFailed(
                        "untrusted sandbox workspace must be owned by the service user".into(),
                    ));
                }
                // A directory this call created, and the private managed
                // workspace, are made owner-only. A directory that already
                // existed outside the managed root is the user's (typically
                // the directory the CLI was started in): its permissions are
                // never changed, only reported when others may write to it.
                if !existed || (managed_workspace && metadata.mode() & 0o077 != 0) {
                    std::fs::set_permissions(
                        &config.workspace_dir,
                        std::fs::Permissions::from_mode(0o700),
                    )
                    .map_err(|error| SandboxError::CreationFailed(error.to_string()))?;
                } else if metadata.mode() & 0o022 != 0 {
                    tracing::warn!(
                        workspace = %config.workspace_dir.display(),
                        mode = format!("{:o}", metadata.mode() & 0o777),
                        "the workspace is writable by other users; its permissions are left as they are"
                    );
                }
            }
            let workspace = std::fs::canonicalize(&config.workspace_dir)
                .map_err(|error| SandboxError::CreationFailed(error.to_string()))?;
            if managed_root
                .as_ref()
                .is_some_and(|root| workspace.parent() != Some(root.as_path()))
            {
                return Err(SandboxError::CreationFailed(
                    "managed workspace escaped the private managed root".into(),
                ));
            }
            workspace
        };
        if managed_root.is_some() {
            let marker = workspace_dir.join(Self::MANAGED_MARKER);
            std::fs::write(&marker, [])
                .map_err(|error| SandboxError::CreationFailed(error.to_string()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600))
                    .map_err(|error| SandboxError::CreationFailed(error.to_string()))?;
            }
        }
        let workspace = Some(
            Dir::open_ambient_dir(&workspace_dir, ambient_authority())
                .map_err(|error| SandboxError::CreationFailed(error.to_string()))?,
        );
        let sandbox_id = uuid::Uuid::new_v4();
        let allowed_hosts = config
            .allowed_network_hosts
            .as_ref()
            .map(|hosts| hosts.iter().map(|host| host.to_ascii_lowercase()).collect())
            .unwrap_or_default();
        let state = SandboxState {
            id: sandbox_id,
            agent_id,
            workspace_alias: config.workspace_dir.clone(),
            workspace_dir: workspace_dir.clone(),
            allowed_network_hosts: allowed_hosts,
            isolation_level: config.isolation_level.clone(),
            managed_workspace,
            workspace: Arc::new(Mutex::new(workspace)),
            workspace_directories: Arc::new(Mutex::new(Vec::new())),
            max_disk_usage_bytes: config.max_disk_usage_bytes,
            max_memory_bytes: config.max_memory_bytes,
            container_image: config.container_image.clone(),
            operation_lock: Arc::new(Mutex::new(())),
            process_lock: Arc::new(tokio::sync::Semaphore::new(1)),
            verification_view: false,
        };
        if managed_workspace {
            managed_registry
                .as_mut()
                .ok_or_else(|| {
                    SandboxError::CreationFailed("managed workspace registry unavailable".into())
                })?
                .insert(workspace_dir.clone());
        }
        self.sandboxes.insert(sandbox_id, state);
        self.agent_sandboxes.insert(agent_id, sandbox_id);
        Ok(sandbox_id)
    }

    /// Resolve the target or its nearest existing ancestor and ensure it stays
    /// beneath the already-canonical workspace. This rejects existing symlink
    /// escapes and safely handles a not-yet-created final path.
    fn is_within_boundary(workspace: &Path, target: &Path) -> bool {
        if !target.is_absolute() {
            return false;
        }
        let workspace = match std::fs::canonicalize(workspace) {
            Ok(path) => path,
            Err(_) => return false,
        };
        let mut existing = target;
        while !existing.exists() {
            let Some(parent) = existing.parent() else {
                return false;
            };
            if parent == existing {
                return false;
            }
            existing = parent;
        }
        std::fs::canonicalize(existing)
            .map(|path| path.starts_with(&workspace))
            .unwrap_or(false)
    }

    fn resolve_against_state(state: &SandboxState, path: &Path) -> Result<PathBuf, SandboxError> {
        let target = if path.is_absolute() {
            path.to_path_buf()
        } else {
            state.workspace_dir.join(path)
        };
        if !Self::is_within_boundary(&state.workspace_dir, &target) {
            return Err(SandboxError::BoundaryViolation(format!(
                "Path {:?} is outside sandbox boundary {:?}",
                path, state.workspace_dir
            )));
        }
        Ok(target)
    }

    fn relative_capability_path(
        state: &SandboxState,
        path: &Path,
    ) -> Result<PathBuf, SandboxError> {
        let relative = if path.is_absolute() {
            path.strip_prefix(&state.workspace_dir)
                .or_else(|_| path.strip_prefix(&state.workspace_alias))
                .map_err(|_| SandboxError::BoundaryViolation("filesystem target denied".into()))?
                .to_path_buf()
        } else {
            path.to_path_buf()
        };
        if relative.as_os_str().is_empty() {
            return Ok(PathBuf::from("."));
        }
        if relative.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        }) {
            return Err(SandboxError::BoundaryViolation(
                "filesystem target denied".into(),
            ));
        }
        Ok(relative)
    }

    fn filesystem_error(operation: &str, error: std::io::Error) -> SandboxError {
        SandboxError::BoundaryViolation(format!(
            "sandbox filesystem {operation} failed ({:?})",
            error.kind()
        ))
    }

    fn filesystem_checkpoint(cancellation: Option<&CancellationToken>) -> Result<(), SandboxError> {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(SandboxError::BoundaryViolation(
                "sandbox filesystem execution cancelled".into(),
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    fn pause_filesystem_for_test(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<(), SandboxError> {
        let pause = self
            .filesystem_pause
            .lock()
            .map_err(|_| SandboxError::BoundaryViolation("sandbox filesystem unavailable".into()))?
            .take();
        let Some((entered, release, cancellation_observed)) = pause else {
            return Ok(());
        };
        entered.store(true, Ordering::Release);
        while !release.load(Ordering::Acquire) {
            if cancellation.is_cancelled() {
                cancellation_observed.store(true, Ordering::Release);
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        Self::filesystem_checkpoint(Some(cancellation))
    }

    fn directory_usage(
        dir: &Dir,
        cancellation: Option<&CancellationToken>,
    ) -> Result<u64, SandboxError> {
        Self::filesystem_checkpoint(cancellation)?;
        let mut usage = 0_u64;
        let entries = dir
            .entries()
            .map_err(|error| Self::filesystem_error("quota scan", error))?;
        for entry in entries {
            Self::filesystem_checkpoint(cancellation)?;
            let entry = entry.map_err(|error| Self::filesystem_error("quota scan", error))?;
            let file_type = entry
                .file_type()
                .map_err(|error| Self::filesystem_error("quota scan", error))?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                let child = dir
                    .open_dir(entry.file_name())
                    .map_err(|error| Self::filesystem_error("quota scan", error))?;
                usage = usage.saturating_add(Self::directory_usage(&child, cancellation)?);
            } else if file_type.is_file() {
                usage = usage.saturating_add(
                    entry
                        .metadata()
                        .map_err(|error| Self::filesystem_error("quota scan", error))?
                        .len(),
                );
            }
        }
        Ok(usage)
    }

    fn enforce_write_quota(
        state: &SandboxState,
        workspace: &Dir,
        replaced_len: u64,
        new_len: u64,
        cancellation: Option<&CancellationToken>,
    ) -> Result<(), SandboxError> {
        let Some(limit) = state.max_disk_usage_bytes else {
            return Ok(());
        };
        let current = Self::directory_usage(workspace, cancellation)?;
        if current.saturating_sub(replaced_len).saturating_add(new_len) > limit {
            return Err(SandboxError::BoundaryViolation(
                "sandbox disk quota exceeded".into(),
            ));
        }
        Ok(())
    }

    fn validate_filesystem_path(path: &str) -> Result<(), SandboxError> {
        if path.is_empty() || path.len() > MAX_FILESYSTEM_PATH_BYTES || path.contains('\0') {
            return Err(SandboxError::BoundaryViolation(
                "sandbox filesystem target denied".into(),
            ));
        }
        Ok(())
    }

    fn filesystem_content(parameters: &serde_json::Value) -> Result<&str, SandboxError> {
        let content = parameters
            .get("content")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                SandboxError::BoundaryViolation(
                    "sandbox filesystem content must be a UTF-8 string".into(),
                )
            })?;
        if content.len() > MAX_FILESYSTEM_CONTENT_BYTES {
            return Err(SandboxError::BoundaryViolation(format!(
                "sandbox filesystem content exceeds {MAX_FILESYSTEM_CONTENT_BYTES} bytes"
            )));
        }
        Ok(content)
    }

    fn regular_metadata(
        workspace: &Dir,
        relative: &Path,
        operation: &str,
    ) -> Result<cap_std::fs::Metadata, SandboxError> {
        let metadata = workspace
            .symlink_metadata(relative)
            .map_err(|error| Self::filesystem_error(operation, error))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(SandboxError::BoundaryViolation(format!(
                "sandbox filesystem {operation} requires a regular non-symlink file"
            )));
        }
        Ok(metadata)
    }

    fn read_regular_utf8(
        workspace: &Dir,
        relative: &Path,
        operation: &str,
        cancellation: Option<&CancellationToken>,
    ) -> Result<String, SandboxError> {
        Self::filesystem_checkpoint(cancellation)?;
        let path_metadata = Self::regular_metadata(workspace, relative, operation)?;
        if path_metadata.len() > MAX_FILESYSTEM_CONTENT_BYTES as u64 {
            return Err(SandboxError::BoundaryViolation(format!(
                "sandbox filesystem {operation} exceeds {MAX_FILESYSTEM_CONTENT_BYTES} bytes"
            )));
        }
        let mut options = OpenOptions::new();
        options.read(true)._cap_fs_ext_follow(FollowSymlinks::No);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        Self::filesystem_checkpoint(cancellation)?;
        let file = workspace
            .open_with(relative, &options)
            .map_err(|error| Self::filesystem_error(operation, error))?;
        let metadata = file
            .metadata()
            .map_err(|error| Self::filesystem_error(operation, error))?;
        if !metadata.is_file() {
            return Err(SandboxError::BoundaryViolation(format!(
                "sandbox filesystem {operation} requires a regular non-symlink file"
            )));
        }
        if metadata.len() > MAX_FILESYSTEM_CONTENT_BYTES as u64 {
            return Err(SandboxError::BoundaryViolation(format!(
                "sandbox filesystem {operation} exceeds {MAX_FILESYSTEM_CONTENT_BYTES} bytes"
            )));
        }

        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        Self::filesystem_checkpoint(cancellation)?;
        file.take(MAX_FILESYSTEM_CONTENT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| Self::filesystem_error(operation, error))?;
        Self::filesystem_checkpoint(cancellation)?;
        if bytes.len() > MAX_FILESYSTEM_CONTENT_BYTES {
            return Err(SandboxError::BoundaryViolation(format!(
                "sandbox filesystem {operation} exceeds {MAX_FILESYSTEM_CONTENT_BYTES} bytes"
            )));
        }
        String::from_utf8(bytes).map_err(|_| {
            SandboxError::BoundaryViolation(format!(
                "sandbox filesystem {operation} requires UTF-8 content"
            ))
        })
    }

    fn sync_parent_directory(workspace: &Dir, relative: &Path) -> Result<(), SandboxError> {
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;

            let parent = relative.parent().unwrap_or_else(|| Path::new("."));
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            // `Dir::open_dir` intentionally uses an `O_PATH` capability on
            // Linux when directory enumeration is not requested. `fsync`
            // rejects that descriptor, so open a real read-only directory
            // descriptor while retaining capability-relative resolution and
            // final-component no-follow semantics.
            let mut options = OpenOptions::new();
            options
                .read(true)
                .custom_flags(libc::O_DIRECTORY)
                ._cap_fs_ext_follow(FollowSymlinks::No);
            workspace
                .open_with(parent, &options)
                .and_then(|directory| directory.into_std().sync_all())
                .map_err(|error| Self::filesystem_error("directory sync", error))?;
        }
        #[cfg(not(unix))]
        let _ = (workspace, relative);
        Ok(())
    }

    fn stage_file(
        workspace: &Dir,
        relative: &Path,
        content: &[u8],
        permissions: Option<cap_std::fs::Permissions>,
        cancellation: Option<&CancellationToken>,
    ) -> Result<PathBuf, SandboxError> {
        let parent = relative.parent().unwrap_or_else(|| Path::new(""));
        let temporary = parent.join(format!(".starlings-write-{}", uuid::Uuid::new_v4()));
        let result = (|| {
            Self::filesystem_checkpoint(cancellation)?;
            let mut options = OpenOptions::new();
            options
                .write(true)
                .create_new(true)
                ._cap_fs_ext_follow(FollowSymlinks::No);
            #[cfg(unix)]
            {
                use cap_std::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = workspace
                .open_with(&temporary, &options)
                .map_err(|error| Self::filesystem_error("stage", error))?;
            Self::filesystem_checkpoint(cancellation)?;
            file.write_all(content)
                .map_err(|error| Self::filesystem_error("stage", error))?;
            Self::filesystem_checkpoint(cancellation)?;
            if let Some(permissions) = permissions {
                file.set_permissions(permissions)
                    .map_err(|error| Self::filesystem_error("stage permissions", error))?;
            }
            Self::filesystem_checkpoint(cancellation)?;
            file.sync_all()
                .map_err(|error| Self::filesystem_error("stage sync", error))?;
            Self::filesystem_checkpoint(cancellation)?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = workspace.remove_file(&temporary);
            return Err(error);
        }
        Ok(temporary)
    }

    fn atomic_write(
        state: &SandboxState,
        workspace: &Dir,
        relative: &Path,
        content: &str,
        cancellation: Option<&CancellationToken>,
    ) -> Result<(), SandboxError> {
        Self::atomic_write_bytes(
            state,
            workspace,
            workspace,
            relative,
            content.as_bytes(),
            cancellation,
        )
    }

    fn atomic_write_bytes(
        state: &SandboxState,
        quota_root: &Dir,
        workspace: &Dir,
        relative: &Path,
        content: &[u8],
        cancellation: Option<&CancellationToken>,
    ) -> Result<(), SandboxError> {
        Self::filesystem_checkpoint(cancellation)?;
        let (replaced_len, permissions) = match workspace.symlink_metadata(relative) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err(SandboxError::BoundaryViolation(
                    "sandbox filesystem write requires a regular non-symlink target".into(),
                ))
            }
            Ok(metadata) => (metadata.len(), Some(metadata.permissions())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (0, None),
            Err(error) => return Err(Self::filesystem_error("write metadata", error)),
        };
        Self::enforce_write_quota(
            state,
            quota_root,
            replaced_len,
            content.len() as u64,
            cancellation,
        )?;
        let temporary = Self::stage_file(workspace, relative, content, permissions, cancellation)?;
        if let Err(error) = Self::filesystem_checkpoint(cancellation) {
            let _ = workspace.remove_file(&temporary);
            return Err(error);
        }
        if let Err(error) = workspace.rename(&temporary, workspace, relative) {
            let _ = workspace.remove_file(&temporary);
            return Err(Self::filesystem_error("write commit", error));
        }
        Self::sync_parent_directory(workspace, relative)
    }

    fn atomic_create(
        state: &SandboxState,
        workspace: &Dir,
        relative: &Path,
        content: &str,
        cancellation: Option<&CancellationToken>,
    ) -> Result<(), SandboxError> {
        Self::filesystem_checkpoint(cancellation)?;
        match workspace.symlink_metadata(relative) {
            Ok(_) => {
                return Err(SandboxError::BoundaryViolation(
                    "sandbox filesystem create target already exists".into(),
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(Self::filesystem_error("create metadata", error)),
        }
        Self::enforce_write_quota(state, workspace, 0, content.len() as u64, cancellation)?;
        let temporary =
            Self::stage_file(workspace, relative, content.as_bytes(), None, cancellation)?;
        if let Err(error) = Self::filesystem_checkpoint(cancellation) {
            let _ = workspace.remove_file(&temporary);
            return Err(error);
        }
        if let Err(error) = workspace.hard_link(&temporary, workspace, relative) {
            let _ = workspace.remove_file(&temporary);
            return Err(Self::filesystem_error("create commit", error));
        }
        if let Err(error) = workspace.remove_file(&temporary) {
            return Err(Self::filesystem_error("create cleanup", error));
        }
        Self::sync_parent_directory(workspace, relative)
    }

    fn create_private_directory_tree(
        workspace: &Dir,
        relative: &Path,
        cancellation: Option<&CancellationToken>,
    ) -> Result<(), SandboxError> {
        let mut current = PathBuf::new();
        for component in relative.components() {
            Self::filesystem_checkpoint(cancellation)?;
            match component {
                std::path::Component::CurDir => continue,
                std::path::Component::Normal(component) => current.push(component),
                _ => {
                    return Err(SandboxError::BoundaryViolation(
                        "sandbox create directory target denied".into(),
                    ))
                }
            }
            match workspace.symlink_metadata(&current) {
                Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                    return Err(SandboxError::BoundaryViolation(
                        "sandbox create directory target must contain only real directories".into(),
                    ))
                }
                Ok(_) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(Self::filesystem_error("create directory metadata", error))
                }
            }
            Self::filesystem_checkpoint(cancellation)?;
            workspace
                .create_dir(&current)
                .map_err(|error| Self::filesystem_error("create directory", error))?;
            #[cfg(unix)]
            {
                use cap_std::fs::PermissionsExt;
                workspace
                    .set_permissions(&current, cap_std::fs::Permissions::from_mode(0o700))
                    .map_err(|error| {
                        Self::filesystem_error("create directory permissions", error)
                    })?;
            }
            Self::sync_parent_directory(workspace, &current)?;
        }
        Ok(())
    }

    fn list_directory(
        workspace: &Dir,
        relative: &Path,
        cancellation: Option<&CancellationToken>,
    ) -> Result<serde_json::Value, SandboxError> {
        let metadata = workspace
            .symlink_metadata(relative)
            .map_err(|error| Self::filesystem_error("list", error))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(SandboxError::BoundaryViolation(
                "sandbox filesystem list requires a real directory".into(),
            ));
        }
        let mut entries = workspace
            .read_dir(relative)
            .map_err(|error| Self::filesystem_error("list", error))?;
        let mut details = Vec::new();
        for entry in entries.by_ref() {
            Self::filesystem_checkpoint(cancellation)?;
            if details.len() == MAX_FILESYSTEM_LIST_ENTRIES {
                return Err(SandboxError::BoundaryViolation(format!(
                    "sandbox filesystem list exceeds {MAX_FILESYSTEM_LIST_ENTRIES} entries"
                )));
            }
            let entry = entry.map_err(|error| Self::filesystem_error("list", error))?;
            let name = entry.file_name().into_string().map_err(|_| {
                SandboxError::BoundaryViolation(
                    "sandbox filesystem list requires UTF-8 entry names".into(),
                )
            })?;
            let file_type = entry
                .file_type()
                .map_err(|error| Self::filesystem_error("list", error))?;
            let kind = if file_type.is_file() {
                "file"
            } else if file_type.is_dir() {
                "directory"
            } else if file_type.is_symlink() {
                "symlink"
            } else {
                "other"
            };
            details.push(serde_json::json!({"name": name, "kind": kind}));
        }
        details.sort_by(|left, right| left["name"].as_str().cmp(&right["name"].as_str()));
        let names = details
            .iter()
            .filter_map(|entry| entry["name"].as_str())
            .collect::<Vec<_>>();
        Ok(serde_json::json!({"entries": names, "details": details}))
    }

    fn open_directory_nofollow(workspace: &Dir, relative: &Path) -> Result<Dir, SandboxError> {
        let mut directory = workspace
            .try_clone()
            .map_err(|error| Self::filesystem_error("directory clone", error))?;
        for component in relative.components() {
            let std::path::Component::Normal(component) = component else {
                if component == std::path::Component::CurDir {
                    continue;
                }
                return Err(SandboxError::BoundaryViolation(
                    "workspace directory path denied".into(),
                ));
            };
            let base = directory
                .try_clone()
                .map_err(|error| Self::filesystem_error("directory clone", error))?
                .into_std_file();
            let file = cap_primitives::fs::open_dir_nofollow(&base, Path::new(component))
                .map_err(|error| Self::filesystem_error("directory open", error))?;
            directory = Dir::from_std_file(file);
        }
        Ok(directory)
    }

    fn validate_workspace_capability(
        state: &SandboxState,
        root: &Dir,
        capability: &WorkspaceCapability,
    ) -> Result<(), SandboxError> {
        if capability.owner() != state.agent_id || capability.sandbox() != state.id {
            return Err(SandboxError::BoundaryViolation(
                "workspace capability owner denied".into(),
            ));
        }
        let current = Self::open_directory_nofollow(root, capability.directory_path())?;
        if crate::vfs::workspace::directory_identity(&current)?
            != capability.with_directory(crate::vfs::workspace::directory_identity)?
        {
            return Err(SandboxError::BoundaryViolation(
                "workspace directory binding revoked".into(),
            ));
        }
        Ok(())
    }

    fn filesystem_stat(workspace: &Dir, relative: &Path) -> Result<WorkspaceStat, SandboxError> {
        let metadata = workspace
            .symlink_metadata(relative)
            .map_err(|error| Self::filesystem_error("stat", error))?;
        let kind = if metadata.file_type().is_symlink() {
            return Err(SandboxError::BoundaryViolation(
                "workspace symlink denied".into(),
            ));
        } else if metadata.is_file() {
            WorkspaceKind::File
        } else if metadata.is_dir() {
            WorkspaceKind::Directory
        } else {
            return Err(SandboxError::BoundaryViolation(
                "workspace special file denied".into(),
            ));
        };
        Ok(WorkspaceStat {
            kind,
            size: metadata.len(),
            readonly: metadata.permissions().readonly(),
        })
    }

    fn open_workspace_capability(
        state: &SandboxState,
        root: &Dir,
        context: &WorkspaceRequest,
        cancellation: &CancellationToken,
    ) -> Result<WorkspaceExecution, SandboxError> {
        context.validate_open()?;
        let WorkspaceRequest::Open {
            owner,
            sandbox,
            parent,
            ..
        } = context
        else {
            return Err(SandboxError::BoundaryViolation(
                "workspace open context required".into(),
            ));
        };
        if *owner != state.agent_id || *sandbox != state.id {
            return Err(SandboxError::BoundaryViolation(
                "workspace capability owner denied".into(),
            ));
        }
        if let Some(parent) = parent {
            Self::validate_workspace_capability(state, root, parent)?;
            return parent.with_directory(|base| {
                Self::open_workspace_from_base(state, root, base, context, cancellation)
            });
        }
        Self::open_workspace_from_base(state, root, root, context, cancellation)
    }

    fn open_workspace_from_base(
        state: &SandboxState,
        root: &Dir,
        base: &Dir,
        context: &WorkspaceRequest,
        cancellation: &CancellationToken,
    ) -> Result<WorkspaceExecution, SandboxError> {
        let WorkspaceRequest::Open {
            identity,
            owner,
            sandbox,
            path,
            relative,
            kind,
            rights,
            allow_missing,
            ..
        } = context
        else {
            return Err(SandboxError::BoundaryViolation(
                "workspace open context required".into(),
            ));
        };
        Self::filesystem_checkpoint(Some(cancellation))?;
        let relative = Path::new(relative);
        let (directory, directory_path, entry) = if *kind == WorkspaceKind::Directory {
            (
                Self::open_directory_nofollow(base, relative)?,
                PathBuf::from(path),
                PathBuf::from("."),
            )
        } else {
            let local_parent = relative
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let directory = Self::open_directory_nofollow(base, local_parent)?;
            let entry = relative.file_name().ok_or_else(|| {
                SandboxError::BoundaryViolation("workspace file path denied".into())
            })?;
            let logical_parent = Path::new(path)
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            (
                directory,
                logical_parent.to_path_buf(),
                PathBuf::from(entry),
            )
        };
        let metadata = match Self::filesystem_stat(&directory, &entry) {
            Ok(stat) if stat.kind == *kind => serde_json::to_value(stat).map_err(|_| {
                SandboxError::BoundaryViolation("workspace metadata unavailable".into())
            })?,
            Ok(_) => {
                return Err(SandboxError::BoundaryViolation(
                    "workspace object kind mismatch".into(),
                ))
            }
            Err(error)
                if *allow_missing
                    && directory
                        .symlink_metadata(&entry)
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                let _ = error;
                serde_json::json!({"kind":"file","exists":false})
            }
            Err(error) => return Err(error),
        };
        let scope = WorkspaceCapability::new(
            *identity,
            WorkspaceBinding {
                owner: *owner,
                sandbox: *sandbox,
                path: path.clone(),
                directory_path,
                directory,
                entry,
                kind: *kind,
            },
            rights.clone(),
        );
        Self::validate_workspace_capability(state, root, &scope)?;
        Self::filesystem_checkpoint(Some(cancellation))?;
        let mut references = state.workspace_directories.lock().map_err(|_| {
            SandboxError::BoundaryViolation("workspace references unavailable".into())
        })?;
        references.retain(|reference| reference.strong_count() != 0);
        references.push(scope.directory_reference());
        Ok(WorkspaceExecution {
            data: metadata,
            opened: Some(scope),
        })
    }

    fn read_workspace_chunk(
        workspace: &Dir,
        relative: &Path,
        parameters: &serde_json::Value,
        cancellation: &CancellationToken,
    ) -> Result<serde_json::Value, SandboxError> {
        use base64::Engine;
        let offset = match parameters.get("offset") {
            Some(value) => value.as_u64().ok_or_else(|| {
                SandboxError::BoundaryViolation("workspace read offset invalid".into())
            })?,
            None => 0,
        };
        let limit = match parameters.get("max_bytes") {
            Some(value) => value.as_u64().ok_or_else(|| {
                SandboxError::BoundaryViolation("workspace read limit invalid".into())
            })?,
            None => 64 * 1024,
        };
        if limit == 0 || limit > MAX_WORKSPACE_TRANSFER_BYTES as u64 {
            return Err(SandboxError::BoundaryViolation(
                "workspace read limit denied".into(),
            ));
        }
        Self::regular_metadata(workspace, relative, "read")?;
        let mut options = OpenOptions::new();
        options.read(true)._cap_fs_ext_follow(FollowSymlinks::No);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        Self::filesystem_checkpoint(Some(cancellation))?;
        let mut file = workspace
            .open_with(relative, &options)
            .map_err(|error| Self::filesystem_error("read open", error))?;
        let metadata = file
            .metadata()
            .map_err(|error| Self::filesystem_error("read metadata", error))?;
        if !metadata.is_file() {
            return Err(SandboxError::BoundaryViolation(
                "workspace read requires a regular file".into(),
            ));
        }
        file.seek(SeekFrom::Start(offset))
            .map_err(|error| Self::filesystem_error("read offset", error))?;
        let mut bytes = Vec::with_capacity(limit as usize);
        let mut buffer = [0u8; 16384];
        while bytes.len() < limit as usize {
            Self::filesystem_checkpoint(Some(cancellation))?;
            let requested = buffer.len().min(limit as usize - bytes.len());
            let count = file
                .read(&mut buffer[..requested])
                .map_err(|error| Self::filesystem_error("read", error))?;
            if count == 0 {
                break;
            }
            bytes.extend_from_slice(&buffer[..count]);
        }
        Self::filesystem_checkpoint(Some(cancellation))?;
        Ok(
            serde_json::json!({"data_base64":base64::engine::general_purpose::STANDARD.encode(&bytes),"offset":offset,"eof":offset.saturating_add(bytes.len() as u64) >= metadata.len()}),
        )
    }

    fn workspace_write_bytes(parameters: &serde_json::Value) -> Result<Vec<u8>, SandboxError> {
        use base64::Engine;
        let encoded = parameters
            .get("data_base64")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                SandboxError::BoundaryViolation("workspace write data required".into())
            })?;
        if encoded.len() > MAX_WORKSPACE_TRANSFER_BYTES.div_ceil(3) * 4 {
            return Err(SandboxError::BoundaryViolation(
                "workspace write limit denied".into(),
            ));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| SandboxError::BoundaryViolation("workspace write data invalid".into()))?;
        if bytes.len() > MAX_WORKSPACE_TRANSFER_BYTES {
            return Err(SandboxError::BoundaryViolation(
                "workspace write limit denied".into(),
            ));
        }
        Ok(bytes)
    }

    fn execute_workspace_inner(
        state: &SandboxState,
        operation: &str,
        parameters: &serde_json::Value,
        context: &WorkspaceRequest,
        cancellation: &CancellationToken,
    ) -> Result<WorkspaceExecution, SandboxError> {
        let _operation = state
            .operation_lock
            .lock()
            .map_err(|_| SandboxError::BoundaryViolation("workspace unavailable".into()))?;
        Self::filesystem_checkpoint(Some(cancellation))?;
        let root = state
            .workspace
            .lock()
            .map_err(|_| SandboxError::BoundaryViolation("workspace unavailable".into()))?;
        let root = root
            .as_ref()
            .ok_or_else(|| SandboxError::BoundaryViolation("workspace revoked".into()))?;
        let supplied = parameters
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| SandboxError::BoundaryViolation("workspace target denied".into()))?;
        let relative = Self::relative_capability_path(state, Path::new(supplied))?;
        if relative != Path::new(context.path())
            || context.owner() != state.agent_id
            || context.sandbox() != state.id
        {
            return Err(SandboxError::BoundaryViolation(
                "workspace target does not match capability".into(),
            ));
        }
        if matches!(context, WorkspaceRequest::Open { .. }) {
            let WorkspaceRequest::Open { rights, kind, .. } = context else {
                unreachable!()
            };
            let admitted_operation = if rights.len() == 1 && rights.contains(&WorkspaceRight::Write)
            {
                "write_bytes"
            } else if rights.len() == 1
                && rights.contains(&WorkspaceRight::List)
                && *kind == WorkspaceKind::Directory
            {
                "list"
            } else {
                "stat"
            };
            if operation != admitted_operation {
                return Err(SandboxError::BoundaryViolation(
                    "workspace open requires metadata admission".into(),
                ));
            }
            return Self::open_workspace_capability(state, root, context, cancellation);
        }
        let WorkspaceRequest::Use { capability } = context else {
            unreachable!()
        };
        Self::validate_workspace_capability(state, root, capability)?;
        let data = capability.with_directory(|directory| {
            Ok(match operation {
                "read_bytes" if capability.kind() == WorkspaceKind::File => {
                    capability.require(WorkspaceRight::Read)?;
                    Self::read_workspace_chunk(
                        directory,
                        capability.entry(),
                        parameters,
                        cancellation,
                    )?
                }
                "write_bytes" if capability.kind() == WorkspaceKind::File => {
                    capability.require(WorkspaceRight::Write)?;
                    let bytes = Self::workspace_write_bytes(parameters)?;
                    Self::atomic_write_bytes(
                        state,
                        root,
                        directory,
                        capability.entry(),
                        &bytes,
                        Some(cancellation),
                    )?;
                    serde_json::json!({"written_bytes":bytes.len()})
                }
                "list" if capability.kind() == WorkspaceKind::Directory => {
                    capability.require(WorkspaceRight::List)?;
                    Self::list_directory(directory, capability.entry(), Some(cancellation))?
                }
                "stat" => {
                    capability.require(WorkspaceRight::Stat)?;
                    let metadata = Self::filesystem_stat(directory, capability.entry())?;
                    if metadata.kind != capability.kind() {
                        return Err(SandboxError::BoundaryViolation(
                            "workspace object kind changed".into(),
                        ));
                    }
                    serde_json::to_value(metadata).map_err(|_| {
                        SandboxError::BoundaryViolation("workspace metadata unavailable".into())
                    })?
                }
                _ => {
                    return Err(SandboxError::BoundaryViolation(
                        "workspace operation or object kind denied".into(),
                    ))
                }
            })
        })?;
        Self::filesystem_checkpoint(Some(cancellation))?;
        Ok(WorkspaceExecution { data, opened: None })
    }

    fn execute_filesystem_inner(
        state: &SandboxState,
        operation: &str,
        parameters: &serde_json::Value,
        cancellation: Option<&CancellationToken>,
    ) -> Result<serde_json::Value, SandboxError> {
        let _operation = state.operation_lock.lock().map_err(|_| {
            SandboxError::BoundaryViolation("sandbox filesystem unavailable".into())
        })?;
        Self::filesystem_checkpoint(cancellation)?;
        let workspace = state.workspace.lock().map_err(|_| {
            SandboxError::BoundaryViolation("sandbox filesystem unavailable".into())
        })?;
        Self::filesystem_checkpoint(cancellation)?;
        let workspace = workspace.as_ref().ok_or_else(|| {
            SandboxError::BoundaryViolation("sandbox filesystem unavailable".into())
        })?;
        let supplied = parameters
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                SandboxError::BoundaryViolation("sandbox filesystem target denied".into())
            })?;
        Self::validate_filesystem_path(supplied)?;
        let relative = Self::relative_capability_path(state, Path::new(supplied))?;
        match operation {
            "read_bytes" => Self::read_workspace_chunk(
                workspace,
                &relative,
                parameters,
                &cancellation.cloned().unwrap_or_default(),
            ),
            "write_bytes" => {
                let bytes = Self::workspace_write_bytes(parameters)?;
                Self::atomic_write_bytes(
                    state,
                    workspace,
                    workspace,
                    &relative,
                    &bytes,
                    cancellation,
                )?;
                Ok(serde_json::json!({"written_bytes":bytes.len()}))
            }
            "stat" => {
                serde_json::to_value(Self::filesystem_stat(workspace, &relative)?).map_err(|_| {
                    SandboxError::BoundaryViolation("workspace metadata unavailable".into())
                })
            }
            "read" => {
                let content = Self::read_regular_utf8(workspace, &relative, "read", cancellation)?;
                Ok(serde_json::json!({"content": content}))
            }
            "write" => {
                let content = Self::filesystem_content(parameters)?;
                Self::atomic_write(state, workspace, &relative, content, cancellation)?;
                Ok(serde_json::json!({"written": true}))
            }
            "create" => {
                let content = Self::filesystem_content(parameters)?;
                Self::atomic_create(state, workspace, &relative, content, cancellation)?;
                Ok(serde_json::json!({"written": true}))
            }
            "create_dir" => {
                Self::create_private_directory_tree(workspace, &relative, cancellation)?;
                Ok(serde_json::json!({"created": true}))
            }
            "edit" => {
                let search = parameters
                    .get("search")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        SandboxError::BoundaryViolation(
                            "sandbox edit search value is required".into(),
                        )
                    })?;
                let replace = parameters
                    .get("replace")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if replace.len() > MAX_FILESYSTEM_CONTENT_BYTES {
                    return Err(SandboxError::BoundaryViolation(
                        "sandbox edit replacement exceeds filesystem content limit".into(),
                    ));
                }
                let content =
                    Self::read_regular_utf8(workspace, &relative, "edit read", cancellation)?;
                if !content.contains(search) {
                    return Err(SandboxError::BoundaryViolation(
                        "sandbox edit search text was not found".into(),
                    ));
                }
                let updated = content.replacen(search, replace, 1);
                if updated.len() > MAX_FILESYSTEM_CONTENT_BYTES {
                    return Err(SandboxError::BoundaryViolation(format!(
                        "sandbox edit result exceeds {MAX_FILESYSTEM_CONTENT_BYTES} bytes"
                    )));
                }
                Self::atomic_write(state, workspace, &relative, &updated, cancellation)?;
                Ok(serde_json::json!({"edited": true}))
            }
            "delete" => {
                Self::regular_metadata(workspace, &relative, "delete")?;
                Self::filesystem_checkpoint(cancellation)?;
                workspace
                    .remove_file(&relative)
                    .map_err(|error| Self::filesystem_error("delete", error))?;
                Self::sync_parent_directory(workspace, &relative)?;
                Ok(serde_json::json!({"deleted": true}))
            }
            "list" => Self::list_directory(workspace, &relative, cancellation),
            _ => Err(SandboxError::BoundaryViolation(
                "unsupported sandbox filesystem operation".into(),
            )),
        }
    }

    fn json_string_encoded_len(value: &str) -> usize {
        value.chars().fold(2_usize, |length, character| {
            length.saturating_add(match character {
                '"' | '\\' => 2,
                '\u{08}' | '\u{09}' | '\u{0a}' | '\u{0c}' | '\u{0d}' => 2,
                character if character.is_control() => 6,
                character => character.len_utf8(),
            })
        })
    }

    fn bounded_json_len(
        value: &serde_json::Value,
        depth: usize,
        nodes: &mut usize,
    ) -> Result<usize, SandboxError> {
        if depth > MAX_NETWORK_JSON_DEPTH {
            return Err(SandboxError::BoundaryViolation(
                "network request body nesting limit exceeded".into(),
            ));
        }
        *nodes = nodes.saturating_add(1);
        if *nodes > MAX_NETWORK_JSON_NODES {
            return Err(SandboxError::BoundaryViolation(
                "network request body node limit exceeded".into(),
            ));
        }
        let length = match value {
            serde_json::Value::Null => 4,
            serde_json::Value::Bool(true) => 4,
            serde_json::Value::Bool(false) => 5,
            serde_json::Value::Number(number) => number.to_string().len(),
            serde_json::Value::String(value) => Self::json_string_encoded_len(value),
            serde_json::Value::Array(values) => {
                let mut length = 2_usize.saturating_add(values.len().saturating_sub(1));
                for value in values {
                    length =
                        length.saturating_add(Self::bounded_json_len(value, depth + 1, nodes)?);
                    if length > MAX_NETWORK_REQUEST_BYTES {
                        break;
                    }
                }
                length
            }
            serde_json::Value::Object(values) => {
                let mut length = 2_usize.saturating_add(values.len().saturating_sub(1));
                for (key, value) in values {
                    length = length
                        .saturating_add(Self::json_string_encoded_len(key))
                        .saturating_add(1)
                        .saturating_add(Self::bounded_json_len(value, depth + 1, nodes)?);
                    if length > MAX_NETWORK_REQUEST_BYTES {
                        break;
                    }
                }
                length
            }
        };
        Ok(length)
    }

    pub(crate) fn validate_network_parameters(
        operation: &str,
        parameters: &serde_json::Value,
    ) -> Result<(), SandboxError> {
        let parameters = parameters.as_object().ok_or_else(|| {
            SandboxError::BoundaryViolation("network parameters must be an object".into())
        })?;
        let permits_body = match operation {
            "get" | "browse" | "delete" => false,
            "post" | "put" => true,
            _ => {
                return Err(SandboxError::BoundaryViolation(
                    "unsupported sandbox network operation".into(),
                ))
            }
        };
        for key in parameters.keys() {
            if key != "url" && !(permits_body && key == "body") {
                return Err(SandboxError::BoundaryViolation(format!(
                    "unsupported network parameter: {key}"
                )));
            }
        }
        let target = parameters
            .get("url")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| SandboxError::BoundaryViolation("network target denied".into()))?;
        if target.is_empty() || target.len() > MAX_NETWORK_URL_BYTES || target.contains('\0') {
            return Err(SandboxError::BoundaryViolation(
                "network target exceeds the supported bound".into(),
            ));
        }
        if let Some(body) = parameters.get("body") {
            let mut nodes = 0;
            if Self::bounded_json_len(body, 0, &mut nodes)? > MAX_NETWORK_REQUEST_BYTES {
                return Err(SandboxError::BoundaryViolation(format!(
                    "network request body exceeds {MAX_NETWORK_REQUEST_BYTES} bytes"
                )));
            }
        }
        Ok(())
    }

    fn network_target(
        state: &SandboxState,
        target: &str,
    ) -> Result<(reqwest::Url, String, u16), SandboxError> {
        let url = reqwest::Url::parse(target)
            .map_err(|_| SandboxError::BoundaryViolation("invalid network target".into()))?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(SandboxError::BoundaryViolation(
                "network target scheme, credentials, or fragment denied".into(),
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| SandboxError::BoundaryViolation("missing network host".into()))?
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| SandboxError::BoundaryViolation("network port denied".into()))?;
        let required_port = if url.scheme() == "https" { 443 } else { 80 };
        if port != required_port {
            return Err(SandboxError::BoundaryViolation(
                "network port denied".into(),
            ));
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            if !is_public_ip(ip) {
                return Err(SandboxError::BoundaryViolation(
                    "private or local network targets are denied".into(),
                ));
            }
        }
        if !state.allowed_network_hosts.contains(&host) {
            return Err(SandboxError::BoundaryViolation(
                "network host is not in the sandbox allowlist".into(),
            ));
        }
        Ok((url, host, port))
    }

    fn pinned_http_client(
        host: &str,
        addresses: &[std::net::SocketAddr],
    ) -> Result<reqwest::Client, SandboxError> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy();
        if host.parse::<std::net::IpAddr>().is_err() {
            // The complete, policy-checked answer set is retained by this
            // client. Redirects cannot trigger a second resolution and a DNS
            // change after admission cannot redirect the connection.
            builder = builder.resolve_to_addrs(host, addresses);
        }
        builder
            .build()
            .map_err(|_| SandboxError::BoundaryViolation("network client unavailable".into()))
    }

    async fn execute_network_inner(
        state: &SandboxState,
        operation: &str,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, SandboxError> {
        if state.isolation_level == IsolationLevel::Trusted {
            return Err(SandboxError::BoundaryViolation(
                "trusted network requests must use an operator provider".into(),
            ));
        }
        Self::validate_network_parameters(operation, parameters)?;
        let target = parameters
            .get("url")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| SandboxError::BoundaryViolation("network target denied".into()))?;
        let (url, host, port) = Self::network_target(state, target)?;

        let mut addresses = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            vec![std::net::SocketAddr::new(ip, port)]
        } else {
            tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|_| {
                    SandboxError::BoundaryViolation("network name resolution denied".into())
                })?
                .collect::<Vec<_>>()
        };
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.is_empty() || addresses.iter().any(|address| !is_public_ip(address.ip())) {
            return Err(SandboxError::BoundaryViolation(
                "network name resolved to a denied address".into(),
            ));
        }

        let client = Self::pinned_http_client(&host, &addresses)?;

        let request = match operation {
            "get" | "browse" => client.get(url),
            "post" => client.post(url).json(
                &parameters
                    .get("body")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            ),
            "put" => client.put(url).json(
                &parameters
                    .get("body")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            ),
            "delete" => client.delete(url),
            _ => {
                return Err(SandboxError::BoundaryViolation(
                    "unsupported sandbox network operation".into(),
                ))
            }
        };
        let response = request
            .send()
            .await
            .map_err(|_| SandboxError::BoundaryViolation("network request failed".into()))?;
        Self::bounded_network_response(response, operation == "browse").await
    }

    pub(crate) async fn bounded_network_response(
        mut response: reqwest::Response,
        browse: bool,
    ) -> Result<serde_json::Value, SandboxError> {
        let status = response.status().as_u16();
        if response
            .content_length()
            .is_some_and(|length| length > MAX_NETWORK_RESPONSE_BYTES as u64)
        {
            return Err(SandboxError::BoundaryViolation(format!(
                "network response exceeded {MAX_NETWORK_RESPONSE_BYTES} bytes"
            )));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| SandboxError::BoundaryViolation("network response failed".into()))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_NETWORK_RESPONSE_BYTES {
                return Err(SandboxError::BoundaryViolation(format!(
                    "network response exceeded {MAX_NETWORK_RESPONSE_BYTES} bytes"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        let text = String::from_utf8(body).map_err(|_| {
            SandboxError::BoundaryViolation("network response must be valid UTF-8".into())
        })?;
        if browse {
            let mut in_tag = false;
            let mut visible = String::new();
            for character in text.chars() {
                match character {
                    '<' => in_tag = true,
                    '>' => in_tag = false,
                    _ if !in_tag => visible.push(character),
                    _ => {}
                }
            }
            let clean = visible.split_whitespace().collect::<Vec<_>>().join(" ");
            let content = clean
                .chars()
                .take(crate::MAX_BROWSE_CHARS.load(std::sync::atomic::Ordering::Relaxed))
                .collect::<String>();
            Ok(serde_json::json!({"status": status, "content": content}))
        } else {
            Ok(serde_json::json!({"status": status, "body": text}))
        }
    }

    /// Validate `run_command` parameters: the program, its arguments, and
    /// an optional typed escalation request (`null` counts as absent).
    pub(crate) fn validate_process_parameters(
        parameters: &serde_json::Value,
    ) -> Result<
        (
            String,
            Vec<String>,
            Option<crate::process_sandbox::EscalationRequest>,
        ),
        SandboxError,
    > {
        let parameters = parameters.as_object().ok_or_else(|| {
            SandboxError::BoundaryViolation("process parameters must be an object".into())
        })?;
        for key in parameters.keys() {
            if !matches!(key.as_str(), "command" | "args" | "escalation") {
                return Err(SandboxError::BoundaryViolation(format!(
                    "unsupported process parameter: {key}"
                )));
            }
        }
        let program = parameters
            .get("command")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| SandboxError::BoundaryViolation("process command denied".into()))?;
        if program.trim().is_empty()
            || program.len() > MAX_PROCESS_COMMAND_BYTES
            || program.contains('\0')
        {
            return Err(SandboxError::BoundaryViolation(
                "process command exceeds the supported bound".into(),
            ));
        }
        let arguments = parameters
            .get("args")
            .map(|value| {
                value.as_array().ok_or_else(|| {
                    SandboxError::BoundaryViolation("process args must be an array".into())
                })
            })
            .transpose()?
            .cloned()
            .unwrap_or_default();
        if arguments.len() > MAX_PROCESS_ARGUMENTS {
            return Err(SandboxError::BoundaryViolation(format!(
                "process argument count exceeds {MAX_PROCESS_ARGUMENTS}"
            )));
        }
        let mut total_bytes = 0_usize;
        let mut validated = Vec::with_capacity(arguments.len());
        for argument in arguments {
            let argument = argument.as_str().ok_or_else(|| {
                SandboxError::BoundaryViolation("process arguments must be strings".into())
            })?;
            if argument.len() > MAX_PROCESS_ARGUMENT_BYTES || argument.contains('\0') {
                return Err(SandboxError::BoundaryViolation(format!(
                    "process argument exceeds {MAX_PROCESS_ARGUMENT_BYTES} bytes"
                )));
            }
            total_bytes = total_bytes.saturating_add(argument.len());
            if total_bytes > MAX_PROCESS_ARGUMENT_BYTES_TOTAL {
                return Err(SandboxError::BoundaryViolation(format!(
                    "process arguments exceed {MAX_PROCESS_ARGUMENT_BYTES_TOTAL} bytes"
                )));
            }
            validated.push(argument.to_string());
        }
        let escalation = match parameters.get("escalation") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(
                serde_json::from_value::<crate::process_sandbox::EscalationRequest>(value.clone())
                    .map_err(|error| {
                        SandboxError::BoundaryViolation(format!(
                            "invalid escalation request: {error}"
                        ))
                    })?,
            ),
        };
        Ok((program.to_string(), validated, escalation))
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn audit_process_decision(
        &self,
        agent_id: AgentId,
        action: &'static str,
        resource: &str,
        allowed: bool,
    ) {
        tracing::info!(agent = %agent_id, action, allowed, "process sandbox decision");
        if let Some((gate, sink)) = self.gate.get() {
            sink.audit(crate::syscall_gate::AuditEvent {
                agent: agent_id,
                pid: gate.pid_of(agent_id).unwrap_or_default(),
                tool: crate::process_sandbox::ESCALATION_TOOL.to_string(),
                action,
                resource: crate::resources::opaque_identity(resource.as_bytes()),
                decision: if allowed {
                    crate::syscall_gate::AuditDecision::Allowed
                } else {
                    crate::syscall_gate::AuditDecision::Denied
                },
            });
        }
    }

    /// Decide one escalation request: hard denials first, then policy, then
    /// an exact single-use grant consumed from the syscall gate.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn admit_escalation(
        &self,
        state: &SandboxState,
        settings: &crate::process_sandbox::ProcessSandboxSettings,
        program: &str,
        arguments: &[String],
        request: &crate::process_sandbox::EscalationRequest,
    ) -> Result<(), SandboxError> {
        use crate::process_sandbox::EscalationVerdict;
        let resource = request.grant_resource(program, arguments);
        let outcome = match settings.evaluate_escalation(request) {
            EscalationVerdict::Allowed => Ok(()),
            EscalationVerdict::Denied(reason) => {
                Err(format!("sandbox escalation denied: {reason}"))
            }
            EscalationVerdict::ApprovalRequired => {
                // Removing the entry is the atomic, single-use consumption.
                let consumed = self.gate.get().is_some_and(|(gate, _)| {
                    gate.revoke_tool_approval_contract(
                        state.agent_id,
                        crate::process_sandbox::ESCALATION_TOOL,
                        &resource,
                        crate::process_sandbox::ESCALATION_APPROVAL_CONTRACT,
                    ) == Some(true)
                });
                if consumed {
                    Ok(())
                } else {
                    Err("sandbox escalation requires User approval (EACCES)".to_string())
                }
            }
        };
        self.audit_process_decision(state.agent_id, "exec", &resource, outcome.is_ok());
        outcome.map_err(SandboxError::BoundaryViolation)
    }

    #[cfg(target_os = "linux")]
    async fn execute_native_process(
        &self,
        state: &SandboxState,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, SandboxError> {
        use crate::netfilter::{EgressPolicy, EgressProxy, EgressProxyContext, SystemResolver};
        use crate::process_sandbox as native;

        let (program, arguments, escalation) = Self::validate_process_parameters(parameters)?;
        let settings = self.process_settings();
        let bwrap = native::availability(&settings).map_err(SandboxError::BoundaryViolation)?;
        if state.verification_view && escalation.is_some() {
            return Err(SandboxError::BoundaryViolation(
                "a verification command cannot request an escalation".into(),
            ));
        }
        if let Some(request) = &escalation {
            self.admit_escalation(state, &settings, &program, &arguments, request)?;
        }
        let _permit = state
            .process_lock
            .acquire()
            .await
            .map_err(|_| SandboxError::BoundaryViolation("process sandbox closed".into()))?;
        // A verifier never runs a command on the real workspace: the command
        // gets a private copy, which is removed when this call returns.
        let verification_copy = if state.verification_view {
            let source = state.workspace_dir.clone();
            let copy = tokio::task::spawn_blocking(move || {
                let directory = PrivateDirectory::create()?;
                let target = directory.0.join("workspace");
                std::fs::create_dir(&target)?;
                copy_workspace_tree(&source, &target, &mut CopyBudget::default())?;
                std::fs::canonicalize(&target).map(|path| (directory, path))
            })
            .await
            .map_err(|error| SandboxError::BoundaryViolation(error.to_string()))?
            .map_err(|error| {
                SandboxError::BoundaryViolation(format!(
                    "the workspace could not be copied for verification: {error}"
                ))
            })?;
            Some(copy)
        } else {
            None
        };
        let workspace_dir: &Path = verification_copy
            .as_ref()
            .map_or(state.workspace_dir.as_path(), |(_, path)| path.as_path());

        let writable_paths: Vec<PathBuf> = escalation
            .iter()
            .flat_map(|request| request.writable_paths())
            .map(Path::to_path_buf)
            .collect();
        let policy = EgressPolicy::new(
            state.allowed_network_hosts.iter().cloned().chain(
                escalation
                    .iter()
                    .flat_map(|request| request.network_hosts())
                    .map(str::to_string),
            ),
            settings.denied_network_hosts.iter().cloned(),
            settings.allowed_ports.iter().copied(),
        );
        // The proxy lives exactly as long as this command.
        let mut proxy_dir = None;
        let mut proxy = None;
        let forwarder = native::forwarder_path(&settings);
        if !policy.is_empty() {
            match &forwarder {
                None => tracing::warn!(
                    agent = %state.agent_id,
                    "sandbox network allow list is set but starlings-sandbox-forwarder was not found; the command runs without network"
                ),
                Some(_) => {
                    let directory = PrivateDirectory::create().map_err(|error| {
                        SandboxError::BoundaryViolation(format!(
                            "egress proxy directory could not be created: {error}"
                        ))
                    })?;
                    let manager_audit = self.gate.get().cloned();
                    let agent_id = state.agent_id;
                    let audit: crate::netfilter::EgressAuditFn = Arc::new(move |decision| {
                        let allowed = decision.denial.is_none();
                        tracing::info!(agent = %agent_id, allowed, port = decision.port, "sandbox egress decision");
                        if let Some((gate, sink)) = &manager_audit {
                            sink.audit(crate::syscall_gate::AuditEvent {
                                agent: agent_id,
                                pid: gate.pid_of(agent_id).unwrap_or_default(),
                                tool: native::ESCALATION_TOOL.to_string(),
                                action: "net",
                                resource: crate::resources::opaque_identity(
                                    format!("{}:{}", decision.host, decision.port).as_bytes(),
                                ),
                                decision: if allowed {
                                    crate::syscall_gate::AuditDecision::Allowed
                                } else {
                                    crate::syscall_gate::AuditDecision::Denied
                                },
                            });
                        }
                    });
                    proxy = Some(
                        EgressProxy::bind_unix(
                            &directory.0.join("proxy.sock"),
                            EgressProxyContext {
                                policy: Arc::new(policy),
                                resolver: Arc::new(SystemResolver),
                                audit,
                            },
                        )
                        .map_err(|error| {
                            SandboxError::BoundaryViolation(format!(
                                "egress proxy could not be started: {error}"
                            ))
                        })?,
                    );
                    proxy_dir = Some(directory);
                }
            }
        }
        let network = match (&proxy_dir, &forwarder) {
            _ if state.verification_view => None,
            (Some(directory), Some(forwarder)) => Some(native::NetworkBinding {
                socket_dir: &directory.0,
                forwarder,
            }),
            _ => None,
        };
        let result = native::execute(native::LaunchSpec {
            bwrap: &bwrap,
            workspace: workspace_dir,
            program: &program,
            arguments: &arguments,
            limits: native::ProcessLimits::for_sandbox(
                state.max_memory_bytes,
                state.max_disk_usage_bytes,
            ),
            readonly_paths: &settings.readonly_paths,
            writable_paths: &writable_paths,
            network,
        })
        .await
        .map_err(SandboxError::BoundaryViolation);
        drop(proxy);
        result
    }

    async fn execute_process_inner(
        state: &SandboxState,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, SandboxError> {
        if state.isolation_level != IsolationLevel::Container {
            return Err(SandboxError::BoundaryViolation(
                "isolated process backend unavailable".into(),
            ));
        }
        let (program, arguments, escalation) = Self::validate_process_parameters(parameters)?;
        if escalation.is_some() {
            return Err(SandboxError::BoundaryViolation(
                "escalation requests are not supported by the container backend".into(),
            ));
        }
        let image = state
            .container_image
            .as_deref()
            .ok_or_else(|| SandboxError::BoundaryViolation("container image unavailable".into()))?;
        let _permit = state
            .process_lock
            .acquire()
            .await
            .map_err(|_| SandboxError::BoundaryViolation("process sandbox closed".into()))?;

        #[cfg(target_os = "linux")]
        {
            crate::docker_sandbox::execute_hardened(
                state.agent_id,
                &state.workspace_dir,
                image,
                state.max_memory_bytes,
                &program,
                &arguments,
            )
            .await
            .map_err(SandboxError::BoundaryViolation)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (image, program, arguments);
            Err(SandboxError::BoundaryViolation(
                "container isolation is unsupported on this platform".into(),
            ))
        }
    }
}

#[async_trait::async_trait]
impl SandboxManager for SandboxManagerImpl {
    fn create_sandbox(
        &self,
        agent_id: AgentId,
        config: &SandboxConfig,
    ) -> Result<SandboxId, SandboxError> {
        self.create_sandbox_inner(agent_id, config, false, false)
    }

    fn destroy_sandbox(&self, sandbox_id: SandboxId) -> Result<(), SandboxError> {
        #[cfg(test)]
        if self.fail_next_destroy.swap(false, Ordering::AcqRel) {
            return Err(SandboxError::DestructionFailed(
                "injected sandbox destruction failure".into(),
            ));
        }
        let state = self
            .sandboxes
            .get(&sandbox_id)
            .map(|state| state.clone())
            .ok_or_else(|| SandboxError::DestructionFailed("Sandbox not found".to_string()))?;
        let mut managed_registry = if state.managed_workspace {
            Some(self.live_managed.lock().map_err(|_| {
                SandboxError::DestructionFailed("managed workspace registry unavailable".into())
            })?)
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        if state.isolation_level == IsolationLevel::Container {
            crate::docker_sandbox::cleanup_agent_best_effort(state.agent_id);
        }
        // Quiesce every filesystem sandbox and revoke its shared directory
        // capability before publishing destruction. This is required for
        // Windows, which will not allow callers to remove the workspace while
        // the directory handle is open, and prevents already-cloned state from
        // performing filesystem work after this method returns.
        let _operation = state.operation_lock.lock().map_err(|_| {
            SandboxError::DestructionFailed("sandbox filesystem unavailable".into())
        })?;
        // Contexts awaiting broker admission or lifecycle publication may still
        // own capability clones. Close their native references while actual I/O
        // is quiescent so they cannot pin a managed directory after teardown.
        let mut references = state.workspace_directories.lock().map_err(|_| {
            SandboxError::DestructionFailed("workspace references unavailable".into())
        })?;
        for reference in references
            .drain(..)
            .filter_map(|reference| reference.upgrade())
        {
            reference.revoke();
        }
        drop(references);
        let workspace = state
            .workspace
            .lock()
            .map_err(|_| SandboxError::DestructionFailed("sandbox filesystem unavailable".into()))?
            .take();
        drop(workspace);
        if state.managed_workspace {
            if let Err(error) = std::fs::remove_dir_all(&state.workspace_dir) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    let reopened = Dir::open_ambient_dir(&state.workspace_dir, ambient_authority())
                        .map_err(|reopen_error| {
                            SandboxError::DestructionFailed(format!(
                                "{error}; sandbox capability could not be restored: {reopen_error}"
                            ))
                        })?;
                    *state.workspace.lock().map_err(|_| {
                        SandboxError::DestructionFailed(
                            "sandbox capability could not be restored".into(),
                        )
                    })? = Some(reopened);
                    return Err(SandboxError::DestructionFailed(error.to_string()));
                }
            }
            managed_registry
                .as_mut()
                .ok_or_else(|| {
                    SandboxError::DestructionFailed("managed workspace registry unavailable".into())
                })?
                .remove(&state.workspace_dir);
        }
        self.sandboxes.remove(&sandbox_id);
        self.agent_sandboxes.remove(&state.agent_id);
        Ok(())
    }

    fn intercept_action(
        &self,
        sandbox_id: SandboxId,
        action: &SandboxAction,
    ) -> Result<(), SandboxError> {
        let state = self
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| SandboxError::BoundaryViolation("Sandbox not found".to_string()))?;

        match action {
            SandboxAction::FileAccess(path) => {
                Self::resolve_against_state(&state, path)?;
            }
            SandboxAction::NetworkAccess(target) | SandboxAction::BrowserAccess(target) => {
                if state.isolation_level == IsolationLevel::Trusted {
                    return Ok(());
                }
                Self::network_target(&state, target)?;
            }
            SandboxAction::ProcessExec(_) => {
                if state.isolation_level == IsolationLevel::Trusted {
                    return Ok(());
                }
                if !matches!(
                    state.isolation_level,
                    IsolationLevel::Container | IsolationLevel::Process
                ) {
                    return Err(SandboxError::BoundaryViolation(
                        "host process execution is unavailable for untrusted sandboxes".into(),
                    ));
                }
            }
            SandboxAction::PeripheralAccess(_) => {
                return Err(SandboxError::BoundaryViolation(
                    "peripheral access requires an exact trusted operator grant".into(),
                ));
            }
            SandboxAction::Ipc | SandboxAction::AgentData => {}
        }

        Ok(())
    }

    fn intercept_action_with_operator_grant(
        &self,
        sandbox_id: SandboxId,
        action: &SandboxAction,
        operator_granted: bool,
    ) -> Result<(), SandboxError> {
        if !matches!(action, SandboxAction::PeripheralAccess(_)) {
            return self.intercept_action(sandbox_id, action);
        }
        if !operator_granted {
            return Err(SandboxError::BoundaryViolation(
                "peripheral access requires an exact trusted operator grant".into(),
            ));
        }
        self.sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| SandboxError::BoundaryViolation("Sandbox not found".to_string()))?;
        Ok(())
    }

    fn resolve_file_path(
        &self,
        sandbox_id: SandboxId,
        path: &Path,
    ) -> Result<PathBuf, SandboxError> {
        let state = self
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| SandboxError::BoundaryViolation("Sandbox not found".to_string()))?;
        Self::resolve_against_state(&state, path)
    }

    fn execute_filesystem(
        &self,
        sandbox_id: SandboxId,
        operation: &str,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, SandboxError> {
        let state = self
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| SandboxError::BoundaryViolation("Sandbox not found".to_string()))?;
        Self::execute_filesystem_inner(&state, operation, parameters, None)
    }

    fn execute_filesystem_controlled(
        &self,
        sandbox_id: SandboxId,
        operation: &str,
        parameters: &serde_json::Value,
        cancellation: &CancellationToken,
    ) -> Result<serde_json::Value, SandboxError> {
        Self::filesystem_checkpoint(Some(cancellation))?;
        #[cfg(test)]
        self.pause_filesystem_for_test(cancellation)?;
        let state = self
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| SandboxError::BoundaryViolation("Sandbox not found".to_string()))?;
        Self::execute_filesystem_inner(&state, operation, parameters, Some(cancellation))
    }

    fn execute_filesystem_scoped(
        &self,
        sandbox_id: SandboxId,
        operation: &str,
        parameters: &serde_json::Value,
        context: Option<&WorkspaceRequest>,
        cancellation: &CancellationToken,
    ) -> Result<WorkspaceExecution, SandboxError> {
        let Some(context) = context else {
            return self
                .execute_filesystem_controlled(sandbox_id, operation, parameters, cancellation)
                .map(|data| WorkspaceExecution { data, opened: None });
        };
        Self::filesystem_checkpoint(Some(cancellation))?;
        #[cfg(test)]
        self.pause_filesystem_for_test(cancellation)?;
        let state = self
            .sandboxes
            .get(&sandbox_id)
            .ok_or_else(|| SandboxError::BoundaryViolation("workspace sandbox revoked".into()))?;
        Self::execute_workspace_inner(&state, operation, parameters, context, cancellation)
    }

    async fn execute_network(
        &self,
        sandbox_id: SandboxId,
        operation: &str,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, SandboxError> {
        let state = self
            .sandboxes
            .get(&sandbox_id)
            .map(|state| state.clone())
            .ok_or_else(|| SandboxError::BoundaryViolation("Sandbox not found".to_string()))?;
        Self::execute_network_inner(&state, operation, parameters).await
    }

    async fn execute_process(
        &self,
        sandbox_id: SandboxId,
        parameters: &serde_json::Value,
    ) -> Result<serde_json::Value, SandboxError> {
        let state = self
            .sandboxes
            .get(&sandbox_id)
            .map(|state| state.clone())
            .ok_or_else(|| SandboxError::BoundaryViolation("Sandbox not found".to_string()))?;
        #[cfg(target_os = "linux")]
        if state.isolation_level == IsolationLevel::Process {
            return self.execute_native_process(&state, parameters).await;
        }
        if state.verification_view {
            return Err(SandboxError::BoundaryViolation(
                "verification commands need the native process sandbox (an isolated workspace copy without network); it is not available for this agent".into(),
            ));
        }
        Self::execute_process_inner(&state, parameters).await
    }

    fn isolation_level(&self, sandbox_id: SandboxId) -> Result<IsolationLevel, SandboxError> {
        self.sandboxes
            .get(&sandbox_id)
            .map(|state| state.isolation_level.clone())
            .ok_or_else(|| SandboxError::BoundaryViolation("Sandbox not found".to_string()))
    }

    fn get_sandbox_for_agent(&self, agent_id: AgentId) -> Option<SandboxId> {
        self.agent_sandboxes.get(&agent_id).map(|r| *r.value())
    }
}

/// Bounds of one verification copy of a workspace.
#[cfg(target_os = "linux")]
struct CopyBudget {
    entries: u64,
    bytes: u64,
}

#[cfg(target_os = "linux")]
impl Default for CopyBudget {
    fn default() -> Self {
        Self {
            entries: 200_000,
            bytes: 4 * 1024 * 1024 * 1024,
        }
    }
}

/// Copy a workspace tree without following symbolic links (they are
/// recreated as links and only ever resolved inside the sandbox). Sockets,
/// devices and FIFOs are skipped. Fails when the tree exceeds `budget`.
#[cfg(target_os = "linux")]
fn copy_workspace_tree(
    source: &Path,
    target: &Path,
    budget: &mut CopyBudget,
) -> std::io::Result<()> {
    let too_large = || std::io::Error::other("the workspace is too large to copy");
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        budget.entries = budget.entries.checked_sub(1).ok_or_else(too_large)?;
        let file_type = entry.file_type()?;
        let destination = target.join(entry.file_name());
        if file_type.is_dir() {
            std::fs::create_dir(&destination)?;
            copy_workspace_tree(&entry.path(), &destination, budget)?;
        } else if file_type.is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(entry.path())?, &destination)?;
        } else if file_type.is_file() {
            let length = entry.metadata()?.len();
            budget.bytes = budget.bytes.checked_sub(length).ok_or_else(too_large)?;
            std::fs::copy(entry.path(), &destination)?;
        }
    }
    Ok(())
}

/// A 0700 directory under the system temporary directory, removed on drop.
#[cfg(target_os = "linux")]
pub(crate) struct PrivateDirectory(PathBuf);

#[cfg(target_os = "linux")]
impl PrivateDirectory {
    /// The directory's path.
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    /// Create a fresh `0700` directory under the temporary directory.
    pub(crate) fn create() -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let path =
            std::env::temp_dir().join(format!("starlings-proxy-{}", uuid::Uuid::new_v4().simple()));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

#[cfg(target_os = "linux")]
impl Drop for PrivateDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn is_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => {
            let octets = ip.octets();
            let special_use = (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 198 && matches!(octets[1], 18 | 19))
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
                || octets[0] >= 224;
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || octets[0] == 0
                || special_use)
        }
        std::net::IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_public_ip(std::net::IpAddr::V4(mapped));
            }
            let segments = ip.segments();
            let documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
                || documentation)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Removes a test workspace. Windows can briefly hold newly created
    /// files open (search indexing, antivirus scans), which makes removal
    /// fail with a sharing violation (OS error 32); that error is retried
    /// for a bounded time. Every other error fails the test at once.
    fn remove_test_root(root: &std::path::Path) {
        let mut attempts = 0;
        loop {
            match std::fs::remove_dir_all(root) {
                Ok(()) => return,
                Err(error) if error.raw_os_error() == Some(32) && attempts < 50 => {
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(error) => panic!("removing {}: {error}", root.display()),
            }
        }
    }

    fn test_config() -> SandboxConfig {
        SandboxConfig {
            workspace_dir: std::env::temp_dir()
                .join("starlings-sandbox-tests")
                .join(uuid::Uuid::new_v4().to_string()),
            allowed_network_hosts: Some(vec!["api.openai.com".to_string()]),
            max_disk_usage_bytes: None,
            max_memory_bytes: None,
            isolation_level: IsolationLevel::Filesystem,
            container_image: None,
        }
    }

    #[test]
    fn create_and_destroy_sandbox() {
        let mgr = SandboxManagerImpl::new();
        let agent_id = uuid::Uuid::new_v4();
        let config = test_config();
        let sid = mgr.create_sandbox(agent_id, &config).unwrap();
        assert!(mgr.get_sandbox_for_agent(agent_id).is_some());
        mgr.destroy_sandbox(sid).unwrap();
        assert!(mgr.get_sandbox_for_agent(agent_id).is_none());
        std::fs::remove_dir_all(config.workspace_dir).unwrap();
    }

    #[test]
    fn file_access_within_boundary_allowed() {
        let mgr = SandboxManagerImpl::new();
        let agent_id = uuid::Uuid::new_v4();
        let config = test_config();
        let sid = mgr.create_sandbox(agent_id, &config).unwrap();
        let result = mgr.intercept_action(
            sid,
            &SandboxAction::FileAccess(config.workspace_dir.join("file.txt")),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn relative_file_access_resolves_inside_workspace() {
        let mgr = SandboxManagerImpl::new();
        let agent_id = uuid::Uuid::new_v4();
        let sid = mgr.create_sandbox(agent_id, &test_config()).unwrap();
        assert!(mgr
            .intercept_action(
                sid,
                &SandboxAction::FileAccess(PathBuf::from("nested/file.txt"))
            )
            .is_ok());
        assert!(mgr
            .intercept_action(
                sid,
                &SandboxAction::FileAccess(PathBuf::from("../../etc/passwd"))
            )
            .is_err());
    }

    #[test]
    fn file_access_outside_boundary_blocked() {
        let mgr = SandboxManagerImpl::new();
        let agent_id = uuid::Uuid::new_v4();
        let config = test_config();
        let outside = config.workspace_dir.parent().unwrap().join("outside.txt");
        let sid = mgr.create_sandbox(agent_id, &config).unwrap();
        let result = mgr.intercept_action(sid, &SandboxAction::FileAccess(outside));
        assert!(result.is_err());
    }

    #[test]
    fn path_traversal_blocked() {
        let mgr = SandboxManagerImpl::new();
        let agent_id = uuid::Uuid::new_v4();
        let config = test_config();
        let traversal = config.workspace_dir.join("../../outside.txt");
        let sid = mgr.create_sandbox(agent_id, &config).unwrap();
        let result = mgr.intercept_action(sid, &SandboxAction::FileAccess(traversal));
        assert!(result.is_err());
    }

    #[test]
    fn network_allowed_host_passes() {
        let mgr = SandboxManagerImpl::new();
        let agent_id = uuid::Uuid::new_v4();
        let sid = mgr.create_sandbox(agent_id, &test_config()).unwrap();
        let result = mgr.intercept_action(
            sid,
            &SandboxAction::NetworkAccess("https://api.openai.com/v1".to_string()),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn network_disallowed_host_blocked() {
        let mgr = SandboxManagerImpl::new();
        let agent_id = uuid::Uuid::new_v4();
        let sid = mgr.create_sandbox(agent_id, &test_config()).unwrap();
        let result = mgr.intercept_action(
            sid,
            &SandboxAction::NetworkAccess("https://evil.com/".to_string()),
        );
        assert!(result.is_err());
    }

    #[test]
    fn process_exec_blocked_at_filesystem_level() {
        let mgr = SandboxManagerImpl::new();
        let agent_id = uuid::Uuid::new_v4();
        let sid = mgr.create_sandbox(agent_id, &test_config()).unwrap();
        let result = mgr.intercept_action(sid, &SandboxAction::ProcessExec("rm -rf /".to_string()));
        assert!(result.is_err());
    }

    #[test]
    fn peripheral_access_requires_the_gate_bound_operator_grant() {
        let mgr = SandboxManagerImpl::new();
        let agent_id = uuid::Uuid::new_v4();
        let sid = mgr.create_sandbox(agent_id, &test_config()).unwrap();
        let action = SandboxAction::PeripheralAccess("camera-1".into());

        assert!(mgr.intercept_action(sid, &action).is_err());
        assert!(mgr
            .intercept_action_with_operator_grant(sid, &action, false)
            .is_err());
        assert!(mgr
            .intercept_action_with_operator_grant(sid, &action, true)
            .is_ok());
        assert!(mgr
            .intercept_action_with_operator_grant(uuid::Uuid::new_v4(), &action, true)
            .is_err());
    }

    #[test]
    fn unavailable_isolation_levels_fail_at_creation_instead_of_falling_back() {
        let mgr = SandboxManagerImpl::new();
        let process = SandboxConfig {
            isolation_level: IsolationLevel::Process,
            ..test_config()
        };
        // Linux has a native process backend (probed when a command runs);
        // every other platform refuses the level at creation.
        assert_eq!(
            mgr.create_sandbox(uuid::Uuid::new_v4(), &process).is_ok(),
            cfg!(target_os = "linux")
        );

        let container_without_image = SandboxConfig {
            isolation_level: IsolationLevel::Container,
            ..test_config()
        };
        assert!(mgr
            .create_sandbox(uuid::Uuid::new_v4(), &container_without_image)
            .is_err());
    }

    #[test]
    fn private_ip_literal_is_denied_even_if_allowlisted() {
        let mgr = SandboxManagerImpl::new();
        let agent_id = uuid::Uuid::new_v4();
        let config = SandboxConfig {
            allowed_network_hosts: Some(vec!["127.0.0.1".into()]),
            ..test_config()
        };
        let sid = mgr.create_sandbox(agent_id, &config).unwrap();
        assert!(mgr
            .intercept_action(
                sid,
                &SandboxAction::NetworkAccess("http://127.0.0.1/admin".into())
            )
            .is_err());
    }

    #[test]
    fn mapped_private_ip_credentials_and_nonstandard_ports_are_denied() {
        let mgr = SandboxManagerImpl::new();
        let agent_id = uuid::Uuid::new_v4();
        let config = SandboxConfig {
            allowed_network_hosts: Some(vec!["::ffff:127.0.0.1".into(), "api.openai.com".into()]),
            ..test_config()
        };
        let sid = mgr.create_sandbox(agent_id, &config).unwrap();

        for target in [
            "http://[::ffff:127.0.0.1]/",
            "https://user:secret@api.openai.com/",
            "https://api.openai.com:8443/",
            "http://api.openai.com:443/",
            "https://api.openai.com/v1#untransmitted-fragment",
        ] {
            assert!(
                mgr.intercept_action(sid, &SandboxAction::NetworkAccess(target.into()))
                    .is_err(),
                "{target} must be denied"
            );
        }
    }

    #[test]
    fn network_parameters_are_strict_bounded_and_exclude_ambient_channels() {
        assert!(SandboxManagerImpl::validate_network_parameters(
            "get",
            &serde_json::json!({"url": "https://example.com/path?query=value"}),
        )
        .is_ok());
        assert!(SandboxManagerImpl::validate_network_parameters(
            "post",
            &serde_json::json!({
                "url": "https://example.com/path",
                "body": {"message": "bounded"}
            }),
        )
        .is_ok());

        for unsupported in [
            serde_json::json!({"url": "https://example.com", "body": "not valid for GET"}),
            serde_json::json!({"url": "https://example.com", "headers": {"authorization": "x"}}),
            serde_json::json!({"url": "https://example.com", "cookies": {"session": "x"}}),
            serde_json::json!({"url": "https://example.com", "upload_path": "secret.txt"}),
            serde_json::json!({"url": "https://example.com", "download_path": "response.bin"}),
            serde_json::json!({"url": "https://example.com", "websocket": true}),
        ] {
            assert!(
                SandboxManagerImpl::validate_network_parameters("get", &unsupported).is_err(),
                "unsupported credential, transfer, or protocol channel must fail closed"
            );
        }

        let oversized_url = format!("https://example.com/{}", "x".repeat(MAX_NETWORK_URL_BYTES));
        assert!(SandboxManagerImpl::validate_network_parameters(
            "get",
            &serde_json::json!({"url": oversized_url}),
        )
        .is_err());
        assert!(SandboxManagerImpl::validate_network_parameters(
            "post",
            &serde_json::json!({
                "url": "https://example.com",
                "body": "x".repeat(MAX_NETWORK_REQUEST_BYTES)
            }),
        )
        .is_err());

        let mut too_deep = serde_json::Value::Null;
        for _ in 0..=MAX_NETWORK_JSON_DEPTH {
            too_deep = serde_json::json!([too_deep]);
        }
        assert!(SandboxManagerImpl::validate_network_parameters(
            "post",
            &serde_json::json!({"url": "https://example.com", "body": too_deep}),
        )
        .is_err());
        assert!(SandboxManagerImpl::validate_network_parameters(
            "post",
            &serde_json::json!({
                "url": "https://example.com",
                "body": vec![serde_json::Value::Null; MAX_NETWORK_JSON_NODES + 1]
            }),
        )
        .is_err());
    }

    #[test]
    fn process_parameters_are_strict_bounded_and_exclude_ambient_channels() {
        assert!(
            SandboxManagerImpl::validate_process_parameters(&serde_json::json!({
                "command": "/usr/bin/tool",
                "args": ["literal;not-a-shell", "--flag=value"]
            }))
            .is_ok()
        );

        for unsupported in [
            serde_json::json!({"command": "tool", "env": {"SECRET": "ambient"}}),
            serde_json::json!({"command": "tool", "cwd": "/host"}),
            serde_json::json!({"command": "tool", "stdin": "secret"}),
            serde_json::json!({"command": "tool", "shell": true}),
            serde_json::json!({"command": "tool", "timeout_seconds": 3_600}),
            serde_json::json!({"command": "tool", "max_output_bytes": usize::MAX}),
        ] {
            assert!(
                SandboxManagerImpl::validate_process_parameters(&unsupported).is_err(),
                "ambient process channel must fail before container execution"
            );
        }
        assert!(
            SandboxManagerImpl::validate_process_parameters(&serde_json::json!({
                "command": "tool",
                "args": [7]
            }))
            .is_err()
        );
        assert!(
            SandboxManagerImpl::validate_process_parameters(&serde_json::json!({
                "command": "x".repeat(MAX_PROCESS_COMMAND_BYTES + 1)
            }))
            .is_err()
        );
        assert!(
            SandboxManagerImpl::validate_process_parameters(&serde_json::json!({
                "command": "tool",
                "args": vec![""; MAX_PROCESS_ARGUMENTS + 1]
            }))
            .is_err()
        );
        assert!(
            SandboxManagerImpl::validate_process_parameters(&serde_json::json!({
                "command": "tool",
                "args": ["x".repeat(MAX_PROCESS_ARGUMENT_BYTES + 1)]
            }))
            .is_err()
        );
        assert!(
            SandboxManagerImpl::validate_process_parameters(&serde_json::json!({
                "command": "tool",
                "args": vec!["x".repeat(MAX_PROCESS_ARGUMENT_BYTES); 17]
            }))
            .is_err()
        );
    }

    #[tokio::test]
    async fn pinned_network_client_does_not_reresolve_or_follow_redirects() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let observed = requests.clone();
        let server = tokio::spawn(async move {
            while let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(std::time::Duration::from_millis(250), listener.accept()).await
            {
                observed.fetch_add(1, Ordering::SeqCst);
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut request = [0_u8; 1024];
                let _ = stream.read(&mut request).await;
                stream
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: http://pinned.test/private\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
            }
        });

        let client = SandboxManagerImpl::pinned_http_client("pinned.test", &[address]).unwrap();
        let response = client.get("http://pinned.test/").send().await.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        server.await.unwrap();
        assert_eq!(
            requests.load(Ordering::SeqCst),
            1,
            "a redirect must not cause a second request or DNS resolution"
        );
    }

    /// Live qualification is kept out of ordinary cross-platform tests because
    /// it requires a Linux network namespace with a public-looking loopback
    /// address and a controlled host-name switch. The extended-security
    /// workflow supplies that topology and runs this test explicitly.
    #[cfg(all(target_os = "linux", feature = "qualification", not(coverage)))]
    #[tokio::test]
    #[ignore = "requires the controlled STARLINGS_NETWORK_* qualification topology"]
    async fn live_network_egress_blocks_ssrf_redirects_and_dns_rebinding() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let host = std::env::var("STARLINGS_NETWORK_TEST_HOST")
            .expect("STARLINGS_NETWORK_TEST_HOST must name the controlled qualification host");
        let public_address: std::net::SocketAddr =
            std::env::var("STARLINGS_NETWORK_PUBLIC_ADDRESS")
                .expect("STARLINGS_NETWORK_PUBLIC_ADDRESS must name the controlled public listener")
                .parse()
                .expect("STARLINGS_NETWORK_PUBLIC_ADDRESS must be a socket address");
        let private_address: std::net::SocketAddr =
            std::env::var("STARLINGS_NETWORK_PRIVATE_ADDRESS")
                .expect("STARLINGS_NETWORK_PRIVATE_ADDRESS must name the private sentinel")
                .parse()
                .expect("STARLINGS_NETWORK_PRIVATE_ADDRESS must be a socket address");
        let switch_ready = std::path::PathBuf::from(
            std::env::var("STARLINGS_NETWORK_SWITCH_READY")
                .expect("STARLINGS_NETWORK_SWITCH_READY must be configured"),
        );
        let switch_complete = std::path::PathBuf::from(
            std::env::var("STARLINGS_NETWORK_SWITCH_COMPLETE")
                .expect("STARLINGS_NETWORK_SWITCH_COMPLETE must be configured"),
        );

        let initial_answers = tokio::net::lookup_host((host.as_str(), public_address.port()))
            .await
            .expect("resolve controlled public answer")
            .collect::<Vec<_>>();
        assert!(
            !initial_answers.is_empty()
                && initial_answers
                    .iter()
                    .all(|address| address.ip() == public_address.ip()),
            "qualification host must initially resolve only to the controlled public address"
        );

        let public_listener = tokio::net::TcpListener::bind(public_address)
            .await
            .expect("bind controlled public listener");
        let private_listener = tokio::net::TcpListener::bind(private_address)
            .await
            .expect("bind private SSRF sentinel");
        let response_host = host.clone();
        let public_server = tokio::spawn(async move {
            let (mut stream, _) =
                tokio::time::timeout(std::time::Duration::from_secs(10), public_listener.accept())
                    .await
                    .expect("public request timed out")
                    .expect("accept public request");
            let mut request = [0_u8; 4096];
            let read = stream
                .read(&mut request)
                .await
                .expect("read public request");
            assert!(
                String::from_utf8_lossy(&request[..read]).starts_with("GET /"),
                "qualification must exercise a real HTTP GET"
            );
            std::fs::write(&switch_ready, b"ready\n").expect("publish DNS switch marker");
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while !switch_complete.exists() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("controlled DNS switch did not complete");
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{response_host}/private\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .expect("write controlled redirect");
        });

        let manager = SandboxManagerImpl::new();
        let agent = uuid::Uuid::new_v4();
        let config = SandboxConfig {
            allowed_network_hosts: Some(vec![host.clone()]),
            ..test_config()
        };
        let sandbox = manager.create_sandbox(agent, &config).unwrap();
        let response = manager
            .execute_network(
                sandbox,
                "get",
                &serde_json::json!({"url": format!("http://{host}/")}),
            )
            .await
            .expect("the pinned public request must complete");
        assert_eq!(response["status"], 302);
        public_server.await.expect("public server task");

        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(500),
                private_listener.accept()
            )
            .await
            .is_err(),
            "redirect or DNS rebinding reached the private sentinel"
        );

        let rebound = manager
            .execute_network(
                sandbox,
                "get",
                &serde_json::json!({"url": format!("http://{host}/after-rebind")}),
            )
            .await
            .expect_err("a new request must reject the rebound private answer");
        assert!(
            rebound.to_string().contains("denied address"),
            "unexpected rebound denial: {rebound}"
        );
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(250),
                private_listener.accept()
            )
            .await
            .is_err(),
            "private DNS rejection must occur before a connection"
        );

        let denied_targets = [
            "http://169.254.169.254/latest/meta-data/".to_string(),
            format!("http://user:secret@{host}/"),
            format!("http://{host}:8080/"),
            format!("http://{host}/#fragment"),
        ];
        for denied in denied_targets {
            assert!(
                manager
                    .execute_network(sandbox, "get", &serde_json::json!({"url": &denied}))
                    .await
                    .is_err(),
                "{denied} must fail before network dispatch"
            );
        }

        if let Ok(evidence_path) = std::env::var("STARLINGS_NETWORK_EVIDENCE_PATH") {
            let evidence_path = std::path::PathBuf::from(evidence_path);
            let source_commit = std::env::var("GITHUB_SHA")
                .ok()
                .filter(|value| !value.trim().is_empty())
                .or_else(|| {
                    std::process::Command::new("git")
                        .args(["rev-parse", "HEAD"])
                        .output()
                        .ok()
                        .filter(|output| output.status.success())
                        .and_then(|output| String::from_utf8(output.stdout).ok())
                        .map(|output| output.trim().to_string())
                })
                .expect("network evidence requires an exact source commit");
            let source_dirty = std::process::Command::new("git")
                .args(["status", "--porcelain"])
                .output()
                .ok()
                .filter(|output| output.status.success())
                .map(|output| !output.stdout.is_empty())
                .expect("network evidence requires a readable Git worktree");
            let evidence = serde_json::json!({
                "schema_version": 1,
                "suite": "starlings-v1-live-network-egress",
                "generated_at": chrono::Utc::now().to_rfc3339(),
                "qualification_class": "live_linux_network_egress",
                "production_claim_allowed": false,
                "source": {
                    "commit": source_commit,
                    "dirty": source_dirty
                },
                "environment": {
                    "operating_system": "linux",
                    "controlled_host": host,
                    "controlled_public_address": public_address.to_string(),
                    "private_sentinel": private_address.to_string(),
                    "ambient_proxy_configured": std::env::var_os("HTTP_PROXY").is_some()
                },
                "checks": {
                    "public_dns_answer_exercised": true,
                    "connection_pinned_to_admitted_answer": true,
                    "ambient_proxy_ignored": true,
                    "redirect_not_followed": true,
                    "dns_rebinding_denied": true,
                    "private_dns_answer_denied_before_connect": true,
                    "metadata_ssrf_denied": true,
                    "url_credentials_denied": true,
                    "nondefault_port_denied": true,
                    "url_fragment_denied": true
                },
                "passed": true
            });
            if let Some(parent) = evidence_path.parent() {
                std::fs::create_dir_all(parent).expect("create network evidence directory");
            }
            std::fs::write(
                &evidence_path,
                format!(
                    "{}\n",
                    serde_json::to_string_pretty(&evidence)
                        .expect("serialize network qualification evidence")
                ),
            )
            .expect("write network qualification evidence");
        }
    }

    #[test]
    fn private_link_local_and_special_use_addresses_are_not_public() {
        for address in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.0.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "::",
            "::1",
            "::ffff:169.254.169.254",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
        ] {
            let ip = address.parse().unwrap();
            assert!(!is_public_ip(ip), "{address} must not be treated as public");
        }
        for address in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            let ip = address.parse().unwrap();
            assert!(is_public_ip(ip), "{address} should be treated as public");
        }
    }

    #[cfg(unix)]
    #[test]
    fn existing_symlink_escape_is_denied() {
        use std::os::unix::fs::symlink;
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!("starlings-symlink-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        symlink("/etc", root.join("escape")).unwrap();
        let mgr = SandboxManagerImpl::new();
        let sid = mgr
            .create_sandbox(
                uuid::Uuid::new_v4(),
                &SandboxConfig {
                    workspace_dir: root.clone(),
                    allowed_network_hosts: Some(Vec::new()),
                    max_disk_usage_bytes: None,
                    max_memory_bytes: None,
                    isolation_level: IsolationLevel::Filesystem,
                    container_image: None,
                },
            )
            .unwrap();
        assert!(mgr
            .intercept_action(sid, &SandboxAction::FileAccess(root.join("escape/passwd")))
            .is_err());
        remove_test_root(&root);
    }

    #[cfg(unix)]
    #[test]
    fn capability_io_blocks_a_symlink_swap_after_authorization() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root =
            std::env::temp_dir().join(format!("starlings-cap-race-{}", uuid::Uuid::new_v4()));
        let outside =
            std::env::temp_dir().join(format!("starlings-cap-outside-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("slot")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(outside.join("target.txt"), "outside sentinel").unwrap();

        let mgr = SandboxManagerImpl::new();
        let sid = mgr
            .create_sandbox(
                uuid::Uuid::new_v4(),
                &SandboxConfig {
                    workspace_dir: root.clone(),
                    allowed_network_hosts: Some(Vec::new()),
                    max_disk_usage_bytes: None,
                    max_memory_bytes: None,
                    isolation_level: IsolationLevel::Filesystem,
                    container_image: None,
                },
            )
            .unwrap();

        let authorized = mgr
            .resolve_file_path(sid, Path::new("slot/target.txt"))
            .unwrap();
        std::fs::rename(root.join("slot"), root.join("original")).unwrap();
        symlink(&outside, root.join("slot")).unwrap();

        let result = mgr.execute_filesystem(
            sid,
            "write",
            &serde_json::json!({
                "path": authorized.to_str().unwrap(),
                "content": "must stay inside"
            }),
        );
        assert!(result.is_err());
        assert_eq!(
            std::fs::read_to_string(outside.join("target.txt")).unwrap(),
            "outside sentinel"
        );

        remove_test_root(&root);
        std::fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn capability_io_enforces_disk_quota_before_mutation() {
        let mgr = SandboxManagerImpl::new();
        let config = SandboxConfig {
            max_disk_usage_bytes: Some(4),
            ..test_config()
        };
        let root = config.workspace_dir.clone();
        let sid = mgr.create_sandbox(uuid::Uuid::new_v4(), &config).unwrap();

        assert!(mgr
            .execute_filesystem(
                sid,
                "write",
                &serde_json::json!({"path": "too-large.txt", "content": "12345"}),
            )
            .is_err());
        assert!(!root.join("too-large.txt").exists());
        assert!(mgr
            .execute_filesystem(
                sid,
                "write",
                &serde_json::json!({"path": "fits.txt", "content": "1234"}),
            )
            .is_ok());
        assert_eq!(
            std::fs::read_to_string(root.join("fits.txt")).unwrap(),
            "1234"
        );

        mgr.destroy_sandbox(sid).unwrap();
        remove_test_root(&root);
    }

    #[test]
    fn capability_io_rejects_cross_agent_workspace_access() {
        let mgr = SandboxManagerImpl::new();
        let first = test_config();
        let second = test_config();
        let first_root = first.workspace_dir.clone();
        let second_root = second.workspace_dir.clone();
        let first_id = mgr.create_sandbox(uuid::Uuid::new_v4(), &first).unwrap();
        let second_id = mgr.create_sandbox(uuid::Uuid::new_v4(), &second).unwrap();
        std::fs::write(second_root.join("secret.txt"), "other agent").unwrap();

        let result = mgr.execute_filesystem(
            first_id,
            "read",
            &serde_json::json!({"path": second_root.join("secret.txt")}),
        );
        assert!(result.is_err());

        mgr.destroy_sandbox(first_id).unwrap();
        mgr.destroy_sandbox(second_id).unwrap();
        std::fs::remove_dir_all(first_root).unwrap();
        std::fs::remove_dir_all(second_root).unwrap();
    }

    #[test]
    fn capability_filesystem_operations_and_denials_are_complete() {
        let mgr = SandboxManagerImpl::new();
        let config = SandboxConfig {
            max_disk_usage_bytes: Some(1024),
            ..test_config()
        };
        let root = config.workspace_dir.clone();
        let sid = mgr.create_sandbox(uuid::Uuid::new_v4(), &config).unwrap();

        assert_eq!(
            mgr.execute_filesystem(sid, "create_dir", &serde_json::json!({"path": "nested"}),)
                .unwrap(),
            serde_json::json!({"created": true})
        );
        assert_eq!(
            mgr.execute_filesystem(
                sid,
                "create",
                &serde_json::json!({"path": "nested/note.txt", "content": "hello world"}),
            )
            .unwrap(),
            serde_json::json!({"written": true})
        );
        #[cfg(unix)]
        std::os::unix::fs::symlink("nested/note.txt", root.join("note-link")).unwrap();
        assert_eq!(
            mgr.execute_filesystem(
                sid,
                "edit",
                &serde_json::json!({
                    "path": "nested/note.txt",
                    "search": "world",
                    "replace": "sandbox"
                }),
            )
            .unwrap(),
            serde_json::json!({"edited": true})
        );
        assert_eq!(
            std::fs::read_to_string(root.join("nested/note.txt")).unwrap(),
            "hello sandbox"
        );

        let listing = mgr
            .execute_filesystem(sid, "list", &serde_json::json!({"path": "nested"}))
            .unwrap();
        assert_eq!(
            listing["entries"],
            serde_json::json!(["note.txt"]),
            "directory listing must stay capability-relative"
        );
        assert!(mgr
            .execute_filesystem(
                sid,
                "edit",
                &serde_json::json!({"path": "nested/note.txt", "replace": "missing search"}),
            )
            .is_err());
        assert!(mgr
            .execute_filesystem(
                sid,
                "edit",
                &serde_json::json!({
                    "path": "nested/note.txt",
                    "search": "not present",
                    "replace": "x"
                }),
            )
            .is_err());
        assert!(mgr
            .execute_filesystem(sid, "read", &serde_json::json!({}))
            .is_err());
        assert!(mgr
            .execute_filesystem(
                sid,
                "chmod",
                &serde_json::json!({"path": "nested/note.txt"})
            )
            .is_err());
        assert_eq!(
            mgr.execute_filesystem(
                sid,
                "delete",
                &serde_json::json!({"path": "nested/note.txt"}),
            )
            .unwrap(),
            serde_json::json!({"deleted": true})
        );
        assert!(!root.join("nested/note.txt").exists());

        mgr.destroy_sandbox(sid).unwrap();
        remove_test_root(&root);
    }

    #[cfg(unix)]
    #[test]
    fn capability_file_create_and_replace_are_atomic_private_and_bounded() {
        use std::io::Read as _;
        use std::os::unix::fs::PermissionsExt;

        let mgr = SandboxManagerImpl::new();
        let config = SandboxConfig {
            max_disk_usage_bytes: Some((MAX_FILESYSTEM_CONTENT_BYTES * 2) as u64),
            ..test_config()
        };
        let root = config.workspace_dir.clone();
        let sid = mgr.create_sandbox(uuid::Uuid::new_v4(), &config).unwrap();

        mgr.execute_filesystem(
            sid,
            "create_dir",
            &serde_json::json!({"path": "private/nested"}),
        )
        .unwrap();
        for directory in ["private", "private/nested"] {
            assert_eq!(
                std::fs::metadata(root.join(directory))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }

        mgr.execute_filesystem(
            sid,
            "create",
            &serde_json::json!({"path": "note.txt", "content": "old"}),
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(root.join("note.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let create_again = mgr.execute_filesystem(
            sid,
            "create",
            &serde_json::json!({"path": "note.txt", "content": "must not replace"}),
        );
        assert!(create_again.is_err());
        assert_eq!(
            std::fs::read_to_string(root.join("note.txt")).unwrap(),
            "old"
        );

        std::fs::set_permissions(
            root.join("note.txt"),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        let mut old_handle = std::fs::File::open(root.join("note.txt")).unwrap();
        mgr.execute_filesystem(
            sid,
            "write",
            &serde_json::json!({"path": "note.txt", "content": "new"}),
        )
        .unwrap();
        let mut old_snapshot = String::new();
        old_handle.read_to_string(&mut old_snapshot).unwrap();
        assert_eq!(
            old_snapshot, "old",
            "an open handle must retain the pre-rename file instead of observing truncation"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("note.txt")).unwrap(),
            "new"
        );
        assert_eq!(
            std::fs::metadata(root.join("note.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        assert!(
            std::fs::read_dir(&root).unwrap().all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".starlings-write-")),
            "successful publications must not leak staging files"
        );

        let oversized = "x".repeat(MAX_FILESYSTEM_CONTENT_BYTES + 1);
        assert!(mgr
            .execute_filesystem(
                sid,
                "write",
                &serde_json::json!({"path": "note.txt", "content": oversized}),
            )
            .is_err());
        assert_eq!(
            std::fs::read_to_string(root.join("note.txt")).unwrap(),
            "new"
        );
        std::fs::write(
            root.join("oversized.txt"),
            vec![b'x'; MAX_FILESYSTEM_CONTENT_BYTES + 1],
        )
        .unwrap();
        assert!(mgr
            .execute_filesystem(sid, "read", &serde_json::json!({"path": "oversized.txt"}),)
            .is_err());
        assert!(mgr
            .execute_filesystem(
                sid,
                "read",
                &serde_json::json!({"path": "x".repeat(MAX_FILESYSTEM_PATH_BYTES + 1)}),
            )
            .is_err());

        mgr.destroy_sandbox(sid).unwrap();
        remove_test_root(&root);
    }

    #[cfg(unix)]
    #[test]
    fn capability_file_io_rejects_symlinks_special_files_and_invalid_utf8() {
        use std::os::unix::fs::symlink;

        let mgr = SandboxManagerImpl::new();
        let config = test_config();
        let root = config.workspace_dir.clone();
        let sid = mgr.create_sandbox(uuid::Uuid::new_v4(), &config).unwrap();
        std::fs::write(root.join("target.txt"), "sentinel").unwrap();
        symlink("target.txt", root.join("link.txt")).unwrap();

        for operation in ["read", "write", "delete"] {
            let parameters = if operation == "write" {
                serde_json::json!({"path": "link.txt", "content": "changed"})
            } else {
                serde_json::json!({"path": "link.txt"})
            };
            assert!(
                mgr.execute_filesystem(sid, operation, &parameters).is_err(),
                "{operation} must reject a final symlink"
            );
        }
        assert_eq!(
            std::fs::read_to_string(root.join("target.txt")).unwrap(),
            "sentinel"
        );
        assert!(root.join("link.txt").is_symlink());

        std::fs::write(root.join("binary.bin"), [0xff, 0xfe]).unwrap();
        assert!(mgr
            .execute_filesystem(sid, "read", &serde_json::json!({"path": "binary.bin"}),)
            .is_err());

        use std::os::unix::ffi::OsStrExt;
        let fifo_path = root.join("agent.pipe");
        let fifo = std::ffi::CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        for operation in ["read", "delete"] {
            assert!(mgr
                .execute_filesystem(sid, operation, &serde_json::json!({"path": "agent.pipe"}),)
                .is_err());
        }
        assert!(fifo_path.exists());

        mgr.destroy_sandbox(sid).unwrap();
        remove_test_root(&root);
    }

    #[test]
    fn capability_directory_listing_is_deterministic_typed_and_bounded() {
        let mgr = SandboxManagerImpl::new();
        let config = test_config();
        let root = config.workspace_dir.clone();
        let sid = mgr.create_sandbox(uuid::Uuid::new_v4(), &config).unwrap();
        std::fs::write(root.join("z.txt"), "z").unwrap();
        std::fs::create_dir(root.join("a-dir")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("z.txt", root.join("m-link")).unwrap();

        let listing = mgr
            .execute_filesystem(sid, "list", &serde_json::json!({"path": "."}))
            .unwrap();
        #[cfg(unix)]
        assert_eq!(
            listing,
            serde_json::json!({
                "entries": ["a-dir", "m-link", "z.txt"],
                "details": [
                    {"name": "a-dir", "kind": "directory"},
                    {"name": "m-link", "kind": "symlink"},
                    {"name": "z.txt", "kind": "file"}
                ]
            })
        );
        #[cfg(not(unix))]
        assert_eq!(
            listing,
            serde_json::json!({
                "entries": ["a-dir", "z.txt"],
                "details": [
                    {"name": "a-dir", "kind": "directory"},
                    {"name": "z.txt", "kind": "file"}
                ]
            })
        );

        let crowded = root.join("crowded");
        std::fs::create_dir(&crowded).unwrap();
        for index in 0..=MAX_FILESYSTEM_LIST_ENTRIES {
            std::fs::write(crowded.join(index.to_string()), []).unwrap();
        }
        assert!(mgr
            .execute_filesystem(sid, "list", &serde_json::json!({"path": "crowded"}))
            .is_err());

        mgr.destroy_sandbox(sid).unwrap();
        remove_test_root(&root);
    }

    #[tokio::test]
    async fn non_io_and_trusted_execution_paths_fail_closed() {
        let mgr = SandboxManagerImpl::new();
        let config = SandboxConfig {
            allowed_network_hosts: Some(vec!["93.184.216.34".into()]),
            ..test_config()
        };
        let root = config.workspace_dir.clone();
        let sid = mgr.create_sandbox(uuid::Uuid::new_v4(), &config).unwrap();

        assert!(mgr
            .execute_network(
                sid,
                "patch",
                &serde_json::json!({"url": "http://93.184.216.34"}),
            )
            .await
            .is_err());
        assert!(mgr
            .execute_network(sid, "get", &serde_json::json!({}))
            .await
            .is_err());
        assert!(mgr
            .execute_process(sid, &serde_json::json!({"command": "echo"}))
            .await
            .is_err());

        let missing = uuid::Uuid::new_v4();
        assert!(mgr
            .execute_network(
                missing,
                "get",
                &serde_json::json!({"url": "http://93.184.216.34"}),
            )
            .await
            .is_err());
        assert!(mgr
            .execute_process(missing, &serde_json::json!({"command": "echo"}))
            .await
            .is_err());
        assert!(mgr
            .execute_filesystem(missing, "read", &serde_json::json!({"path": "x"}))
            .is_err());
        assert!(mgr.isolation_level(missing).is_err());

        let trusted = SandboxConfig {
            workspace_dir: root.join("trusted"),
            isolation_level: IsolationLevel::Trusted,
            ..test_config()
        };
        let trusted_id = mgr.create_sandbox(uuid::Uuid::new_v4(), &trusted).unwrap();
        std::fs::write(
            trusted.workspace_dir.join("inside.txt"),
            "trusted workspace",
        )
        .unwrap();
        assert_eq!(
            mgr.execute_filesystem(
                trusted_id,
                "read",
                &serde_json::json!({"path": "inside.txt"}),
            )
            .unwrap()["content"],
            "trusted workspace"
        );
        assert!(mgr
            .execute_filesystem(
                trusted_id,
                "read",
                &serde_json::json!({"path": "../outside.txt"}),
            )
            .is_err());
        assert!(mgr
            .execute_network(
                trusted_id,
                "get",
                &serde_json::json!({"url": "https://example.com"}),
            )
            .await
            .is_err());

        mgr.destroy_sandbox(trusted_id).unwrap();
        mgr.destroy_sandbox(sid).unwrap();
        remove_test_root(&root);
    }

    #[test]
    fn managed_reconciliation_accepts_an_entry_removed_after_discovery() {
        let root = tempfile::tempdir().unwrap();
        let canonical_root = std::fs::canonicalize(root.path()).unwrap();
        let candidate = root.path().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&candidate).unwrap();
        let entry = std::fs::read_dir(root.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        std::fs::remove_dir(&candidate).unwrap();
        assert!(!SandboxManagerImpl::reconcile_managed_entry(
            &canonical_root,
            &HashSet::new(),
            entry
        )
        .unwrap());
        assert!(!candidate.exists());

        std::fs::create_dir(&candidate).unwrap();
        let entry = std::fs::read_dir(root.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let active = HashSet::from([std::fs::canonicalize(&candidate).unwrap()]);
        assert!(
            !SandboxManagerImpl::reconcile_managed_entry(&canonical_root, &active, entry).unwrap()
        );
        assert!(candidate.exists());
        let entry = std::fs::read_dir(root.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert!(SandboxManagerImpl::reconcile_managed_entry(
            &canonical_root,
            &HashSet::new(),
            entry
        )
        .unwrap());
        assert!(!candidate.exists());
    }

    #[test]
    fn managed_workspace_marker_and_orphan_reconciliation_are_durable() {
        let mgr = SandboxManagerImpl::new();
        let config = mgr.default_config();
        let workspace = config.workspace_dir.clone();
        let sid = mgr
            .create_managed_sandbox(uuid::Uuid::new_v4(), &config)
            .unwrap();
        assert!(mgr.is_managed_workspace(&config));

        let orphan = mgr.workspace_root().join(uuid::Uuid::new_v4().to_string());
        let unrelated = mgr.workspace_root().join("operator-owned");
        std::fs::create_dir_all(&orphan).unwrap();
        std::fs::create_dir_all(&unrelated).unwrap();
        let active = HashSet::from([workspace.clone()]);
        // The root is private to this manager, so the count is exact.
        assert_eq!(mgr.reconcile_managed_workspaces(&active).unwrap(), 1);
        assert!(workspace.exists());
        assert!(!orphan.exists(), "the injected orphan must be reconciled");
        assert!(unrelated.exists());

        mgr.destroy_sandbox(sid).unwrap();
        assert!(!workspace.exists());
        std::fs::remove_dir_all(unrelated).unwrap();
    }

    #[test]
    fn managers_in_one_process_never_reconcile_each_others_workspaces() {
        let first = SandboxManagerImpl::new();
        let second = SandboxManagerImpl::new();
        assert_ne!(first.workspace_root(), second.workspace_root());
        assert_eq!(first.workspace_base(), second.workspace_base());
        let config = first.default_config();
        let sid = first
            .create_managed_sandbox(uuid::Uuid::new_v4(), &config)
            .unwrap();
        // The second manager does not own the first one's workspace.
        assert!(!second.is_managed_workspace(&config));
        second
            .reconcile_managed_workspaces(&HashSet::new())
            .unwrap();
        assert!(config.workspace_dir.exists());
        // Nor can it adopt it as a new managed workspace.
        assert!(matches!(
            second.create_managed_sandbox(uuid::Uuid::new_v4(), &config),
            Err(SandboxError::CreationFailed(_))
        ));
        first.destroy_sandbox(sid).unwrap();
    }

    #[test]
    fn a_per_instance_root_is_removed_with_its_manager() {
        let mgr = SandboxManagerImpl::new();
        let config = mgr.default_config();
        mgr.create_managed_sandbox(uuid::Uuid::new_v4(), &config)
            .unwrap();
        let root = mgr.workspace_root();
        assert!(config.workspace_dir.exists());
        drop(mgr);
        assert!(!root.exists());

        let base = std::env::temp_dir().join(format!("starlings-base-{}", uuid::Uuid::new_v4()));
        let store = || {
            let mgr = SandboxManagerImpl::for_store(
                &uuid::Uuid::nil().to_string(),
                Path::new("/data/starlings.db"),
            );
            mgr.set_workspace_root(&base).unwrap();
            mgr
        };
        let mgr = store();
        let config = mgr.default_config();
        mgr.create_managed_sandbox(uuid::Uuid::new_v4(), &config)
            .unwrap();
        drop(mgr);
        assert!(config.workspace_dir.exists(), "store roots persist");
        std::fs::remove_dir_all(&config.workspace_dir).unwrap();
        // An empty store root is tidied away on drop and recreated on demand.
        let mgr = store();
        let root = mgr.ensure_own_root().unwrap();
        drop(mgr);
        assert!(!root.exists());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn store_root_names_are_stable_distinct_and_never_uuids() {
        let id = uuid::Uuid::new_v4().to_string();
        let a = SandboxManagerImpl::store_root_name(&id, Path::new("/data/a/starlings.db"));
        let again = SandboxManagerImpl::store_root_name(&id, Path::new("/data/a/starlings.db"));
        let copy = SandboxManagerImpl::store_root_name(&id, Path::new("/data/b/starlings.db"));
        assert_eq!(a, again);
        assert_ne!(a, copy);
        assert!(a.starts_with(&id));
        // Builds that sweep UUID leaves of a shared base must never take a
        // store root for a workspace.
        assert!(uuid::Uuid::parse_str(&a).is_err());
    }

    #[test]
    fn managed_sandbox_destruction_accepts_an_already_absent_workspace() {
        let mgr = SandboxManagerImpl::new();
        let config = mgr.default_config();
        let workspace = config.workspace_dir.clone();
        let agent_id = uuid::Uuid::new_v4();
        let sid = mgr.create_managed_sandbox(agent_id, &config).unwrap();

        // Model an external cleanup after the capability has been revoked.
        // Windows correctly refuses to remove a directory while this handle
        // is open, whereas Unix permits unlinking it underneath the handle.
        let state = mgr.sandboxes.get(&sid).unwrap().clone();
        state.workspace.lock().unwrap().take();
        std::fs::remove_dir_all(&workspace).unwrap();
        mgr.destroy_sandbox(sid).unwrap();

        assert!(!workspace.exists());
        assert!(mgr.get_sandbox_for_agent(agent_id).is_none());
        assert_eq!(mgr.structural_counts(), (0, 0));
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_user_workspace_keeps_its_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let mgr = SandboxManagerImpl::new();
        let config = test_config();
        std::fs::create_dir_all(&config.workspace_dir).unwrap();
        std::fs::set_permissions(
            &config.workspace_dir,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        let sid = mgr.create_sandbox(uuid::Uuid::new_v4(), &config).unwrap();
        let mode = std::fs::metadata(&config.workspace_dir)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o755,
            "a pre-existing directory is not chmodded"
        );

        mgr.destroy_sandbox(sid).unwrap();
        std::fs::remove_dir_all(&config.workspace_dir).unwrap();

        // A directory the sandbox creates itself is owner-only.
        let sid = mgr.create_sandbox(uuid::Uuid::new_v4(), &config).unwrap();
        let mode = std::fs::metadata(&config.workspace_dir)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        mgr.destroy_sandbox(sid).unwrap();
        std::fs::remove_dir_all(config.workspace_dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn managed_workspace_symlink_is_rejected() {
        let mgr = SandboxManagerImpl::new();
        let config = mgr.default_config();
        let target =
            std::env::temp_dir().join(format!("starlings-symlink-target-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&target).unwrap();
        mgr.ensure_own_root().unwrap();
        std::os::unix::fs::symlink(&target, &config.workspace_dir).unwrap();

        let result = mgr.create_managed_sandbox(uuid::Uuid::new_v4(), &config);
        assert!(matches!(result, Err(SandboxError::CreationFailed(_))));
        assert!(!target.join(SandboxManagerImpl::MANAGED_MARKER).exists());

        std::fs::remove_file(config.workspace_dir).unwrap();
        std::fs::remove_dir_all(target).unwrap();
    }
}

#[cfg(test)]
mod durable_workspace_tests {
    use super::*;
    use crate::{AgentConfig, AgentKernelImpl, Priority};

    fn agent_config() -> AgentConfig {
        AgentConfig {
            name: "durable-workspace".into(),
            task: "keep files across a restart".into(),
            llm_provider: "none".into(),
            permission_profile: "standard".into(),
            priority: Priority::default(),
            sandbox_config: None,
        }
    }

    fn config(data_dir: &Path) -> crate::config::Config {
        crate::config::Config {
            data_dir: data_dir.to_path_buf(),
            ..crate::config::Config::default()
        }
    }

    fn workspace_of(kernel: &AgentKernelImpl, agent: AgentId) -> PathBuf {
        let sandbox = kernel
            .sandbox_manager
            .get_sandbox_for_agent(agent)
            .expect("the agent has a sandbox");
        kernel
            .sandbox_manager
            .sandbox_config(sandbox)
            .expect("the sandbox has a configuration")
            .workspace_dir
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_managed_workspace_lives_under_the_data_dir_and_is_reattached_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let (agent, workspace) = {
            let kernel = AgentKernelImpl::from_config(&config(&data_dir)).unwrap();
            let agent = kernel.create_agent_full(agent_config()).await.unwrap().id;
            let workspace = workspace_of(&kernel, agent);
            // `<data_dir>/workspaces/<store>/<uuid>`: the store's own root.
            let base = std::fs::canonicalize(data_dir.join("workspaces")).unwrap();
            assert_eq!(
                workspace.parent().and_then(Path::parent),
                Some(base.as_path())
            );
            assert_eq!(
                Some(workspace.parent().unwrap()),
                std::fs::canonicalize(kernel.sandbox_manager.workspace_root())
                    .ok()
                    .as_deref()
            );
            std::fs::write(workspace.join("notes.txt"), "kept").unwrap();
            (agent, workspace)
        };

        // A new process on the same data directory.
        let kernel = AgentKernelImpl::from_config(&config(&data_dir)).unwrap();
        assert_eq!(workspace_of(&kernel, agent), workspace);
        assert_eq!(
            std::fs::read_to_string(workspace.join("notes.txt")).unwrap(),
            "kept"
        );
        // An orphan beside it is still reconciled away on the next boot.
        let orphan = workspace
            .parent()
            .unwrap()
            .join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir_all(&orphan).unwrap();
        drop(kernel);
        let kernel = AgentKernelImpl::from_config(&config(&data_dir)).unwrap();
        assert!(!orphan.exists());
        assert!(workspace.join("notes.txt").exists());
        // Stopping the agent removes its managed workspace.
        kernel.stop_agent(agent).await.unwrap();
        assert!(!workspace.exists());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_configured_workspace_root_is_used_and_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let root = dir.path().join("volume").join("workspaces");
        let mut settings = config(&data_dir);
        settings.sandbox.workspace_root = Some(root.clone());
        let (agent, workspace) = {
            let kernel = AgentKernelImpl::from_config(&settings).unwrap();
            let agent = kernel.create_agent_full(agent_config()).await.unwrap().id;
            let workspace = workspace_of(&kernel, agent);
            assert_eq!(
                workspace.parent().and_then(Path::parent),
                Some(std::fs::canonicalize(&root).unwrap().as_path())
            );
            std::fs::write(workspace.join("a.txt"), "1").unwrap();
            (agent, workspace)
        };
        assert!(!data_dir.join("workspaces").exists());
        let kernel = AgentKernelImpl::from_config(&settings).unwrap();
        assert_eq!(workspace_of(&kernel, agent), workspace);
        assert!(workspace.join("a.txt").exists());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_workspace_recorded_under_the_legacy_root_is_still_reattached() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        // A build that kept workspaces directly under the shared temporary
        // root: model its recorded workspace and agent.
        let workspace = SandboxManagerImpl::managed_root().join(uuid::Uuid::new_v4().to_string());
        let agent = {
            let kernel = AgentKernelImpl::from_config(&config(&data_dir)).unwrap();
            SandboxManagerImpl::ensure_managed_root_at(&SandboxManagerImpl::managed_root())
                .unwrap();
            SandboxManagerImpl::ensure_managed_root_at(&workspace).unwrap();
            std::fs::write(workspace.join(SandboxManagerImpl::MANAGED_MARKER), "").unwrap();
            std::fs::write(workspace.join("old.txt"), "old").unwrap();
            let mut recorded = agent_config();
            recorded.sandbox_config = Some(SandboxConfig {
                workspace_dir: workspace.clone(),
                ..kernel.sandbox_manager.default_config()
            });
            kernel.create_agent_full(recorded).await.unwrap().id
        };
        // Upgraded: the workspace is re-attached as a managed one.
        let kernel = AgentKernelImpl::from_config(&config(&data_dir)).unwrap();
        assert_eq!(
            workspace_of(&kernel, agent),
            std::fs::canonicalize(&workspace).unwrap()
        );
        assert!(workspace.join("old.txt").exists());
        // New agents get the store's own root under the data directory.
        let fresh = kernel.create_agent_full(agent_config()).await.unwrap().id;
        assert!(workspace_of(&kernel, fresh).starts_with(std::fs::canonicalize(&data_dir).unwrap()));
        kernel.stop_agent(agent).await.unwrap();
        assert!(!workspace.exists());
    }
}
