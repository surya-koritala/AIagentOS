//! Native process sandbox: operator settings, per-call escalation, and the
//! Linux bubblewrap launcher.
//!
//! Linux analogue: `kernel/nsproxy.c` + `fs/namespace.c` — a command runs in
//! its own user, PID, IPC, UTS, cgroup, mount, and network namespaces, sees a
//! minimal read-only system tree plus its workspace, and is filtered by
//! [`crate::seccomp`]. Confinement comes from the operating system, never
//! from inspecting the command string.
//!
//! The launcher is Linux-only. On other platforms `IsolationLevel::Process`
//! is refused when the sandbox is created.

use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Workspace-relative paths that are bound **read-only** inside the process
/// sandbox, so a confined command cannot rewrite repository metadata (hooks,
/// config, refs), Starlings' own state and credential locations, or the
/// markers that identify a kernel-managed workspace.
///
/// Only top-level entries that exist as a real directory or regular file when
/// the command starts are protected; a symbolic link with one of these names
/// is never followed.
pub const PROTECTED_WORKSPACE_PATHS: &[&str] = &[
    ".git",
    ".starlings",
    ".ai-agent-os",
    ".env",
    ".starlings-managed",
    ".aiagentos-managed",
];

/// Host directories that can never be granted as an extra writable path,
/// with or without approval.
const NEVER_WRITABLE_ROOTS: &[&str] = &[
    "/proc", "/sys", "/dev", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64",
    "/libx32", "/boot", "/run", "/var/run",
];

/// Tool whose calls may carry an [`EscalationRequest`].
pub const ESCALATION_TOOL: &str = "run_command";
/// Contract identity under which escalation grants are stored in the syscall
/// gate's approval table. It can never collide with a tool's own contract
/// digest, so a tool approval is not an escalation approval or vice versa.
pub const ESCALATION_APPROVAL_CONTRACT: &str = "starlings.sandbox.escalation/v1";
const MAX_JUSTIFICATION_BYTES: usize = 1024;
const MAX_ESCALATION_WANTS: usize = 8;

/// Which isolation the kernel gives agents that carry no explicit sandbox.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DefaultIsolation {
    /// Workspace-confined filesystem tools; commands cannot run. The default.
    #[default]
    Filesystem,
    /// Filesystem confinement plus the native process sandbox for commands
    /// (Linux with bubblewrap).
    Process,
}

/// Directory under the data directory that holds managed workspaces when
/// `[sandbox] workspace_root` is unset.
pub const DEFAULT_WORKSPACE_DIR: &str = "workspaces";

/// Policy that pre-authorizes some escalations without operator approval.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EscalationPolicy {
    /// Directories under which an extra writable path is granted by policy.
    pub writable_roots: Vec<PathBuf>,
    /// Host patterns (exact, or `*.domain`) granted by policy.
    pub network_hosts: Vec<String>,
}

/// Operator settings for the native process sandbox (`[sandbox]` in the
/// configuration file).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProcessSandboxSettings {
    /// Isolation for agents created without an explicit sandbox.
    pub isolation: DefaultIsolation,
    /// Hosts sandboxed agents may reach (applies to agents created without
    /// an explicit sandbox).
    pub allowed_network_hosts: Vec<String>,
    /// Hosts that are never reachable from a sandboxed command. Deny wins
    /// over every allow list and over approved escalations.
    pub denied_network_hosts: Vec<String>,
    /// Ports reachable through the egress proxy; empty means 80 and 443.
    pub allowed_ports: Vec<u16>,
    /// Extra host directories bound read-only at the same path (toolchains
    /// outside `/usr`, for example).
    pub readonly_paths: Vec<PathBuf>,
    /// Absolute path of `bwrap`; searched on `PATH` when unset.
    pub bwrap_path: Option<PathBuf>,
    /// Absolute path of `starlings-sandbox-forwarder`; when unset, the
    /// `STARLINGS_SANDBOX_FORWARDER` variable and the directory of the
    /// running executable are searched.
    pub forwarder_path: Option<PathBuf>,
    /// Escalations granted without approval.
    pub escalation: EscalationPolicy,
    /// Directory that holds managed agent workspaces. Unset means
    /// `<data_dir>/workspaces`, so workspaces live on the same durable volume
    /// as the database and are re-attached after a restart.
    pub workspace_root: Option<PathBuf>,
    /// Host paths (the Starlings data directory, for example) that no
    /// escalation may make writable. Populated by the kernel, not by the
    /// configuration file.
    #[serde(skip)]
    pub protected_host_paths: Vec<PathBuf>,
}

/// One additional permission a command call asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationWant {
    /// An absolute host directory to bind read-write at the same path.
    WritablePath(PathBuf),
    /// A host name to add to the egress allow list for this call.
    NetworkHost(String),
}

/// A typed request, carried by one command call, for permissions beyond the
/// sandbox defaults. It applies to that call only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscalationRequest {
    /// Why the command needs the extra permissions; shown to the approver.
    pub justification: String,
    /// The extra permissions.
    pub wants: Vec<EscalationWant>,
}

/// Outcome of evaluating an [`EscalationRequest`] against policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscalationVerdict {
    /// Every want is pre-authorized by [`EscalationPolicy`].
    Allowed,
    /// Acceptable, but needs one exact, single-use operator approval.
    ApprovalRequired,
    /// Refused regardless of approval.
    Denied(String),
}

/// JSON schema of the optional `escalation` parameter of `run_command`.
pub fn escalation_parameter_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "description": "Extra permission for this call; needs policy or approval",
        "properties": {
            "justification": {"type": "string"},
            "wants": {
                "type": "array",
                "description": "{\"writable_path\": dir} or {\"network_host\": host}",
                "items": {"type": "object"}
            }
        },
        "required": ["justification", "wants"]
    })
}

fn host_pattern_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(suffix) => host
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.')),
        None => pattern == host,
    }
}

impl EscalationRequest {
    /// Extra writable directories requested, as given.
    pub fn writable_paths(&self) -> impl Iterator<Item = &Path> {
        self.wants.iter().filter_map(|want| match want {
            EscalationWant::WritablePath(path) => Some(path.as_path()),
            EscalationWant::NetworkHost(_) => None,
        })
    }

    /// Extra network hosts requested, as given.
    pub fn network_hosts(&self) -> impl Iterator<Item = &str> {
        self.wants.iter().filter_map(|want| match want {
            EscalationWant::NetworkHost(host) => Some(host.as_str()),
            EscalationWant::WritablePath(_) => None,
        })
    }

    /// The exact identity an approval is bound to: the command, its
    /// arguments, and this request. Any change needs a new approval.
    pub fn grant_resource(&self, program: &str, arguments: &[String]) -> String {
        serde_json::json!({
            "command": program,
            "args": arguments,
            "escalation": self,
        })
        .to_string()
    }
}

impl ProcessSandboxSettings {
    /// These settings with the kernel-owned protected host paths filled in:
    /// the Starlings data directory can never become writable to a command.
    pub fn resolved(&self, data_dir: &Path) -> Self {
        let mut settings = self.clone();
        settings.protected_host_paths =
            vec![std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf())];
        settings
    }

    /// Where managed workspaces live for a kernel on `data_dir`:
    /// [`Self::workspace_root`], or `<data_dir>/workspaces` when unset.
    pub fn workspace_root_for(&self, data_dir: &Path) -> PathBuf {
        self.workspace_root
            .clone()
            .unwrap_or_else(|| data_dir.join(DEFAULT_WORKSPACE_DIR))
    }

    /// Evaluate a request. Hard denials come first and cannot be approved;
    /// what remains is either covered by [`EscalationPolicy`] or needs
    /// approval.
    pub fn evaluate_escalation(&self, request: &EscalationRequest) -> EscalationVerdict {
        let justification = request.justification.trim();
        if justification.is_empty() || request.justification.len() > MAX_JUSTIFICATION_BYTES {
            return EscalationVerdict::Denied(
                "escalation needs a justification of at most 1024 bytes".into(),
            );
        }
        if request.wants.is_empty() || request.wants.len() > MAX_ESCALATION_WANTS {
            return EscalationVerdict::Denied(format!(
                "escalation must request between 1 and {MAX_ESCALATION_WANTS} permissions"
            ));
        }
        let mut needs_approval = false;
        for want in &request.wants {
            let covered = match want {
                EscalationWant::WritablePath(path) => match self.evaluate_writable_path(path) {
                    Ok(covered) => covered,
                    Err(reason) => return EscalationVerdict::Denied(reason),
                },
                EscalationWant::NetworkHost(host) => match self.evaluate_network_host(host) {
                    Ok(covered) => covered,
                    Err(reason) => return EscalationVerdict::Denied(reason),
                },
            };
            needs_approval |= !covered;
        }
        if needs_approval {
            EscalationVerdict::ApprovalRequired
        } else {
            EscalationVerdict::Allowed
        }
    }

    /// `Ok(true)` when policy covers the path, `Ok(false)` when it needs
    /// approval, `Err` when it can never be granted.
    fn evaluate_writable_path(&self, path: &Path) -> Result<bool, String> {
        let denied = |reason: &str| Err(format!("writable path {}: {reason}", path.display()));
        if !path.is_absolute()
            || path
                .components()
                .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
        {
            return denied("must be an absolute path without '.' or '..'");
        }
        // The launcher binds exactly this path, so it must already be its
        // own canonical form: no symbolic link may stand in for the target.
        let canonical = match std::fs::canonicalize(path) {
            Ok(canonical) if canonical == path && canonical.is_dir() => canonical,
            _ => return denied("must be an existing directory given by its canonical path"),
        };
        if canonical.parent().is_none() {
            return denied("the filesystem root cannot be made writable");
        }
        if NEVER_WRITABLE_ROOTS
            .iter()
            .any(|root| canonical.starts_with(root))
        {
            return denied("system directories cannot be made writable");
        }
        if canonical.components().any(|component| {
            PROTECTED_WORKSPACE_PATHS
                .iter()
                .any(|protected| component.as_os_str() == *protected)
        }) {
            return denied("protected paths cannot be made writable");
        }
        if self
            .protected_host_paths
            .iter()
            .any(|protected| canonical.starts_with(protected) || protected.starts_with(&canonical))
        {
            return denied("it contains or lies inside Starlings' own data");
        }
        Ok(self
            .escalation
            .writable_roots
            .iter()
            .any(|root| std::fs::canonicalize(root).is_ok_and(|root| canonical.starts_with(root))))
    }

    fn evaluate_network_host(&self, host: &str) -> Result<bool, String> {
        let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let valid = !normalized.is_empty()
            && normalized.len() <= 253
            && normalized
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
            && normalized.parse::<std::net::IpAddr>().is_err();
        if !valid {
            return Err(format!(
                "network host {host:?}: must be a plain host name (no IP literal, port, or wildcard)"
            ));
        }
        if self
            .denied_network_hosts
            .iter()
            .any(|pattern| host_pattern_matches(pattern, &normalized))
        {
            return Err(format!("network host {host:?} is on the sandbox deny list"));
        }
        Ok(self
            .escalation
            .network_hosts
            .iter()
            .any(|pattern| host_pattern_matches(pattern, &normalized)))
    }
}

impl crate::AgentKernelImpl {
    /// Evaluate the escalation carried by a `run_command` call without
    /// running anything. `Ok(None)` means the call carries no escalation.
    pub fn command_escalation_verdict(
        &self,
        arguments: &serde_json::Value,
    ) -> Result<Option<EscalationVerdict>, crate::KernelError> {
        let (_, _, escalation) =
            crate::sandbox::SandboxManagerImpl::validate_process_parameters(arguments)
                .map_err(|error| crate::KernelError::Policy(error.to_string()))?;
        Ok(escalation.map(|request| {
            self.sandbox_manager
                .process_settings()
                .evaluate_escalation(&request)
        }))
    }

    /// Grant one exact, single-use approval for the escalation carried by a
    /// `run_command` call, from a trusted in-process operator or UI. The
    /// grant lives in the syscall gate's approval table, is bound to the
    /// agent, command, arguments, and request, and is consumed when the
    /// command runs. It is separate from, and additional to, the tool's own
    /// approval (`approve_tool_call`). Like that API it is absent from the
    /// remote syscall, package, and MCP surfaces.
    pub fn approve_command_escalation(
        &self,
        agent_id: crate::AgentId,
        arguments: &serde_json::Value,
    ) -> Result<(), crate::KernelError> {
        let (program, args, escalation) =
            crate::sandbox::SandboxManagerImpl::validate_process_parameters(arguments)
                .map_err(|error| crate::KernelError::Policy(error.to_string()))?;
        let request = escalation.ok_or_else(|| {
            crate::KernelError::Policy("command call carries no escalation request".into())
        })?;
        match self
            .sandbox_manager
            .process_settings()
            .evaluate_escalation(&request)
        {
            EscalationVerdict::Denied(reason) => Err(crate::KernelError::Policy(format!(
                "sandbox escalation denied: {reason}"
            ))),
            EscalationVerdict::Allowed => Err(crate::KernelError::Policy(
                "sandbox escalation is already allowed by policy".into(),
            )),
            EscalationVerdict::ApprovalRequired => {
                if self.syscall_gate.grant_tool_approval_contract(
                    agent_id,
                    ESCALATION_TOOL,
                    request.grant_resource(&program, &args),
                    ESCALATION_APPROVAL_CONTRACT,
                    crate::tools::ApprovalPolicy::User,
                ) {
                    Ok(())
                } else {
                    Err(crate::KernelError::Policy(
                        "cannot approve a sandbox escalation for an unknown agent".into(),
                    ))
                }
            }
        }
    }
}

/// Resource bounds applied to one sandboxed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessLimits {
    /// Wall-clock limit; on expiry the whole sandbox is killed.
    pub timeout: Duration,
    /// Cap on each of stdout and stderr; exceeding it kills the sandbox.
    pub max_output_bytes: u64,
    /// Memory budget. Enforced as an address-space limit (`RLIMIT_AS`) of
    /// [`ADDRESS_SPACE_HEADROOM`] times this value, per process.
    pub memory_bytes: u64,
    /// Largest file a command may write (`RLIMIT_FSIZE`), when set.
    pub max_file_bytes: Option<u64>,
}

/// `RLIMIT_AS` counts reserved virtual memory, which runtimes over-allocate
/// well beyond resident use, so the address-space limit is this multiple of
/// the configured memory budget.
pub const ADDRESS_SPACE_HEADROOM: u64 = 4;
const DEFAULT_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
const MIN_MEMORY_BYTES: u64 = 16 * 1024 * 1024;

impl Default for ProcessLimits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            max_output_bytes: 1024 * 1024,
            memory_bytes: DEFAULT_MEMORY_BYTES,
            max_file_bytes: None,
        }
    }
}

impl ProcessLimits {
    /// Limits for a sandbox with the given optional memory and disk budgets.
    pub fn for_sandbox(memory_bytes: Option<u64>, disk_bytes: Option<u64>) -> Self {
        Self {
            memory_bytes: memory_bytes
                .unwrap_or(DEFAULT_MEMORY_BYTES)
                .max(MIN_MEMORY_BYTES),
            max_file_bytes: disk_bytes,
            ..Self::default()
        }
    }
}

#[cfg(target_os = "linux")]
pub use launcher::{availability, execute, execute_with_input, forwarder_path, spawn_service, LaunchInput, LaunchSpec, NetworkBinding};

#[cfg(target_os = "linux")]
mod launcher {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::fs::File;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::sync::{Mutex, OnceLock};

    use tokio::io::AsyncReadExt;

    use super::{ProcessLimits, ProcessSandboxSettings, ADDRESS_SPACE_HEADROOM};

    /// Where the workspace appears inside the sandbox.
    const WORKSPACE_MOUNT: &str = "/workspace";
    const PROXY_MOUNT: &str = "/run/starlings/proxy";
    const FORWARDER_MOUNT: &str = "/run/starlings/forwarder";
    const PROXY_SOCKET_NAME: &str = "proxy.sock";
    const PROXY_LISTEN: &str = "127.0.0.1:3128";
    const FORWARDER_NAME: &str = "starlings-sandbox-forwarder";
    const SANDBOX_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    const NAMESPACE_FLAGS: &[&str] = &[
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup",
        "--unshare-net",
        "--die-with-parent",
        "--new-session",
    ];
    /// Top-level system directories. Each is bound read-only, or recreated
    /// as the same symbolic link on merged-`/usr` hosts.
    const SYSTEM_DIRECTORIES: &[&str] = &[
        "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
    ];
    /// The only parts of `/etc` a command sees. Account databases
    /// (`passwd`, `shadow`), host identity, and resolver configuration are
    /// deliberately absent.
    const SYSTEM_CONFIGURATION: &[&str] = &[
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/alternatives",
        "/etc/ssl",
        "/etc/ca-certificates",
        "/etc/pki",
        "/etc/localtime",
    ];

    /// The egress path offered to a command: the host directory holding the
    /// proxy's Unix socket (named `proxy.sock`) and the forwarder helper.
    #[derive(Debug, Clone, Copy)]
    pub struct NetworkBinding<'a> {
        /// Host directory containing `proxy.sock`.
        pub socket_dir: &'a Path,
        /// Host path of the `starlings-sandbox-forwarder` executable.
        pub forwarder: &'a Path,
    }

    /// Everything needed to run one confined command.
    #[derive(Debug, Clone)]
    pub struct LaunchSpec<'a> {
        /// Absolute path of `bwrap`, as returned by [`availability`].
        pub bwrap: &'a Path,
        /// Canonical host path of the agent workspace (bound read-write at
        /// `/workspace`).
        pub workspace: &'a Path,
        /// Program to execute; resolved on the sandbox `PATH`, never by a shell.
        pub program: &'a str,
        /// Arguments passed verbatim.
        pub arguments: &'a [String],
        /// Resource bounds.
        pub limits: ProcessLimits,
        /// Extra host directories bound read-only at the same path.
        pub readonly_paths: &'a [PathBuf],
        /// Extra host directories bound read-write at the same path
        /// (approved escalations).
        pub writable_paths: &'a [PathBuf],
        /// Egress proxy binding; `None` leaves the command without network.
        pub network: Option<NetworkBinding<'a>>,
    }

    /// How one launch differs from a plain command: bytes for its standard
    /// input and whether the workspace is mounted read-only. The default is
    /// what [`execute`] uses: no input, a writable workspace.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct LaunchInput<'a> {
        /// Written to the command's standard input, which is then closed.
        /// `None` connects standard input to `/dev/null`.
        pub stdin: Option<&'a [u8]>,
        /// Bind the workspace read-only instead of read-write (hooks).
        pub workspace_read_only: bool,
    }

    fn is_executable(path: &Path) -> bool {
        std::fs::metadata(path)
            .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
    }

    fn locate_bwrap(settings: &ProcessSandboxSettings) -> Result<PathBuf, String> {
        if let Some(configured) = &settings.bwrap_path {
            return if configured.is_absolute() && is_executable(configured) {
                Ok(configured.clone())
            } else {
                Err(format!(
                    "process sandbox unavailable: configured bwrap path {} is not an absolute path to an executable",
                    configured.display()
                ))
            };
        }
        let search = std::env::var_os("PATH").unwrap_or_default();
        std::env::split_paths(&search)
            .chain(["/usr/bin", "/bin", "/usr/local/bin"].map(PathBuf::from))
            .filter(|directory| directory.is_absolute())
            .map(|directory| directory.join("bwrap"))
            .find(|candidate| is_executable(candidate))
            .ok_or_else(|| {
                "process sandbox unavailable: bubblewrap (bwrap) was not found; install it or set sandbox.bwrap_path. Commands are never run unconfined".to_string()
            })
    }

    /// Locate bubblewrap and prove, once per path, that this host lets it
    /// create the namespaces the sandbox needs. Returns the `bwrap` path, or
    /// the reason the process sandbox cannot be used. There is no unconfined
    /// fallback.
    pub fn availability(settings: &ProcessSandboxSettings) -> Result<PathBuf, String> {
        static PROBED: OnceLock<Mutex<HashMap<PathBuf, Result<(), String>>>> = OnceLock::new();
        let bwrap = locate_bwrap(settings)?;
        let mut probed = PROBED
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| "process sandbox probe state unavailable".to_string())?;
        probed
            .entry(bwrap.clone())
            .or_insert_with(|| probe(&bwrap))
            .clone()
            .map(|()| bwrap)
    }

    fn probe(bwrap: &Path) -> Result<(), String> {
        let output = std::process::Command::new(bwrap)
            .args(NAMESPACE_FLAGS)
            .args(["--cap-drop", "ALL", "--ro-bind", "/", "/"])
            .args(["--proc", "/proc", "--dev", "/dev", "--"])
            .arg(bwrap)
            .arg("--version")
            .stdin(Stdio::null())
            .env_clear()
            .output()
            .map_err(|error| format!("process sandbox unavailable: cannot run bwrap: {error}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "process sandbox unavailable: bwrap cannot create the required namespaces on this host (unprivileged user namespaces may be disabled): {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }

    /// Find the in-sandbox forwarder helper: the configured path, then the
    /// `STARLINGS_SANDBOX_FORWARDER` variable, then next to the running
    /// executable (or one directory up, where Cargo places it for tests).
    pub fn forwarder_path(settings: &ProcessSandboxSettings) -> Option<PathBuf> {
        let beside_executable = std::env::current_exe().ok().into_iter().flat_map(|exe| {
            exe.ancestors()
                .skip(1)
                .take(2)
                .map(|directory| directory.join(FORWARDER_NAME))
                .collect::<Vec<_>>()
        });
        settings
            .forwarder_path
            .clone()
            .into_iter()
            .chain(std::env::var_os("STARLINGS_SANDBOX_FORWARDER").map(PathBuf::from))
            .chain(beside_executable)
            .find(|candidate| candidate.is_absolute() && is_executable(candidate))
    }

    fn os(value: impl Into<OsString>) -> OsString {
        value.into()
    }

    /// Build the bubblewrap argument vector. `seccomp_fd` and the protected
    /// descriptors are inherited by bwrap; `protected` pairs a workspace
    /// entry name with an `O_PATH` descriptor for it.
    fn bwrap_arguments(
        spec: &LaunchSpec<'_>,
        seccomp_fd: RawFd,
        protected: &[(&str, RawFd)],
        running_as_root: bool,
        extra_environment: &[(String, String)],
        workspace_read_only: bool,
    ) -> Vec<OsString> {
        let mut args: Vec<OsString> = NAMESPACE_FLAGS.iter().map(os).collect();
        args.extend(["--cap-drop", "ALL", "--hostname", "sandbox", "--clearenv"].map(os));
        if running_as_root {
            // Never be uid 0 inside the sandbox, even though that uid has no
            // capabilities there.
            args.extend(["--uid", "65534", "--gid", "65534"].map(os));
        }
        for directory in SYSTEM_DIRECTORIES {
            match std::fs::symlink_metadata(directory) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    if let Ok(target) = std::fs::read_link(directory) {
                        args.extend([os("--symlink"), os(target), os(directory)]);
                    }
                }
                Ok(metadata) if metadata.is_dir() => {
                    args.extend(["--ro-bind", directory, directory].map(os));
                }
                _ => {}
            }
        }
        for path in SYSTEM_CONFIGURATION {
            args.extend(["--ro-bind-try", path, path].map(os));
        }
        args.extend(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"].map(os));
        for path in spec.readonly_paths {
            args.extend([os("--ro-bind"), os(path), os(path)]);
        }
        let workspace_bind = if workspace_read_only {
            "--ro-bind"
        } else {
            "--bind"
        };
        args.extend([os(workspace_bind), os(spec.workspace), os(WORKSPACE_MOUNT)]);
        for (name, descriptor) in protected {
            args.extend([
                os("--ro-bind-fd"),
                os(descriptor.to_string()),
                os(format!("{WORKSPACE_MOUNT}/{name}")),
            ]);
        }
        for path in spec.writable_paths {
            args.extend([os("--bind"), os(path), os(path)]);
        }
        let mut environment = vec![
            ("PATH", SANDBOX_PATH.to_string()),
            ("HOME", "/tmp".to_string()),
            ("TMPDIR", "/tmp".to_string()),
            ("LANG", "C.UTF-8".to_string()),
        ];
        if let Some(network) = &spec.network {
            args.extend([os("--ro-bind"), os(network.socket_dir), os(PROXY_MOUNT)]);
            args.extend([os("--ro-bind"), os(network.forwarder), os(FORWARDER_MOUNT)]);
            let proxy = format!("http://{PROXY_LISTEN}");
            for name in [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
            ] {
                environment.push((name, proxy.clone()));
            }
        }
        for (name, value) in environment {
            args.extend([os("--setenv"), os(name), os(value)]);
        }
        // Operator-listed variables for a long-lived service (an MCP server).
        // They never replace the sandbox's own PATH, HOME or proxy settings.
        for (name, value) in extra_environment {
            if !args
                .windows(2)
                .any(|pair| pair[0] == "--setenv" && pair[1] == name.as_str())
            {
                args.extend([os("--setenv"), os(name), os(value)]);
            }
        }
        // The sandbox root is a tmpfs that only holds mount points; freeze it
        // so the only writable places are the workspace, /tmp, and grants.
        args.extend(["--remount-ro", "/"].map(os));
        args.extend(["--chdir", WORKSPACE_MOUNT].map(os));
        args.extend([os("--seccomp"), os(seccomp_fd.to_string()), os("--")]);
        if spec.network.is_some() {
            args.extend(
                [
                    FORWARDER_MOUNT,
                    "--listen",
                    PROXY_LISTEN,
                    "--unix",
                    &format!("{PROXY_MOUNT}/{PROXY_SOCKET_NAME}"),
                    "--",
                ]
                .map(os),
            );
        }
        args.push(os(spec.program));
        args.extend(spec.arguments.iter().map(os));
        args
    }

    fn seccomp_file() -> Result<File, String> {
        let program = crate::seccomp::serialize(&crate::seccomp::sandbox_filter()?);
        // SAFETY: the name is a valid NUL-terminated string and the returned
        // descriptor, checked below, is owned by nothing else.
        let descriptor =
            unsafe { libc::memfd_create(c"starlings-seccomp".as_ptr(), libc::MFD_CLOEXEC) };
        if descriptor < 0 {
            return Err("seccomp filter descriptor could not be created".into());
        }
        // SAFETY: `descriptor` is a fresh, valid, exclusively owned fd.
        let mut file = unsafe { File::from_raw_fd(descriptor) };
        file.write_all(&program)
            .and_then(|()| file.seek(SeekFrom::Start(0)).map(|_| ()))
            .map_err(|_| "seccomp filter could not be staged".to_string())?;
        Ok(file)
    }

    /// Open each existing protected workspace entry without following a
    /// symbolic link. Binding by descriptor means a concurrent rename cannot
    /// swap the entry for a link to somewhere else between check and mount.
    fn protected_entries(workspace: &Path) -> Vec<(&'static str, File)> {
        super::PROTECTED_WORKSPACE_PATHS
            .iter()
            .filter_map(|name| {
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                    .open(workspace.join(name))
                    .ok()?;
                let kind = file.metadata().ok()?.file_type();
                (kind.is_dir() || kind.is_file()).then_some((*name, file))
            })
            .collect()
    }

    async fn read_capped(
        reader: &mut (impl tokio::io::AsyncRead + Unpin),
        cap: u64,
        stream: &str,
    ) -> Result<Vec<u8>, String> {
        let mut bytes = Vec::new();
        reader
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| format!("sandbox {stream} could not be read"))?;
        if bytes.len() as u64 > cap {
            return Err(format!("sandbox {stream} exceeded the {cap}-byte limit"));
        }
        Ok(bytes)
    }

    fn set_limit(resource: libc::c_int, value: u64) -> std::io::Result<()> {
        let limit = libc::rlimit {
            rlim_cur: value,
            rlim_max: value,
        };
        // SAFETY: `limit` is a valid rlimit for the duration of the call.
        // The resource type differs between C libraries, hence the cast.
        if unsafe { libc::setrlimit(resource as _, &limit) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    fn decode(bytes: Vec<u8>, stream: &str) -> Result<String, String> {
        String::from_utf8(bytes).map_err(|_| format!("sandbox {stream} must be valid UTF-8"))
    }

    /// A bubblewrap command ready to spawn, with the descriptors it must
    /// inherit kept open until it has been spawned.
    struct PreparedLaunch {
        command: tokio::process::Command,
        _seccomp: File,
        _protected: Vec<(&'static str, File)>,
    }

    /// Build the confined bubblewrap command for `spec`: namespaces, the
    /// seccomp filter, protected workspace entries, rlimits, and its own
    /// process group. Standard output and error are piped; standard input is
    /// piped only for a service.
    fn prepare_launch(
        spec: &LaunchSpec<'_>,
        extra_environment: &[(String, String)],
        stdin_piped: bool,
        workspace_read_only: bool,
    ) -> Result<PreparedLaunch, String> {
        if !spec.workspace.is_absolute() {
            return Err("sandbox workspace must be an absolute path".into());
        }
        let seccomp = seccomp_file()?;
        let protected = protected_entries(spec.workspace);
        let protected_fds: Vec<(&str, RawFd)> = protected
            .iter()
            .map(|(name, file)| (*name, file.as_raw_fd()))
            .collect();
        // SAFETY: geteuid has no preconditions.
        let running_as_root = unsafe { libc::geteuid() } == 0;
        let args = bwrap_arguments(
            spec,
            seccomp.as_raw_fd(),
            &protected_fds,
            running_as_root,
            extra_environment,
            workspace_read_only,
        );

        let inherited: Vec<RawFd> = std::iter::once(seccomp.as_raw_fd())
            .chain(protected_fds.iter().map(|(_, descriptor)| *descriptor))
            .collect();
        let address_space = spec
            .limits
            .memory_bytes
            .saturating_mul(ADDRESS_SPACE_HEADROOM);
        let max_file_bytes = spec.limits.max_file_bytes;

        let mut command = tokio::process::Command::new(spec.bwrap);
        command
            .args(&args)
            .env_clear()
            .stdin(if stdin_piped {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // Own process group, so a timeout can signal the launcher and
            // anything it left in that group at once.
            .process_group(0)
            .kill_on_drop(true);
        // SAFETY: the hook runs between fork and exec and only calls
        // async-signal-safe functions (fcntl, setrlimit) on captured plain
        // integers; it allocates nothing.
        unsafe {
            command.pre_exec(move || {
                for descriptor in &inherited {
                    // Let bwrap inherit exactly these descriptors.
                    if libc::fcntl(*descriptor, libc::F_SETFD, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                set_limit(libc::RLIMIT_AS as libc::c_int, address_space)?;
                set_limit(libc::RLIMIT_CORE as libc::c_int, 0)?;
                set_limit(libc::RLIMIT_NOFILE as libc::c_int, 1024)?;
                if let Some(bytes) = max_file_bytes {
                    set_limit(libc::RLIMIT_FSIZE as libc::c_int, bytes)?;
                }
                Ok(())
            });
        }
        Ok(PreparedLaunch {
            command,
            _seccomp: seccomp,
            _protected: protected,
        })
    }

    /// Start a long-lived program (an MCP server speaking over standard
    /// input and output) inside a fresh bubblewrap sandbox with the same
    /// confinement as [`execute`]: namespaces, seccomp, no capabilities,
    /// `spec.readonly_paths`, the workspace at `/workspace`, and the egress
    /// proxy when `spec.network` is set. `spec.limits.timeout` and
    /// `max_output_bytes` do not apply; the caller owns the child and its
    /// pipes. The child is killed when it is dropped, and bwrap's
    /// `--die-with-parent` takes the sandbox down with the kernel.
    pub fn spawn_service(
        spec: LaunchSpec<'_>,
        environment: &[(String, String)],
    ) -> Result<tokio::process::Child, String> {
        let PreparedLaunch {
            mut command,
            _seccomp,
            _protected,
        } = prepare_launch(&spec, environment, true, false)?;
        command
            .spawn()
            .map_err(|error| format!("failed to start process sandbox: {error}"))
    }

    /// Run one command inside a fresh bubblewrap sandbox and return
    /// `{stdout, stderr, exit_code, sandbox}`.
    ///
    /// The command is executed by argv (no shell), with `no_new_privs`, the
    /// [`crate::seccomp`] filter, no capabilities, and the limits in
    /// `spec.limits`. On timeout or output overflow the whole sandbox is
    /// killed and an error is returned.
    pub async fn execute(spec: LaunchSpec<'_>) -> Result<serde_json::Value, String> {
        execute_with_input(spec, LaunchInput::default()).await
    }

    /// [`execute`] with standard input and a read-only workspace when
    /// `input` asks for them. Everything else (namespaces, seccomp, limits,
    /// the timeout and output caps) is identical.
    pub async fn execute_with_input(
        spec: LaunchSpec<'_>,
        input: LaunchInput<'_>,
    ) -> Result<serde_json::Value, String> {
        let PreparedLaunch {
            mut command,
            _seccomp,
            _protected,
        } = prepare_launch(
            &spec,
            &[],
            input.stdin.is_some(),
            input.workspace_read_only,
        )?;
        let mut child = command
            .spawn()
            .map_err(|error| format!("failed to start process sandbox: {error}"))?;
        // The child holds its own copies now.
        drop(_seccomp);
        drop(_protected);
        let group = child.id().and_then(|id| libc::pid_t::try_from(id).ok());
        let kill_sandbox = || {
            if let Some(group) = group {
                // SAFETY: signals only the process group created above.
                // bwrap's --die-with-parent then takes down the PID
                // namespace, so no descendant of the command survives.
                unsafe { libc::killpg(group, libc::SIGKILL) };
            }
        };

        let cap = spec.limits.max_output_bytes;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "sandbox stdout unavailable".to_string())?
            .take(cap + 1);
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| "sandbox stderr unavailable".to_string())?
            .take(cap + 1);
        let stdin_pipe = child.stdin.take();
        let stdin_bytes = input.stdin.unwrap_or_default();
        let feed = async move {
            if let Some(mut pipe) = stdin_pipe {
                use tokio::io::AsyncWriteExt;
                // A command that exits without reading its input closes the
                // pipe; that is its business, not a launch failure.
                let _ = pipe.write_all(stdin_bytes).await;
                let _ = pipe.shutdown().await;
            }
            Ok::<(), String>(())
        };
        let run = async {
            // `try_join!` stops at the first overflow instead of waiting for
            // the other stream of a command that is still producing output.
            let ((), out, err) = tokio::try_join!(
                feed,
                read_capped(&mut stdout, cap, "stdout"),
                read_capped(&mut stderr, cap, "stderr")
            )?;
            let status = child
                .wait()
                .await
                .map_err(|_| "sandbox execution failed".to_string())?;
            Ok((out, err, status))
        };
        let outcome = match tokio::time::timeout(spec.limits.timeout, run).await {
            Ok(outcome) => outcome,
            Err(_) => Err(format!(
                "sandbox execution timed out after {} seconds",
                spec.limits.timeout.as_secs_f64()
            )),
        };
        let (stdout, stderr, status) = match outcome {
            Ok(finished) => finished,
            Err(error) => {
                kill_sandbox();
                let _ = child.wait().await;
                return Err(error);
            }
        };
        Ok(serde_json::json!({
            "stdout": decode(stdout, "stdout")?,
            "stderr": decode(stderr, "stderr")?,
            "exit_code": status.code(),
            "sandbox": {
                "backend": "bubblewrap",
                "network": if spec.network.is_some() { "proxy" } else { "none" },
            },
        }))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn spec<'a>(
            network: Option<NetworkBinding<'a>>,
            arguments: &'a [String],
        ) -> LaunchSpec<'a> {
            LaunchSpec {
                bwrap: Path::new("/usr/bin/bwrap"),
                workspace: Path::new("/srv/agent-ws"),
                program: "ls",
                arguments,
                limits: ProcessLimits::default(),
                readonly_paths: &[],
                writable_paths: &[],
                network,
            }
        }

        fn strings(args: &[OsString]) -> Vec<String> {
            args.iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect()
        }

        #[test]
        fn launch_contract_isolates_namespaces_and_never_uses_a_shell() {
            let arguments = vec!["-la".to_string(), "; rm -rf /".to_string()];
            let args = strings(&bwrap_arguments(
                &spec(None, &arguments),
                7,
                &[(".git", 9)],
                true,
                &[],
                false,
            ));
            for flag in [
                "--unshare-user",
                "--unshare-pid",
                "--unshare-ipc",
                "--unshare-uts",
                "--unshare-cgroup",
                "--unshare-net",
                "--die-with-parent",
                "--new-session",
                "--clearenv",
            ] {
                assert!(args.iter().any(|arg| arg == flag), "missing {flag}");
            }
            let joined = args.join("\u{1f}");
            for sequence in [
                "--cap-drop\u{1f}ALL",
                "--uid\u{1f}65534",
                "--tmpfs\u{1f}/tmp",
                "--proc\u{1f}/proc",
                "--dev\u{1f}/dev",
                "--bind\u{1f}/srv/agent-ws\u{1f}/workspace",
                "--ro-bind-fd\u{1f}9\u{1f}/workspace/.git",
                "--seccomp\u{1f}7\u{1f}--\u{1f}ls\u{1f}-la\u{1f}; rm -rf /",
            ] {
                assert!(joined.contains(sequence), "missing {sequence:?}");
            }
            // The host root, home, and all of /etc are never bound.
            assert!(!joined.contains("--bind\u{1f}/\u{1f}"));
            assert!(!joined.contains("--ro-bind\u{1f}/\u{1f}"));
            assert!(!joined.contains("/etc\u{1f}/etc"));
            assert!(!joined.contains("/home"));
            assert!(!joined.contains("/root"));
            assert!(!args.iter().any(|arg| arg == "sh" || arg == "-c"));
            assert!(!joined.contains("PROXY"));
            // The protected read-only bind must come after the workspace bind.
            let workspace = args.iter().position(|arg| arg == "/workspace").unwrap();
            let git = args
                .iter()
                .position(|arg| arg == "/workspace/.git")
                .unwrap();
            assert!(git > workspace);
        }

        #[test]
        fn network_binding_runs_the_command_under_the_forwarder_with_proxy_environment() {
            let binding = NetworkBinding {
                socket_dir: Path::new("/tmp/proxy-dir"),
                forwarder: Path::new("/opt/starlings-sandbox-forwarder"),
            };
            let args = strings(&bwrap_arguments(
                &spec(Some(binding), &[]),
                5,
                &[],
                false,
                &[("LOG".into(), "1".into()), ("PATH".into(), "/evil".into())],
                false,
            ));
            let joined = args.join("\u{1f}");
            assert!(args.iter().any(|arg| arg == "--unshare-net"));
            assert!(!joined.contains("--uid"));
            assert!(joined.contains("--ro-bind\u{1f}/tmp/proxy-dir\u{1f}/run/starlings/proxy"));
            assert!(joined.contains("--setenv\u{1f}HTTPS_PROXY\u{1f}http://127.0.0.1:3128"));
            assert!(joined.contains("--setenv\u{1f}LOG\u{1f}1"));
            assert!(!joined.contains("/evil"));
            assert!(joined.ends_with(
                "--\u{1f}/run/starlings/forwarder\u{1f}--listen\u{1f}127.0.0.1:3128\u{1f}--unix\u{1f}/run/starlings/proxy/proxy.sock\u{1f}--\u{1f}ls"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(wants: Vec<EscalationWant>) -> EscalationRequest {
        EscalationRequest {
            justification: "needs the shared build cache".into(),
            wants,
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("starlings-esc-{}", uuid::Uuid::new_v4()));
        let path = root.join(name);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::canonicalize(path).unwrap()
    }

    #[test]
    fn escalation_request_has_a_strict_wire_shape() {
        let parsed: EscalationRequest = serde_json::from_value(serde_json::json!({
            "justification": "why",
            "wants": [{"writable_path": "/srv/cache"}, {"network_host": "crates.io"}]
        }))
        .unwrap();
        assert_eq!(
            parsed.wants,
            vec![
                EscalationWant::WritablePath("/srv/cache".into()),
                EscalationWant::NetworkHost("crates.io".into())
            ]
        );
        assert!(
            serde_json::from_value::<EscalationRequest>(serde_json::json!({
                "justification": "why", "wants": [], "unconfined": true
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<EscalationRequest>(serde_json::json!({
                "justification": "why", "wants": [{"host_root": "/"}]
            }))
            .is_err()
        );
    }

    #[test]
    fn escalation_is_denied_approval_gated_or_policy_allowed() {
        let cache = scratch("cache");
        let other = scratch("other");
        let data = scratch("data");
        let settings = ProcessSandboxSettings {
            denied_network_hosts: vec!["*.internal.example.com".into()],
            escalation: EscalationPolicy {
                writable_roots: vec![cache.clone()],
                network_hosts: vec!["crates.io".into(), "*.crates.io".into()],
            },
            protected_host_paths: vec![data.clone()],
            ..Default::default()
        };
        let verdict = |wants| settings.evaluate_escalation(&request(wants));

        assert_eq!(
            verdict(vec![
                EscalationWant::WritablePath(cache.clone()),
                EscalationWant::NetworkHost("static.crates.io".into())
            ]),
            EscalationVerdict::Allowed
        );
        assert_eq!(
            verdict(vec![EscalationWant::WritablePath(other.clone())]),
            EscalationVerdict::ApprovalRequired
        );
        assert_eq!(
            verdict(vec![
                EscalationWant::WritablePath(cache.clone()),
                EscalationWant::NetworkHost("example.org".into())
            ]),
            EscalationVerdict::ApprovalRequired
        );
        let git = other.join(".git");
        std::fs::create_dir(&git).unwrap();
        for denied in [
            EscalationWant::WritablePath("/".into()),
            EscalationWant::WritablePath("/etc".into()),
            EscalationWant::WritablePath("/usr/lib".into()),
            EscalationWant::WritablePath("relative/dir".into()),
            EscalationWant::WritablePath(other.join("..").join("cache")),
            EscalationWant::WritablePath(other.join("missing")),
            EscalationWant::WritablePath(git),
            EscalationWant::WritablePath(data.clone()),
            EscalationWant::WritablePath(data.parent().unwrap().to_path_buf()),
            EscalationWant::NetworkHost("db.internal.example.com".into()),
            EscalationWant::NetworkHost("10.0.0.1".into()),
            EscalationWant::NetworkHost("*.example.org".into()),
            EscalationWant::NetworkHost("example.org:8080".into()),
        ] {
            assert!(
                matches!(verdict(vec![denied.clone()]), EscalationVerdict::Denied(_)),
                "{denied:?}"
            );
        }
        assert!(matches!(verdict(Vec::new()), EscalationVerdict::Denied(_)));
        assert!(matches!(
            settings.evaluate_escalation(&EscalationRequest {
                justification: "  ".into(),
                wants: vec![EscalationWant::WritablePath(cache.clone())],
            }),
            EscalationVerdict::Denied(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_cannot_stand_in_for_a_writable_path() {
        let cache = scratch("cache");
        let link = cache.parent().unwrap().join("link");
        std::os::unix::fs::symlink("/etc", &link).unwrap();
        let settings = ProcessSandboxSettings {
            escalation: EscalationPolicy {
                writable_roots: vec![cache.parent().unwrap().to_path_buf()],
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(matches!(
            settings.evaluate_escalation(&request(vec![EscalationWant::WritablePath(link)])),
            EscalationVerdict::Denied(_)
        ));
    }

    #[test]
    fn the_grant_identity_binds_command_arguments_and_request() {
        let base = request(vec![EscalationWant::NetworkHost("example.org".into())]);
        let identity = base.grant_resource("curl", &["https://example.org".into()]);
        assert_ne!(identity, base.grant_resource("curl", &[]));
        assert_ne!(
            identity,
            base.grant_resource("wget", &["https://example.org".into()])
        );
        let wider = request(vec![
            EscalationWant::NetworkHost("example.org".into()),
            EscalationWant::WritablePath("/srv".into()),
        ]);
        assert_ne!(
            identity,
            wider.grant_resource("curl", &["https://example.org".into()])
        );
    }
}
