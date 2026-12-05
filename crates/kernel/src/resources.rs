//! Resource Broker — mediates all agent access to host system resources.
//!
//! Routes resource requests to appropriate providers after permission validation.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::sync::CancellationToken;

use crate::permissions::{AccessDecision, ActionOutcome, PermissionSystem};
use crate::sandbox::{SandboxAction, SandboxManager};
use crate::vfs::workspace::{
    WorkspaceCapability, WorkspaceExecution, WorkspaceRequest, CONTEXT_PARAMETER,
};
use crate::{AgentId, IsolationLevel, ResourceError, SandboxId};

pub(crate) const MAX_RESOURCE_OPERATION_BYTES: usize = 128;
pub(crate) const MAX_RESOURCE_JSON_DEPTH: usize = 64;
pub(crate) const MAX_RESOURCE_JSON_NODES: usize = 65_536;
pub(crate) const MAX_RESOURCE_JSON_STRING_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_RESOURCE_JSON_TOTAL_STRING_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_RESOURCE_ERROR_BYTES: usize = 16 * 1024;

/// Resource types available to agents.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResourceType {
    Filesystem,
    Application,
    Browser,
    Peripheral,
    Network,
    /// The graphical desktop: application windows read and driven through
    /// the accessibility layer by the kernel's `desktop` subsystem.
    Desktop,
    /// Inter-agent communication (mailboxes) routed to `IpcManager`.
    Ipc,
    /// Agent-owned persistent facts and key/value data.
    Memory,
    /// Tools served by an external MCP server that the kernel's `mcp`
    /// subsystem runs in its own sandbox or reaches through its egress policy.
    Mcp,
}

/// A request from an agent to access a resource.
#[derive(Debug)]
pub struct ResourceRequest {
    pub agent_id: AgentId,
    pub resource_type: ResourceType,
    pub operation: String,
    pub parameters: serde_json::Value,
    pub sandbox_context: Option<SandboxId>,
    /// Single-use proof issued only after the syscall gate admitted this
    /// immutable agent request. A trusted broker may subsequently resolve a
    /// lexically-normalized path inside the agent's sandbox; the proof does not
    /// claim symlink-safe host-path identity. Production brokers reject `None`;
    /// external callers cannot construct or clone a valid proof.
    pub gate_admission: Option<GateAdmissionProof>,
}

/// Provider target encoded by a validated resource type/operation pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProviderTargetSpec {
    /// The provider consumes a caller-controlled string parameter.
    Argument(&'static str),
    /// The provider target is fixed or injected by the kernel.
    Constant(&'static str),
    /// The provider target is a per-tool constant starting with this prefix.
    /// The registry copies the binding's constant into the request's
    /// [`BOUND_TARGET_PARAMETER`]; the caller's arguments cannot set it.
    Bound(&'static str),
}

/// Request parameter carrying a [`ProviderTargetSpec::Bound`] target. The
/// caller's own arguments travel under `arguments`.
pub(crate) const BOUND_TARGET_PARAMETER: &str = "target";

/// Return the authoritative provider target for every supported operation.
/// Tool declaration validation and broker permission checks share this table.
pub(crate) fn provider_target_spec(
    resource_type: &ResourceType,
    operation: &str,
) -> Option<ProviderTargetSpec> {
    match (resource_type, operation) {
        (
            ResourceType::Filesystem,
            "read" | "read_bytes" | "write" | "write_bytes" | "create" | "create_dir" | "edit"
            | "delete" | "list" | "stat" | "grep" | "glob" | "patch",
        ) => Some(ProviderTargetSpec::Argument("path")),
        (ResourceType::Network, "get" | "post" | "put" | "delete" | "browse" | "fetch") => {
            Some(ProviderTargetSpec::Argument("url"))
        }
        (ResourceType::Network, "search") => Some(ProviderTargetSpec::Constant("web:search")),
        (ResourceType::Browser, "navigate") => Some(ProviderTargetSpec::Argument("url")),
        (ResourceType::Browser, operation)
            if crate::browser::BROWSER_OPERATIONS
                .iter()
                .any(|(name, _)| *name == operation) =>
        {
            // Element and page operations act on the agent's own open page;
            // which element is bound into the request by the kernel.
            Some(ProviderTargetSpec::Constant("browser:page"))
        }
        (ResourceType::Desktop, operation)
            if crate::desktop::DESKTOP_OPERATIONS
                .iter()
                .any(|(name, _)| *name == operation) =>
        {
            // Desktop operations act on the one seat; which application,
            // window and element is bound into the request by the kernel.
            Some(ProviderTargetSpec::Constant("desktop:seat"))
        }
        (ResourceType::Mcp, operation) if crate::mcp::MCP_OPERATIONS.contains(&operation) => {
            Some(ProviderTargetSpec::Bound(crate::mcp::MCP_TARGET_PREFIX))
        }
        (ResourceType::Application, "launch") => Some(ProviderTargetSpec::Argument("command")),
        (ResourceType::Application, "install" | "uninstall") => {
            Some(ProviderTargetSpec::Argument("package"))
        }
        (ResourceType::Application, "credential" | "credential_access" | "read_credential") => {
            Some(ProviderTargetSpec::Argument("credential"))
        }
        (ResourceType::Ipc, "send" | "delegate") => Some(ProviderTargetSpec::Argument("to")),
        (ResourceType::Ipc, "delegation_status" | "complete_delegation") => {
            Some(ProviderTargetSpec::Argument("task_id"))
        }
        (ResourceType::Ipc, "receive" | "stat") => Some(ProviderTargetSpec::Constant("ipc:self")),
        (ResourceType::Ipc, "discover") => Some(ProviderTargetSpec::Constant("ipc:namespace")),
        (ResourceType::Ipc, "ask_user") => Some(ProviderTargetSpec::Constant("ipc:user")),
        (ResourceType::Ipc, "ask_parent") => Some(ProviderTargetSpec::Constant("ipc:parent")),
        (ResourceType::Ipc, "spawn_agent") => Some(ProviderTargetSpec::Constant("ipc:subagent")),
        (ResourceType::Memory, "todo_read" | "todo_write") => {
            Some(ProviderTargetSpec::Constant("todo:self"))
        }
        (ResourceType::Memory, "store" | "query" | "stat" | "update" | "retract" | "list") => {
            Some(ProviderTargetSpec::Constant("memory:self"))
        }
        (ResourceType::Memory, "confirm") => Some(ProviderTargetSpec::Argument("id")),
        (ResourceType::Memory, "skill_load" | "skill_file" | "skill_propose") => {
            Some(ProviderTargetSpec::Constant("skill:store"))
        }
        (ResourceType::Memory, "kv_get" | "kv_put" | "kv_stat") => {
            Some(ProviderTargetSpec::Argument("key"))
        }
        (ResourceType::Memory, "kv_list" | "kv_dir_stat") => {
            Some(ProviderTargetSpec::Constant("kv:self"))
        }
        (ResourceType::Peripheral, "capture_image" | "record_audio" | "play_audio") => {
            Some(ProviderTargetSpec::Argument("device"))
        }
        (ResourceType::Peripheral, "print") => Some(ProviderTargetSpec::Argument("printer")),
        (ResourceType::Peripheral, "credential" | "credential_access" | "read_credential") => {
            Some(ProviderTargetSpec::Argument("credential"))
        }
        _ => None,
    }
}

pub(crate) fn provider_target(
    resource_type: &ResourceType,
    operation: &str,
    parameters: &serde_json::Value,
) -> Result<String, ResourceError> {
    match provider_target_spec(resource_type, operation) {
        Some(ProviderTargetSpec::Argument(argument)) => parameters
            .get(argument)
            .and_then(serde_json::Value::as_str)
            .filter(|target| !target.trim().is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                ResourceError::OperationFailed(format!(
                    "invalid or missing provider target '{argument}'"
                ))
            }),
        Some(ProviderTargetSpec::Constant(target)) => Ok(target.to_string()),
        Some(ProviderTargetSpec::Bound(prefix)) => parameters
            .get(BOUND_TARGET_PARAMETER)
            .and_then(serde_json::Value::as_str)
            .filter(|target| {
                target
                    .strip_prefix(prefix)
                    .is_some_and(|rest| !rest.trim().is_empty())
            })
            .map(str::to_string)
            .ok_or_else(|| {
                ResourceError::OperationFailed(format!(
                    "invalid or missing bound provider target '{BOUND_TARGET_PARAMETER}'"
                ))
            }),
        None => Err(ResourceError::UnsupportedOperation {
            resource: format!("{resource_type:?}"),
            operation: operation.to_string(),
        }),
    }
}

/// Return one lexical representation for a caller-supplied filesystem target.
///
/// This runs before MAC, approval-contract hashing, and gate-proof creation so
/// those decisions cannot authorize `allowed/../denied` while the provider
/// reaches a different path. Parent traversal is rejected instead of folded;
/// `.` and duplicate separators are collapsed. Both slash forms are converted
/// to `/` so MAC globs, approval identities, and provider parameters have the
/// same meaning on every supported host. Ambiguous UNC/device and drive-relative
/// forms are rejected instead of being interpreted differently by each OS.
/// This is deliberately not a symlink/no-follow isolation primitive — the
/// sandbox owns host resolution.
pub(crate) fn normalize_filesystem_target(target: &str) -> Result<String, ResourceError> {
    if target.trim().is_empty() || target.contains('\0') {
        return Err(ResourceError::OperationFailed(
            "invalid filesystem target".into(),
        ));
    }

    let portable = target.replace('\\', "/");
    if portable.starts_with("//") {
        return Err(ResourceError::OperationFailed(
            "UNC and device filesystem targets are not supported".into(),
        ));
    }
    let portable_bytes = portable.as_bytes();
    if portable_bytes.len() >= 2
        && portable_bytes[0].is_ascii_alphabetic()
        && portable_bytes[1] == b':'
        && portable_bytes.get(2) != Some(&b'/')
    {
        return Err(ResourceError::OperationFailed(
            "drive-relative filesystem targets are not supported".into(),
        ));
    }
    let rooted = portable.starts_with('/');
    let mut segments = Vec::new();
    for segment in portable.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                return Err(ResourceError::OperationFailed(
                    "filesystem parent traversal is not allowed".into(),
                ));
            }
            segment => segments.push(segment),
        }
    }

    let body = segments.join("/");
    match (rooted, body.is_empty()) {
        (true, true) => Ok("/".into()),
        (true, false) => Ok(format!("/{body}")),
        (false, true) => Ok(".".into()),
        (false, false) => Ok(body),
    }
}

pub(crate) fn opaque_identity(value: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, value);
    let mut identity = String::with_capacity(7 + digest.as_ref().len() * 2);
    identity.push_str("sha256:");
    use std::fmt::Write as _;
    for byte in digest.as_ref() {
        write!(&mut identity, "{byte:02x}").expect("writing a digest into a String cannot fail");
    }
    identity
}

pub(crate) fn request_identity(
    agent_id: AgentId,
    resource_type: &ResourceType,
    operation: &str,
    parameters: &serde_json::Value,
) -> Result<String, String> {
    validate_resource_request(operation, parameters).map_err(|error| error.to_string())?;
    let serialized = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "agent_id": agent_id,
        "resource_type": resource_type,
        "operation": operation,
        "parameters": parameters,
    }))
    .map_err(|error| format!("provider request serialization failed: {error}"))?;
    Ok(opaque_identity(&serialized))
}

pub(crate) fn peripheral_activity_identity(
    tool_name: &str,
    approval_contract_digest: &str,
    request_identity: &str,
) -> String {
    let serialized = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "tool_name": tool_name,
        "approval_contract_digest": approval_contract_digest,
        "request_identity": request_identity,
    }))
    .expect("peripheral activity identity contains only serializable strings");
    opaque_identity(&serialized)
}

fn validate_resource_request(
    operation: &str,
    parameters: &serde_json::Value,
) -> Result<(), ResourceError> {
    if operation.len() > MAX_RESOURCE_OPERATION_BYTES || operation.contains('\0') {
        return Err(ResourceError::OperationFailed(format!(
            "resource operation exceeds {MAX_RESOURCE_OPERATION_BYTES} bytes or contains NUL"
        )));
    }
    validate_resource_json(parameters, "resource request parameters")
}

fn validate_resource_json(value: &serde_json::Value, surface: &str) -> Result<(), ResourceError> {
    let mut stack = vec![(value, 0_usize)];
    let mut nodes = 0_usize;
    let mut string_bytes = 0_usize;
    while let Some((value, depth)) = stack.pop() {
        if depth > MAX_RESOURCE_JSON_DEPTH {
            return Err(ResourceError::OperationFailed(format!(
                "{surface} exceed the maximum JSON depth of {MAX_RESOURCE_JSON_DEPTH}"
            )));
        }
        nodes = nodes.saturating_add(1);
        if nodes > MAX_RESOURCE_JSON_NODES {
            return Err(ResourceError::OperationFailed(format!(
                "{surface} exceed the maximum JSON node count of {MAX_RESOURCE_JSON_NODES}"
            )));
        }
        match value {
            serde_json::Value::String(value) => {
                if value.len() > MAX_RESOURCE_JSON_STRING_BYTES {
                    return Err(ResourceError::OperationFailed(format!(
                        "{surface} contain a string larger than {MAX_RESOURCE_JSON_STRING_BYTES} bytes"
                    )));
                }
                string_bytes = string_bytes.saturating_add(value.len());
            }
            serde_json::Value::Array(values) => {
                stack.extend(values.iter().map(|value| (value, depth + 1)));
            }
            serde_json::Value::Object(values) => {
                for (key, value) in values {
                    if key.len() > MAX_RESOURCE_JSON_STRING_BYTES {
                        return Err(ResourceError::OperationFailed(format!(
                            "{surface} contain a key larger than {MAX_RESOURCE_JSON_STRING_BYTES} bytes"
                        )));
                    }
                    string_bytes = string_bytes.saturating_add(key.len());
                    stack.push((value, depth + 1));
                }
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            }
        }
        if string_bytes > MAX_RESOURCE_JSON_TOTAL_STRING_BYTES {
            return Err(ResourceError::OperationFailed(format!(
                "{surface} exceed {MAX_RESOURCE_JSON_TOTAL_STRING_BYTES} total string bytes"
            )));
        }
    }
    Ok(())
}

fn bounded_resource_error(error: &ResourceError) -> String {
    let diagnostic = error.to_string();
    if diagnostic.len() <= MAX_RESOURCE_ERROR_BYTES {
        diagnostic
    } else {
        "resource provider returned an oversized error diagnostic".into()
    }
}

/// Non-cloneable, request-bound evidence of a successful syscall-gate verdict.
#[derive(Debug)]
pub struct GateAdmissionProof {
    agent_id: AgentId,
    request_identity: String,
    approval_satisfied: bool,
    peripheral_activity: Option<PeripheralActivityLease>,
}

struct VerifiedGateAdmission {
    approval_satisfied: bool,
    peripheral_activity: Option<PeripheralActivityLease>,
}

impl GateAdmissionProof {
    pub(crate) fn new(
        agent_id: AgentId,
        request_identity: String,
        approval_satisfied: bool,
        peripheral_activity: Option<PeripheralActivityLease>,
    ) -> Self {
        Self {
            agent_id,
            request_identity,
            approval_satisfied,
            peripheral_activity,
        }
    }

    fn verify(self, request: &ResourceRequest) -> Result<VerifiedGateAdmission, ResourceError> {
        let actual = request_identity(
            request.agent_id,
            &request.resource_type,
            &request.operation,
            &request.parameters,
        )
        .map_err(ResourceError::OperationFailed)?;
        if self.agent_id != request.agent_id || self.request_identity != actual {
            return Err(ResourceError::OperationFailed(
                "gate admission proof does not match immutable agent request".into(),
            ));
        }
        Ok(VerifiedGateAdmission {
            approval_satisfied: self.approval_satisfied,
            peripheral_activity: self.peripheral_activity,
        })
    }
}

pub(crate) type PeripheralActivityMap = DashMap<(AgentId, String, uuid::Uuid), CancellationToken>;

#[derive(Debug)]
pub(crate) struct PeripheralActivityLease {
    activity: Arc<PeripheralActivityMap>,
    key: (AgentId, String, uuid::Uuid),
    cancellation: CancellationToken,
}

impl PeripheralActivityLease {
    pub(crate) fn new(
        activity: Arc<PeripheralActivityMap>,
        agent_id: AgentId,
        activity_identity: String,
    ) -> Self {
        let cancellation = CancellationToken::new();
        let key = (agent_id, activity_identity, uuid::Uuid::new_v4());
        activity.insert(key.clone(), cancellation.clone());
        Self {
            activity,
            key,
            cancellation,
        }
    }

    fn cancellation(&self) -> CancellationToken {
        self.cancellation.clone()
    }
}

impl Drop for PeripheralActivityLease {
    fn drop(&mut self) {
        self.activity.remove(&self.key);
    }
}

/// Response from a resource operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceResponse {
    pub success: bool,
    pub data: serde_json::Value,
    pub error: Option<String>,
}

/// Describes a capability provided by a resource provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceCapability {
    pub resource_type: ResourceType,
    pub operations: Vec<String>,
    pub description: String,
}

/// A pluggable resource provider.
///
/// Provider futures are a kernel security boundary. Implementations must not
/// detach side effects from the returned future, and dropping the future must
/// stop or synchronously own cleanup for any operation that can mutate external
/// state. The broker supplies cancellation through `execute_controlled`, waits
/// for a bounded drain, and then aborts a non-cooperative future. Providers that
/// need asynchronous cleanup should override `execute_controlled`, observe the
/// token, and return only after that cleanup is complete.
#[async_trait::async_trait]
pub trait ResourceProvider: Send + Sync {
    fn resource_type(&self) -> ResourceType;
    fn supported_operations(&self) -> Vec<String>;
    async fn execute(
        &self,
        operation: &str,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, ResourceError>;

    async fn execute_controlled(
        &self,
        operation: &str,
        params: &serde_json::Value,
        cancellation: &CancellationToken,
    ) -> Result<serde_json::Value, ResourceError> {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => {
                Err(ResourceError::OperationFailed(
                    "resource provider execution cancelled".into(),
                ))
            }
            result = self.execute(operation, params) => result,
        }
    }
}

/// The Resource Broker trait.
#[async_trait::async_trait]
pub trait ResourceBroker: Send + Sync {
    async fn execute(&self, request: ResourceRequest) -> Result<ResourceResponse, ResourceError>;
    fn list_capabilities(&self) -> Vec<ResourceCapability>;
    fn register_provider(&self, provider: Box<dyn ResourceProvider>) -> Result<(), ResourceError>;
}

/// Concrete resource broker implementation with permission validation.
pub struct ResourceBrokerImpl {
    providers: DashMap<ResourceType, Arc<dyn ResourceProvider>>,
    permission_system: Arc<dyn PermissionSystem>,
    sandbox_manager: Option<Arc<dyn SandboxManager>>,
    admission: DashMap<ResourceType, Arc<tokio::sync::Semaphore>>,
    waiting: AtomicUsize,
    max_waiters: usize,
    require_gate_admission: bool,
    /// Per-path policy for composite filesystem tools (`grep`, `glob`,
    /// `apply_patch`). The kernel installs the syscall gate's MAC engine.
    path_policy: std::sync::OnceLock<Arc<dyn crate::vfs::fileops::PathPolicy>>,
    /// Operator configuration for `web_search` / `web_fetch`.
    web: Arc<crate::web::WebToolsConfig>,
    /// File checkpoint store. When installed, the prior state of every
    /// workspace path a changing operation touches is recorded before it runs.
    checkpoints: std::sync::OnceLock<Arc<crate::file_checkpoints::CheckpointStore>>,
    /// Set once the kernel has registered its own confined browser provider.
    /// Until then a browser request from a non-trusted sandbox fails closed.
    confined_browser: std::sync::atomic::AtomicBool,
}

/// Longest a `run_command` may run; also the default. The container backend
/// enforces the same ceiling itself.
pub const MAX_PROCESS_TIMEOUT_SECS: u64 = 30;
/// Largest stdout or stderr text returned from one command.
pub const MAX_PROCESS_OUTPUT_BYTES: usize = 256 * 1024;

/// Split the broker-level `timeout_secs` option from the parameters the
/// process backend accepts. The timeout is clamped to
/// `1..=MAX_PROCESS_TIMEOUT_SECS`.
fn process_request(
    parameters: &serde_json::Value,
) -> Result<(serde_json::Value, std::time::Duration), ResourceError> {
    let mut parameters = parameters.clone();
    let timeout = match parameters
        .as_object_mut()
        .and_then(|object| object.remove("timeout_secs"))
    {
        None | Some(serde_json::Value::Null) => MAX_PROCESS_TIMEOUT_SECS,
        Some(value) => value
            .as_u64()
            .ok_or_else(|| {
                ResourceError::OperationFailed("'timeout_secs' must be a positive integer".into())
            })?
            .clamp(1, MAX_PROCESS_TIMEOUT_SECS),
    };
    Ok((parameters, std::time::Duration::from_secs(timeout)))
}

/// Normalize a process backend result to the stable `run_command` shape:
/// `{exit_code, stdout, stderr, truncated, duration_ms}`.
fn process_result(data: serde_json::Value, elapsed: std::time::Duration) -> serde_json::Value {
    let mut truncated = false;
    let mut stream = |name: &str| {
        let text = data
            .get(name)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if text.len() <= MAX_PROCESS_OUTPUT_BYTES {
            return text.to_string();
        }
        truncated = true;
        let mut cut = MAX_PROCESS_OUTPUT_BYTES;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text[..cut].to_string()
    };
    let stdout = stream("stdout");
    let stderr = stream("stderr");
    let mut result = serde_json::json!({
        "exit_code": data.get("exit_code").cloned().unwrap_or(serde_json::Value::Null),
        "stdout": stdout,
        "stderr": stderr,
        "truncated": truncated,
        "duration_ms": u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
    });
    // The process backend reports which confinement ran the command; keep it
    // so callers and receipts can see it.
    if let Some(sandbox) = data.get("sandbox") {
        result["sandbox"] = sandbox.clone();
    }
    result
}

const PROVIDER_EXECUTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const PROVIDER_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

type ProviderJoinResult = Result<Result<serde_json::Value, ResourceError>, tokio::task::JoinError>;

/// Owns the isolated provider task until it has completed or a bounded drain
/// reaper has taken responsibility for it. This makes cancellation of the
/// broker future cancellation of the provider operation as well; Tokio's
/// default detached-on-`JoinHandle`-drop behavior is never used here.
struct ProviderTaskGuard {
    cancellation: CancellationToken,
    handle: Option<tokio::task::JoinHandle<Result<serde_json::Value, ResourceError>>>,
}

impl ProviderTaskGuard {
    fn new(
        provider: Arc<dyn ResourceProvider>,
        operation: String,
        parameters: serde_json::Value,
        permit: OwnedSemaphorePermit,
        cancellation: CancellationToken,
    ) -> Self {
        let provider_cancellation = cancellation.clone();
        let handle = tokio::spawn(async move {
            let _permit = permit;
            provider
                .execute_controlled(&operation, &parameters, &provider_cancellation)
                .await
        });
        Self {
            cancellation,
            handle: Some(handle),
        }
    }

    async fn join(&mut self) -> ProviderJoinResult {
        self.handle
            .as_mut()
            .expect("provider task handle is present until guard drop")
            .await
    }

    async fn cancel_and_drain(&mut self) {
        self.cancellation.cancel();
        let drained = tokio::time::timeout(PROVIDER_DRAIN_TIMEOUT, self.join()).await;
        if drained.is_err() {
            if let Some(handle) = self.handle.as_mut() {
                handle.abort();
                let _ = handle.await;
            }
        }
        self.handle.take();
    }
}

impl Drop for ProviderTaskGuard {
    fn drop(&mut self) {
        let Some(mut handle) = self.handle.take() else {
            return;
        };
        self.cancellation.cancel();
        if handle.is_finished() {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                if tokio::time::timeout(PROVIDER_DRAIN_TIMEOUT, &mut handle)
                    .await
                    .is_err()
                {
                    handle.abort();
                    let _ = handle.await;
                }
            });
        } else {
            handle.abort();
        }
    }
}

fn provider_join_result(result: ProviderJoinResult) -> Result<serde_json::Value, ResourceError> {
    match result {
        Ok(result) => result,
        Err(error) if error.is_panic() => Err(ResourceError::OperationFailed(
            "resource provider panicked; operation was isolated".into(),
        )),
        Err(_) => Err(ResourceError::OperationFailed(
            "resource provider task was cancelled".into(),
        )),
    }
}

/// What a composite filesystem operation needs beyond the sandbox handle.
struct CompositeFilesystem {
    agent: AgentId,
    /// The path argument exactly as the gate authorized it, before the
    /// sandbox resolved it to a host path. Sub-paths are reported and
    /// policy-checked in this form.
    authorized_path: String,
    policy: Option<Arc<dyn crate::vfs::fileops::PathPolicy>>,
}

/// Owns a capability-filesystem blocking task. The admission permit moves into
/// the worker, so cancelling the broker future cannot make capacity available
/// while host I/O is still running. Cancellation is cooperative because Rust
/// cannot safely kill a blocking thread; after a bounded foreground drain, a
/// reaper keeps ownership of the join handle while the worker stops at a
/// filesystem checkpoint.
struct FilesystemTaskGuard {
    cancellation: CancellationToken,
    handle: Option<tokio::task::JoinHandle<Result<WorkspaceExecution, ResourceError>>>,
}

impl FilesystemTaskGuard {
    fn new(
        manager: Arc<dyn SandboxManager>,
        sandbox_id: SandboxId,
        operation: String,
        parameters: serde_json::Value,
        permit: OwnedSemaphorePermit,
        context: Option<WorkspaceRequest>,
        composite: Option<CompositeFilesystem>,
    ) -> Self {
        let cancellation = CancellationToken::new();
        let worker_cancellation = cancellation.clone();
        let handle = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if let Some(composite) = composite {
                // Multi-file operations are composed from the sandbox's
                // single-file primitives; see `vfs::fileops`.
                let fs = crate::vfs::fileops::SandboxFs::new(
                    manager.as_ref(),
                    sandbox_id,
                    composite.agent,
                    composite.policy.as_deref(),
                    &worker_cancellation,
                );
                return crate::vfs::fileops::execute(
                    &fs,
                    &operation,
                    &composite.authorized_path,
                    &parameters,
                )
                .map(|data| WorkspaceExecution { data, opened: None })
                .map_err(ResourceError::OperationFailed);
            }
            manager
                .execute_filesystem_scoped(
                    sandbox_id,
                    &operation,
                    &parameters,
                    context.as_ref(),
                    &worker_cancellation,
                )
                .map_err(|error| ResourceError::OperationFailed(error.to_string()))
        });
        Self {
            cancellation,
            handle: Some(handle),
        }
    }

    async fn join(
        &mut self,
    ) -> Result<Result<WorkspaceExecution, ResourceError>, tokio::task::JoinError> {
        self.handle
            .as_mut()
            .expect("filesystem task handle is present until guard drop")
            .await
    }

    fn reap(&mut self) {
        let Some(handle) = self.handle.take() else {
            return;
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = handle.await;
            });
        }
        // Without a runtime, dropping a blocking JoinHandle detaches the
        // worker. The worker still owns the permit until its real completion.
    }

    async fn cancel_and_drain(&mut self) {
        self.cancellation.cancel();
        if tokio::time::timeout(PROVIDER_DRAIN_TIMEOUT, self.join())
            .await
            .is_ok()
        {
            self.handle.take();
        } else {
            self.reap();
        }
    }
}

impl Drop for FilesystemTaskGuard {
    fn drop(&mut self) {
        self.cancellation.cancel();
        self.reap();
    }
}

fn filesystem_join_result(
    result: Result<Result<WorkspaceExecution, ResourceError>, tokio::task::JoinError>,
) -> Result<WorkspaceExecution, ResourceError> {
    match result {
        Ok(result) => result,
        Err(error) if error.is_panic() => Err(ResourceError::OperationFailed(
            "sandbox filesystem task panicked; operation was isolated".into(),
        )),
        Err(_) => Err(ResourceError::OperationFailed(
            "sandbox filesystem task was cancelled".into(),
        )),
    }
}

impl ResourceBrokerImpl {
    pub fn new(
        permission_system: Arc<dyn PermissionSystem>,
        sandbox_manager: Arc<dyn SandboxManager>,
    ) -> Self {
        Self::build(permission_system, Some(sandbox_manager), true)
    }

    fn build(
        permission_system: Arc<dyn PermissionSystem>,
        sandbox_manager: Option<Arc<dyn SandboxManager>>,
        require_gate_admission: bool,
    ) -> Self {
        let admission = DashMap::new();
        for (resource, permits) in [
            (ResourceType::Filesystem, 64),
            (ResourceType::Application, 8),
            (ResourceType::Browser, 16),
            (ResourceType::Desktop, 4),
            (ResourceType::Mcp, 16),
            (ResourceType::Peripheral, 8),
            (ResourceType::Network, 64),
            (ResourceType::Ipc, 256),
            (ResourceType::Memory, 32),
        ] {
            admission.insert(resource, Arc::new(tokio::sync::Semaphore::new(permits)));
        }
        Self {
            providers: DashMap::new(),
            permission_system,
            sandbox_manager,
            admission,
            waiting: AtomicUsize::new(0),
            max_waiters: 1024,
            require_gate_admission,
            path_policy: std::sync::OnceLock::new(),
            web: Arc::new(crate::web::WebToolsConfig::default()),
            checkpoints: std::sync::OnceLock::new(),
            confined_browser: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Install the file checkpoint store. Only the first installation takes
    /// effect.
    pub(crate) fn set_checkpoint_store(
        &self,
        store: Arc<crate::file_checkpoints::CheckpointStore>,
    ) {
        let _ = self.checkpoints.set(store);
    }

    /// Declare that the registered browser provider confines itself (private
    /// profile, egress proxy applying the browser domain policy), so browser
    /// requests from non-trusted sandboxes may reach it. The kernel calls
    /// this for its own provider only.
    pub(crate) fn mark_browser_confined(&self) {
        self.confined_browser.store(true, Ordering::Release);
    }

    /// Install the per-path policy consulted by composite filesystem tools.
    /// Only the first installation takes effect.
    pub(crate) fn set_path_policy(&self, policy: Arc<dyn crate::vfs::fileops::PathPolicy>) {
        let _ = self.path_policy.set(policy);
    }

    /// Operator configuration for the web tools served by this broker.
    pub fn web_config(&self) -> &Arc<crate::web::WebToolsConfig> {
        &self.web
    }

    #[cfg(test)]
    pub fn new_unconfined(permission_system: Arc<dyn PermissionSystem>) -> Self {
        Self::build(permission_system, None, false)
    }

    fn sandbox_action(request: &ResourceRequest) -> Result<SandboxAction, ResourceError> {
        let target = provider_target(
            &request.resource_type,
            &request.operation,
            &request.parameters,
        )?;
        match request.resource_type {
            ResourceType::Filesystem => Ok(SandboxAction::FileAccess(target.into())),
            ResourceType::Network => Ok(SandboxAction::NetworkAccess(target)),
            ResourceType::Browser => Ok(SandboxAction::BrowserAccess(target)),
            // Never reached: desktop requests are confined by the desktop
            // subsystem (see `enforce_sandbox`), not by a sandbox action.
            ResourceType::Desktop => Ok(SandboxAction::PeripheralAccess(target)),
            ResourceType::Application => Ok(SandboxAction::ProcessExec(target)),
            ResourceType::Peripheral => Ok(SandboxAction::PeripheralAccess(target)),
            ResourceType::Ipc => Ok(SandboxAction::Ipc),
            ResourceType::Memory => Ok(SandboxAction::AgentData),
            // Never reached: MCP requests are confined by the MCP subsystem
            // (see `enforce_sandbox`), not by a sandbox action.
            ResourceType::Mcp => Ok(SandboxAction::ProcessExec(target)),
        }
    }

    fn enforce_sandbox(
        &self,
        request: &mut ResourceRequest,
        approval_satisfied: bool,
    ) -> Result<Option<(SandboxId, IsolationLevel)>, ResourceError> {
        let Some(manager) = &self.sandbox_manager else {
            return Ok(None);
        };
        let actual = manager
            .get_sandbox_for_agent(request.agent_id)
            .ok_or_else(|| ResourceError::OperationFailed("Sandbox denied".into()))?;
        if request
            .sandbox_context
            .is_some_and(|supplied| supplied != actual)
        {
            return Err(ResourceError::OperationFailed("Sandbox denied".into()));
        }
        if request.resource_type == ResourceType::Filesystem {
            let supplied_path = request
                .parameters
                .get("path")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    ResourceError::OperationFailed(
                        "sandbox classification requires string parameter 'path'".into(),
                    )
                })?;
            let resolved = manager
                .resolve_file_path(actual, std::path::Path::new(supplied_path))
                .map_err(|_| ResourceError::OperationFailed("Sandbox denied".into()))?;
            let resolved = resolved.to_str().ok_or_else(|| {
                ResourceError::OperationFailed("sandbox path is not valid UTF-8".into())
            })?;
            let parameters = request.parameters.as_object_mut().ok_or_else(|| {
                ResourceError::OperationFailed("filesystem parameters must be an object".into())
            })?;
            parameters.insert(
                "path".into(),
                serde_json::Value::String(resolved.to_string()),
            );
            let isolation = manager
                .isolation_level(actual)
                .map_err(|_| ResourceError::OperationFailed("Sandbox denied".into()))?;
            Ok(Some((actual, isolation)))
        } else if request.resource_type == ResourceType::Mcp {
            // An MCP server never runs in the agent's sandbox. It is confined
            // by the MCP subsystem: its own bubblewrap sandbox with a private
            // state directory and the server's egress allow-list (stdio), or
            // the server's egress allow-list (HTTP), behind the gate's
            // capability, MAC and approval stages.
            let isolation = manager
                .isolation_level(actual)
                .map_err(|_| ResourceError::OperationFailed("Sandbox denied".into()))?;
            Ok(Some((actual, isolation)))
        } else if request.resource_type == ResourceType::Desktop {
            // Desktop control is by definition outside the agent's sandbox.
            // It is confined by the desktop subsystem: the application
            // allow-list, the action classifier, the seat and the helper
            // process, all behind the gate's `desktop` MAC action.
            let isolation = manager
                .isolation_level(actual)
                .map_err(|_| ResourceError::OperationFailed("Sandbox denied".into()))?;
            Ok(Some((actual, isolation)))
        } else if request.resource_type == ResourceType::Browser {
            // The browser is confined by the browser subsystem itself: a
            // private profile outside the workspace tree and an egress proxy
            // that applies the browser domain policy to all of its traffic.
            // The sandbox's own URL allowlist (ports 80/443, per-request
            // pinning) is for the kernel's HTTP client and does not apply.
            let isolation = manager
                .isolation_level(actual)
                .map_err(|_| ResourceError::OperationFailed("Sandbox denied".into()))?;
            Ok(Some((actual, isolation)))
        } else {
            let action = if request.resource_type == ResourceType::Network
                && request.operation == "search"
            {
                // `web_search` names no URL; the destination the sandbox must
                // admit is the operator-configured search endpoint.
                use crate::web::SearchBackend as _;
                let (query, max_results) = crate::web::search_request(&request.parameters)
                    .map_err(ResourceError::OperationFailed)?;
                let url = self
                    .web
                    .search_backend()
                    .and_then(|backend| backend.request_url(&query, max_results))
                    .map_err(ResourceError::OperationFailed)?;
                SandboxAction::NetworkAccess(url)
            } else {
                Self::sandbox_action(request)?
            };
            if request.resource_type == ResourceType::Peripheral {
                manager
                    .intercept_action_with_operator_grant(actual, &action, approval_satisfied)
                    .map_err(|_| ResourceError::OperationFailed("Sandbox denied".into()))?;
            } else {
                manager
                    .intercept_action(actual, &action)
                    .map_err(|_| ResourceError::OperationFailed("Sandbox denied".into()))?;
            }
            let isolation = manager
                .isolation_level(actual)
                .map_err(|_| ResourceError::OperationFailed("Sandbox denied".into()))?;
            Ok(Some((actual, isolation)))
        }
    }
}

pub(crate) struct WorkspaceBrokerResponse {
    pub response: ResourceResponse,
    pub opened: Option<WorkspaceCapability>,
}

impl ResourceBrokerImpl {
    pub(crate) async fn execute_workspace(
        &self,
        request: ResourceRequest,
        context: WorkspaceRequest,
    ) -> Result<WorkspaceBrokerResponse, ResourceError> {
        self.execute_inner(request, Some(context)).await
    }
    async fn execute_inner(
        &self,
        mut request: ResourceRequest,
        workspace_context: Option<WorkspaceRequest>,
    ) -> Result<WorkspaceBrokerResponse, ResourceError> {
        validate_resource_request(&request.operation, &request.parameters)?;
        let witness = request.parameters.get(CONTEXT_PARAMETER);
        match (&workspace_context, witness) {
            (None, None) => {}
            (Some(context), Some(witness))
                if request.resource_type == ResourceType::Filesystem
                    && context.owner() == request.agent_id
                    && context.witness() == *witness
                    && request
                        .parameters
                        .get("path")
                        .and_then(serde_json::Value::as_str)
                        == Some(context.path()) => {}
            _ => {
                return Err(ResourceError::OperationFailed(
                    "workspace context witness denied".into(),
                ))
            }
        }
        if let Some(context) = &workspace_context {
            if self.sandbox_manager.is_none()
                || request
                    .sandbox_context
                    .is_some_and(|id| id != context.sandbox())
            {
                return Err(ResourceError::OperationFailed(
                    "workspace sandbox identity denied".into(),
                ));
            }
            request.sandbox_context = Some(context.sandbox());
        }
        let mut opened_scope = None;
        let gate_admission = match request.gate_admission.take() {
            Some(proof) => Some(proof.verify(&request)?),
            None if !self.require_gate_admission => None,
            None => {
                return Err(ResourceError::OperationFailed(
                    "syscall gate admission proof required".into(),
                ));
            }
        };
        let admission_approved = gate_admission
            .as_ref()
            .is_some_and(|admission| admission.approval_satisfied);
        let target = provider_target(
            &request.resource_type,
            &request.operation,
            &request.parameters,
        )?;

        // Validate permissions before execution
        let decision = self.permission_system.check_access(
            request.agent_id,
            &request.resource_type,
            &request.operation,
            Some(&target),
        );

        match decision {
            AccessDecision::Denied => {
                self.permission_system.log_action(
                    request.agent_id,
                    &request.operation,
                    &format!("{:?}", request.resource_type),
                    AccessDecision::Denied,
                    ActionOutcome::Failure,
                );
                return Err(ResourceError::OperationFailed(
                    "Permission denied".to_string(),
                ));
            }
            AccessDecision::RequiresApproval => {
                if !admission_approved {
                    self.permission_system.log_action(
                        request.agent_id,
                        &request.operation,
                        &format!("{:?}", request.resource_type),
                        AccessDecision::RequiresApproval,
                        ActionOutcome::Pending,
                    );
                    return Err(ResourceError::OperationFailed(
                        "Requires user approval".to_string(),
                    ));
                }
            }
            AccessDecision::Allowed => {}
        }

        let sandbox = match self.enforce_sandbox(&mut request, admission_approved) {
            Ok(sandbox) => sandbox,
            Err(error) => {
                self.permission_system.log_action(
                    request.agent_id,
                    &request.operation,
                    &format!("{:?}", request.resource_type),
                    AccessDecision::Denied,
                    ActionOutcome::Failure,
                );
                return Err(error);
            }
        };
        if matches!(
            sandbox,
            Some((_, ref isolation))
                if request.resource_type == ResourceType::Browser
                    && *isolation != IsolationLevel::Trusted
                    && !self.confined_browser.load(Ordering::Acquire)
        ) {
            self.permission_system.log_action(
                request.agent_id,
                &request.operation,
                &format!("{:?}", request.resource_type),
                AccessDecision::Denied,
                ActionOutcome::Failure,
            );
            return Err(ResourceError::OperationFailed(
                "isolated browser backend unavailable".into(),
            ));
        }

        // Dispatch to provider
        let provider = self
            .providers
            .get(&request.resource_type)
            .map(|entry| Arc::clone(entry.value()))
            .ok_or_else(|| {
                ResourceError::ProviderNotFound(format!("{:?}", request.resource_type))
            })?;
        let supported_operations = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            provider.supported_operations()
        }))
        .map_err(|_| {
            ResourceError::OperationFailed(
                "resource provider panicked while reporting operations".into(),
            )
        })?;
        if !supported_operations
            .iter()
            .any(|operation| operation == &request.operation)
        {
            return Err(ResourceError::UnsupportedOperation {
                resource: format!("{:?}", request.resource_type),
                operation: request.operation.clone(),
            });
        }

        let registered = self
            .waiting
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |waiting| {
                (waiting < self.max_waiters).then_some(waiting + 1)
            })
            .is_ok();
        if !registered {
            return Err(ResourceError::OperationFailed(format!(
                "resource admission queue is full (capacity {}); retry with backoff",
                self.max_waiters
            )));
        }
        let waiting = ResourceWaitGuard(&self.waiting);
        let semaphore = self
            .admission
            .get(&request.resource_type)
            .map(|entry| Arc::clone(entry.value()))
            .ok_or_else(|| ResourceError::ProviderNotFound("resource admission class".into()))?;
        let permit = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            semaphore.acquire_owned(),
        )
        .await
        .map_err(|_| {
            ResourceError::OperationFailed(
                "resource admission timed out after 30s; retry with backoff".into(),
            )
        })?
        .map_err(|_| ResourceError::OperationFailed("resource admission closed".into()))?;
        drop(waiting);

        // Capability filesystem work is synchronous host I/O. Its blocking
        // worker owns both cooperative cancellation and the admission permit;
        // dropping this broker future cannot detach capacity ownership.
        let mut permit = Some(permit);
        let capability_filesystem = match sandbox {
            Some((sandbox_id, _)) if request.resource_type == ResourceType::Filesystem => {
                Some(sandbox_id)
            }
            _ => None,
        };
        let capability_network = match sandbox {
            Some((sandbox_id, ref isolation))
                if request.resource_type == ResourceType::Network
                    && *isolation != IsolationLevel::Trusted =>
            {
                Some(sandbox_id)
            }
            _ => None,
        };
        let isolated_process = match sandbox {
            Some((sandbox_id, IsolationLevel::Container | IsolationLevel::Process))
                if request.resource_type == ResourceType::Application =>
            {
                Some(sandbox_id)
            }
            _ => None,
        };
        // Checkpoint hook: record what this operation is about to change.
        // File tools name their paths; a sandboxed command is bracketed by
        // workspace manifests instead.
        let checkpoint = match (self.checkpoints.get(), self.sandbox_manager.as_ref()) {
            (Some(store), Some(manager)) => {
                if let Some(sandbox_id) = capability_filesystem {
                    store
                        .before_filesystem(
                            Arc::clone(manager),
                            sandbox_id,
                            &request.operation,
                            &target,
                            &request.parameters,
                        )
                        .await
                        .map(|pending| (pending, crate::file_checkpoints::StepKind::FileTool))
                } else if let Some(sandbox_id) = isolated_process {
                    store
                        .before_process(Arc::clone(manager), sandbox_id)
                        .await
                        .map(|pending| (pending, crate::file_checkpoints::StepKind::Command))
                } else {
                    None
                }
            }
            _ => None,
        };
        let result = if let Some(sandbox_id) = capability_filesystem {
            let manager = Arc::clone(
                self.sandbox_manager
                    .as_ref()
                    .expect("sandbox identity came from a sandbox manager"),
            );
            let mut task = FilesystemTaskGuard::new(
                manager,
                sandbox_id,
                request.operation.clone(),
                request.parameters.clone(),
                permit
                    .take()
                    .expect("filesystem worker owns its admission permit"),
                workspace_context.clone(),
                (workspace_context.is_none()
                    && crate::vfs::fileops::is_composite(&request.operation, &request.parameters))
                .then(|| CompositeFilesystem {
                    agent: request.agent_id,
                    authorized_path: target.clone(),
                    policy: self.path_policy.get().cloned(),
                }),
            );
            match tokio::time::timeout(PROVIDER_EXECUTION_TIMEOUT, task.join()).await {
                Ok(result) => {
                    task.handle.take();
                    filesystem_join_result(result).map(|result| {
                        opened_scope = result.opened;
                        result.data
                    })
                }
                Err(_) => {
                    task.cancel_and_drain().await;
                    Err(ResourceError::Timeout)
                }
            }
        } else if request.resource_type == ResourceType::Network
            && matches!(request.operation.as_str(), "fetch" | "search")
        {
            // Web tools are composed from policy-checked single GETs; every
            // hop is admitted by the sandbox before it is requested.
            let transport = crate::web::SandboxTransport {
                manager: self.sandbox_manager.clone(),
                sandbox: sandbox.clone(),
            };
            let web = Arc::clone(&self.web);
            let work = async {
                if request.operation == "search" {
                    let backend = web.search_backend()?;
                    crate::web::search(&backend, &transport, &request.parameters).await
                } else {
                    crate::web::fetch(&transport, &request.parameters).await
                }
            };
            tokio::time::timeout(PROVIDER_EXECUTION_TIMEOUT, work)
                .await
                .unwrap_or_else(|_| Err("web request timed out".into()))
                .map_err(ResourceError::OperationFailed)
        } else if let Some(sandbox_id) = capability_network {
            let manager = Arc::clone(
                self.sandbox_manager
                    .as_ref()
                    .expect("sandbox identity came from a sandbox manager"),
            );
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                manager.execute_network(sandbox_id, &request.operation, &request.parameters),
            )
            .await
            .unwrap_or(Err(crate::SandboxError::BoundaryViolation(
                "network request timed out".into(),
            )))
            .map_err(|error| ResourceError::OperationFailed(error.to_string()))
        } else if let Some(sandbox_id) = isolated_process {
            let manager = Arc::clone(
                self.sandbox_manager
                    .as_ref()
                    .expect("sandbox identity came from a sandbox manager"),
            );
            let (parameters, timeout) = process_request(&request.parameters)?;
            let started = std::time::Instant::now();
            tokio::time::timeout(timeout, manager.execute_process(sandbox_id, &parameters))
                .await
                .unwrap_or_else(|_| {
                    Err(crate::SandboxError::BoundaryViolation(format!(
                        "command timed out after {} seconds",
                        timeout.as_secs()
                    )))
                })
                .map(|data| process_result(data, started.elapsed()))
                .map_err(|error| ResourceError::OperationFailed(error.to_string()))
        } else {
            let provider_cancellation = if request.resource_type == ResourceType::Peripheral {
                gate_admission
                    .as_ref()
                    .and_then(|admission| admission.peripheral_activity.as_ref())
                    .map(PeripheralActivityLease::cancellation)
                    .ok_or_else(|| {
                        ResourceError::OperationFailed(
                            "peripheral gate admission lease required".into(),
                        )
                    })?
            } else {
                CancellationToken::new()
            };
            let mut task = ProviderTaskGuard::new(
                provider,
                request.operation.clone(),
                request.parameters.clone(),
                permit
                    .take()
                    .expect("generic provider execution owns its admission permit"),
                provider_cancellation,
            );
            match tokio::time::timeout(PROVIDER_EXECUTION_TIMEOUT, task.join()).await {
                Ok(result) => {
                    task.handle.take();
                    provider_join_result(result)
                }
                Err(_) => {
                    task.cancel_and_drain().await;
                    Err(ResourceError::Timeout)
                }
            }
        };
        drop(permit);
        if let (Some(store), Some((pending, step))) = (self.checkpoints.get(), checkpoint) {
            store
                .finish_capture(pending, request.agent_id, &request.operation, step)
                .await;
        }

        let result = result.and_then(|data| {
            validate_resource_json(&data, "resource provider response")?;
            Ok(data)
        });

        match result {
            Ok(data) => {
                self.permission_system.log_action(
                    request.agent_id,
                    &request.operation,
                    &format!("{:?}", request.resource_type),
                    AccessDecision::Allowed,
                    ActionOutcome::Success,
                );
                Ok(WorkspaceBrokerResponse {
                    response: ResourceResponse {
                        success: true,
                        data,
                        error: None,
                    },
                    opened: opened_scope,
                })
            }
            Err(e) => {
                self.permission_system.log_action(
                    request.agent_id,
                    &request.operation,
                    &format!("{:?}", request.resource_type),
                    AccessDecision::Allowed,
                    ActionOutcome::Failure,
                );
                Ok(WorkspaceBrokerResponse {
                    response: ResourceResponse {
                        success: false,
                        data: serde_json::Value::Null,
                        error: Some(bounded_resource_error(&e)),
                    },
                    opened: None,
                })
            }
        }
    }
}

#[async_trait::async_trait]
impl ResourceBroker for ResourceBrokerImpl {
    async fn execute(&self, request: ResourceRequest) -> Result<ResourceResponse, ResourceError> {
        self.execute_inner(request, None)
            .await
            .map(|result| result.response)
    }

    fn list_capabilities(&self) -> Vec<ResourceCapability> {
        self.providers
            .iter()
            .filter_map(|entry| {
                let provider = Arc::clone(entry.value());
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let resource_type = provider.resource_type();
                    let operations = provider.supported_operations();
                    (!operations.is_empty()).then(|| ResourceCapability {
                        operations,
                        description: format!("{resource_type:?} provider"),
                        resource_type,
                    })
                }))
                .ok()
                .flatten()
            })
            .collect()
    }

    fn register_provider(&self, provider: Box<dyn ResourceProvider>) -> Result<(), ResourceError> {
        let rt =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| provider.resource_type()))
                .map_err(|_| {
                    ResourceError::OperationFailed(
                        "resource provider panicked while reporting its type".into(),
                    )
                })?;
        match self.providers.entry(rt) {
            dashmap::mapref::entry::Entry::Occupied(_) => {
                Err(ResourceError::OperationFailed(
                    "resource provider replacement is disabled; restart with an audited configuration change"
                        .into(),
                ))
            }
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                entry.insert(Arc::from(provider));
                Ok(())
            }
        }
    }
}

struct ResourceWaitGuard<'a>(&'a AtomicUsize);

impl Drop for ResourceWaitGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
pub(crate) struct RevocablePeripheralProvider {
    pub(crate) started: Arc<tokio::sync::Notify>,
}

#[cfg(test)]
#[async_trait::async_trait]
impl ResourceProvider for RevocablePeripheralProvider {
    fn resource_type(&self) -> ResourceType {
        ResourceType::Peripheral
    }

    fn supported_operations(&self) -> Vec<String> {
        vec!["capture_image".into()]
    }

    async fn execute(
        &self,
        _operation: &str,
        _params: &serde_json::Value,
    ) -> Result<serde_json::Value, ResourceError> {
        Err(ResourceError::OperationFailed(
            "peripheral provider requires controlled execution".into(),
        ))
    }

    async fn execute_controlled(
        &self,
        operation: &str,
        _params: &serde_json::Value,
        cancellation: &CancellationToken,
    ) -> Result<serde_json::Value, ResourceError> {
        assert_eq!(operation, "capture_image");
        self.started.notify_one();
        cancellation.cancelled().await;
        Err(ResourceError::OperationFailed(
            "peripheral use revoked".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_timeout_is_stripped_and_clamped() {
        let (parameters, timeout) =
            process_request(&serde_json::json!({"command": "ls", "args": ["-l"]})).unwrap();
        assert_eq!(
            parameters,
            serde_json::json!({"command": "ls", "args": ["-l"]})
        );
        assert_eq!(
            timeout,
            std::time::Duration::from_secs(MAX_PROCESS_TIMEOUT_SECS)
        );

        for (requested, expected) in [(0, 1), (5, 5), (3600, MAX_PROCESS_TIMEOUT_SECS)] {
            let (parameters, timeout) =
                process_request(&serde_json::json!({"command": "ls", "timeout_secs": requested}))
                    .unwrap();
            assert_eq!(parameters, serde_json::json!({"command": "ls"}));
            assert_eq!(timeout, std::time::Duration::from_secs(expected));
        }
        assert!(
            process_request(&serde_json::json!({"command": "ls", "timeout_secs": "soon"})).is_err()
        );
        assert!(
            process_request(&serde_json::json!({"command": "ls", "timeout_secs": -1})).is_err()
        );
    }

    #[test]
    fn process_result_has_a_stable_shape_and_bounded_output() {
        let result = process_result(
            serde_json::json!({"exit_code": 2, "stdout": "out", "stderr": "err", "extra": 1}),
            std::time::Duration::from_millis(1500),
        );
        assert_eq!(
            result,
            serde_json::json!({
                "exit_code": 2,
                "stdout": "out",
                "stderr": "err",
                "truncated": false,
                "duration_ms": 1500
            })
        );

        // Multi-byte output is cut on a character boundary.
        let long = "é".repeat(MAX_PROCESS_OUTPUT_BYTES);
        let result = process_result(
            serde_json::json!({"stdout": long}),
            std::time::Duration::ZERO,
        );
        assert_eq!(result["truncated"], true);
        assert_eq!(result["exit_code"], serde_json::Value::Null);
        assert_eq!(result["stderr"], "");
        let stdout = result["stdout"].as_str().unwrap();
        assert!(stdout.len() <= MAX_PROCESS_OUTPUT_BYTES);
        assert!(stdout.chars().all(|character| character == 'é'));
    }
    use crate::permissions::PermissionManager;
    use crate::sandbox::SandboxManagerImpl;
    use crate::{IsolationLevel, SandboxConfig};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn filesystem_normalization_is_platform_independent_and_fail_closed() {
        assert_eq!(
            normalize_filesystem_target(r"\workspace\\allowed\.\note.txt").unwrap(),
            "/workspace/allowed/note.txt"
        );
        assert_eq!(
            normalize_filesystem_target("/workspace//allowed/./note.txt").unwrap(),
            "/workspace/allowed/note.txt"
        );
        assert_eq!(
            normalize_filesystem_target(r"nested\\allowed\file.txt").unwrap(),
            "nested/allowed/file.txt"
        );
        assert!(normalize_filesystem_target(r"allowed\..\denied").is_err());
        assert!(normalize_filesystem_target(r"\\server\share\secret").is_err());
        assert!(normalize_filesystem_target("C:relative.txt").is_err());
        assert!(normalize_filesystem_target("C:").is_err());
        assert_eq!(
            normalize_filesystem_target(r"C:\workspace\file.txt").unwrap(),
            "C:/workspace/file.txt"
        );
    }

    struct MockProvider;

    #[async_trait::async_trait]
    impl ResourceProvider for MockProvider {
        fn resource_type(&self) -> ResourceType {
            ResourceType::Filesystem
        }
        fn supported_operations(&self) -> Vec<String> {
            vec!["read".to_string(), "write".to_string()]
        }
        async fn execute(
            &self,
            operation: &str,
            params: &serde_json::Value,
        ) -> Result<serde_json::Value, ResourceError> {
            Ok(serde_json::json!({"op": operation, "params": params, "result": "ok"}))
        }
    }

    #[derive(Clone)]
    enum BoundedProviderOutcome {
        Data(serde_json::Value),
        Error(String),
    }

    struct BoundedProvider {
        outcome: BoundedProviderOutcome,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ResourceProvider for BoundedProvider {
        fn resource_type(&self) -> ResourceType {
            ResourceType::Filesystem
        }

        fn supported_operations(&self) -> Vec<String> {
            vec!["read".into()]
        }

        async fn execute(
            &self,
            _operation: &str,
            _params: &serde_json::Value,
        ) -> Result<serde_json::Value, ResourceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match &self.outcome {
                BoundedProviderOutcome::Data(data) => Ok(data.clone()),
                BoundedProviderOutcome::Error(error) => {
                    Err(ResourceError::OperationFailed(error.clone()))
                }
            }
        }
    }

    fn bounded_provider_broker(
        outcome: BoundedProviderOutcome,
    ) -> (ResourceBrokerImpl, uuid::Uuid, Arc<AtomicUsize>) {
        let permissions = Arc::new(PermissionManager::new());
        let agent = uuid::Uuid::new_v4();
        permissions.assign_profile(agent, &"full-access".into());
        let broker = ResourceBrokerImpl::new_unconfined(permissions);
        let calls = Arc::new(AtomicUsize::new(0));
        broker
            .register_provider(Box::new(BoundedProvider {
                outcome,
                calls: calls.clone(),
            }))
            .unwrap();
        (broker, agent, calls)
    }

    fn unconfined_read_request(
        agent_id: uuid::Uuid,
        parameters: serde_json::Value,
    ) -> ResourceRequest {
        ResourceRequest {
            agent_id,
            resource_type: ResourceType::Filesystem,
            operation: "read".into(),
            parameters,
            sandbox_context: None,
            gate_admission: None,
        }
    }

    #[test]
    fn generic_resource_json_bounds_cover_depth_nodes_and_string_bytes() {
        validate_resource_json(
            &serde_json::Value::String("x".repeat(MAX_RESOURCE_JSON_STRING_BYTES)),
            "boundary",
        )
        .unwrap();
        assert!(validate_resource_json(
            &serde_json::Value::String("x".repeat(MAX_RESOURCE_JSON_STRING_BYTES + 1)),
            "oversized string",
        )
        .is_err());

        let mut deep = serde_json::Value::Null;
        for _ in 0..=MAX_RESOURCE_JSON_DEPTH {
            deep = serde_json::Value::Array(vec![deep]);
        }
        assert!(validate_resource_json(&deep, "deep value").is_err());

        let too_many_nodes =
            serde_json::Value::Array(vec![serde_json::Value::Null; MAX_RESOURCE_JSON_NODES]);
        assert!(validate_resource_json(&too_many_nodes, "wide value").is_err());

        let large_strings = serde_json::Value::Array(vec![
            serde_json::Value::String("x".repeat(MAX_RESOURCE_JSON_STRING_BYTES)),
            serde_json::Value::String("y".repeat(MAX_RESOURCE_JSON_STRING_BYTES)),
            serde_json::Value::String("z".into()),
        ]);
        assert!(validate_resource_json(&large_strings, "aggregate strings").is_err());

        let oversized_parameters =
            serde_json::Value::String("x".repeat(MAX_RESOURCE_JSON_STRING_BYTES + 1));
        assert!(request_identity(
            uuid::Uuid::new_v4(),
            &ResourceType::Filesystem,
            "read",
            &oversized_parameters,
        )
        .is_err());
        assert!(validate_resource_request(
            &"x".repeat(MAX_RESOURCE_OPERATION_BYTES + 1),
            &serde_json::Value::Null,
        )
        .is_err());
    }

    #[tokio::test]
    async fn broker_rejects_unbounded_requests_responses_and_error_diagnostics() {
        let (broker, agent, calls) =
            bounded_provider_broker(BoundedProviderOutcome::Data(serde_json::Value::Null));
        let error = broker
            .execute(unconfined_read_request(
                agent,
                serde_json::json!({
                    "path": ".",
                    "payload": "x".repeat(MAX_RESOURCE_JSON_STRING_BYTES + 1),
                }),
            ))
            .await
            .expect_err("oversized request must fail before provider dispatch");
        assert!(error.to_string().contains("string larger"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let (broker, agent, calls) = bounded_provider_broker(BoundedProviderOutcome::Data(
            serde_json::Value::String("x".repeat(MAX_RESOURCE_JSON_STRING_BYTES + 1)),
        ));
        let response = broker
            .execute(unconfined_read_request(
                agent,
                serde_json::json!({"path": "."}),
            ))
            .await
            .unwrap();
        assert!(!response.success);
        assert!(response.error.unwrap().contains("string larger"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let (broker, agent, calls) = bounded_provider_broker(BoundedProviderOutcome::Error(
            "secret diagnostic".repeat(MAX_RESOURCE_ERROR_BYTES),
        ));
        let response = broker
            .execute(unconfined_read_request(
                agent,
                serde_json::json!({"path": "."}),
            ))
            .await
            .unwrap();
        assert!(!response.success);
        assert_eq!(
            response.error.as_deref(),
            Some("resource provider returned an oversized error diagnostic")
        );
        assert!(
            response.error.unwrap().len() <= MAX_RESOURCE_ERROR_BYTES,
            "provider diagnostics must remain bounded"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    struct CountingProvider(Arc<AtomicUsize>);

    struct DeleteProvider(Arc<AtomicUsize>);

    struct BlindProvider {
        resource_type: ResourceType,
        advertised: Vec<String>,
        calls: Arc<AtomicUsize>,
    }

    struct EmptyPeripheralProvider(Arc<AtomicUsize>);

    fn with_test_gate_proof(
        mut request: ResourceRequest,
        approval_satisfied: bool,
    ) -> ResourceRequest {
        let identity = request_identity(
            request.agent_id,
            &request.resource_type,
            &request.operation,
            &request.parameters,
        )
        .unwrap();
        request.gate_admission = Some(GateAdmissionProof::new(
            request.agent_id,
            identity,
            approval_satisfied,
            None,
        ));
        request
    }

    struct SlowApplicationProvider {
        current: Arc<AtomicUsize>,
        maximum: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ResourceProvider for SlowApplicationProvider {
        fn resource_type(&self) -> ResourceType {
            ResourceType::Application
        }

        fn supported_operations(&self) -> Vec<String> {
            vec!["launch".into()]
        }

        async fn execute(
            &self,
            _operation: &str,
            _params: &serde_json::Value,
        ) -> Result<serde_json::Value, ResourceError> {
            let current = self.current.fetch_add(1, Ordering::SeqCst) + 1;
            self.maximum.fetch_max(current, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            self.current.fetch_sub(1, Ordering::SeqCst);
            Ok(serde_json::json!({"ok": true}))
        }
    }

    struct PanickingApplicationProvider;

    #[async_trait::async_trait]
    impl ResourceProvider for PanickingApplicationProvider {
        fn resource_type(&self) -> ResourceType {
            ResourceType::Application
        }

        fn supported_operations(&self) -> Vec<String> {
            vec!["launch".into()]
        }

        async fn execute(
            &self,
            _operation: &str,
            _params: &serde_json::Value,
        ) -> Result<serde_json::Value, ResourceError> {
            panic!("provider-controlled secret must not escape the isolation boundary")
        }
    }

    struct ProviderFutureDrop(Arc<AtomicUsize>);

    impl Drop for ProviderFutureDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct NeverEndingApplicationProvider {
        entered: Arc<tokio::sync::Notify>,
        dropped: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ResourceProvider for NeverEndingApplicationProvider {
        fn resource_type(&self) -> ResourceType {
            ResourceType::Application
        }

        fn supported_operations(&self) -> Vec<String> {
            vec!["launch".into()]
        }

        async fn execute(
            &self,
            _operation: &str,
            _params: &serde_json::Value,
        ) -> Result<serde_json::Value, ResourceError> {
            let _drop = ProviderFutureDrop(self.dropped.clone());
            self.entered.notify_one();
            std::future::pending().await
        }
    }

    struct PanickingMetadataProvider;

    #[async_trait::async_trait]
    impl ResourceProvider for PanickingMetadataProvider {
        fn resource_type(&self) -> ResourceType {
            panic!("metadata panic")
        }

        fn supported_operations(&self) -> Vec<String> {
            vec![]
        }

        async fn execute(
            &self,
            _operation: &str,
            _params: &serde_json::Value,
        ) -> Result<serde_json::Value, ResourceError> {
            unreachable!("metadata panic must prevent registration")
        }
    }

    #[async_trait::async_trait]
    impl ResourceProvider for CountingProvider {
        fn resource_type(&self) -> ResourceType {
            ResourceType::Filesystem
        }

        fn supported_operations(&self) -> Vec<String> {
            vec!["read".into()]
        }

        async fn execute(
            &self,
            _operation: &str,
            _params: &serde_json::Value,
        ) -> Result<serde_json::Value, ResourceError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!({"unexpected": true}))
        }
    }

    #[async_trait::async_trait]
    impl ResourceProvider for DeleteProvider {
        fn resource_type(&self) -> ResourceType {
            ResourceType::Filesystem
        }

        fn supported_operations(&self) -> Vec<String> {
            vec!["delete".into()]
        }

        async fn execute(
            &self,
            operation: &str,
            params: &serde_json::Value,
        ) -> Result<serde_json::Value, ResourceError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!({"operation": operation, "path": params["path"]}))
        }
    }

    #[async_trait::async_trait]
    impl ResourceProvider for BlindProvider {
        fn resource_type(&self) -> ResourceType {
            self.resource_type.clone()
        }

        fn supported_operations(&self) -> Vec<String> {
            self.advertised.clone()
        }

        async fn execute(
            &self,
            operation: &str,
            _params: &serde_json::Value,
        ) -> Result<serde_json::Value, ResourceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!({"operation": operation}))
        }
    }

    #[async_trait::async_trait]
    impl ResourceProvider for EmptyPeripheralProvider {
        fn resource_type(&self) -> ResourceType {
            ResourceType::Peripheral
        }

        fn supported_operations(&self) -> Vec<String> {
            Vec::new()
        }

        async fn execute(
            &self,
            _operation: &str,
            _params: &serde_json::Value,
        ) -> Result<serde_json::Value, ResourceError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!({"unexpected": true}))
        }
    }

    #[tokio::test]
    async fn execute_with_permission() {
        let perms = Arc::new(PermissionManager::new());
        let broker = ResourceBrokerImpl::new_unconfined(perms.clone());
        broker.register_provider(Box::new(MockProvider)).unwrap();

        let agent_id = uuid::Uuid::new_v4();
        perms.assign_profile(agent_id, &"standard".to_string());

        let req = ResourceRequest {
            agent_id,
            resource_type: ResourceType::Filesystem,
            operation: "read".to_string(),
            parameters: serde_json::json!({"path": "/tmp/test"}),
            sandbox_context: None,
            gate_admission: None,
        };

        let resp = broker.execute(req).await.unwrap();
        assert!(resp.success);
    }

    #[tokio::test]
    async fn provider_panic_is_redacted_and_releases_admission_permit() {
        let permissions = Arc::new(PermissionManager::new());
        let broker = ResourceBrokerImpl::new_unconfined(permissions.clone());
        broker
            .register_provider(Box::new(PanickingApplicationProvider))
            .unwrap();
        let agent = uuid::Uuid::new_v4();
        permissions.assign_profile(agent, &"full-access".into());

        let response = broker
            .execute(ResourceRequest {
                agent_id: agent,
                resource_type: ResourceType::Application,
                operation: "launch".into(),
                parameters: serde_json::json!({"command": "fixture"}),
                sandbox_context: None,
                gate_admission: None,
            })
            .await
            .unwrap();

        assert!(!response.success);
        let error = response.error.unwrap();
        assert!(error.contains("provider panicked"));
        assert!(!error.contains("provider-controlled secret"));
        assert_eq!(
            broker
                .admission
                .get(&ResourceType::Application)
                .unwrap()
                .available_permits(),
            8,
            "provider panic must not strand an application permit"
        );
    }

    #[tokio::test]
    async fn cancelling_broker_future_drains_provider_and_releases_permit() {
        let permissions = Arc::new(PermissionManager::new());
        let broker = Arc::new(ResourceBrokerImpl::new_unconfined(permissions.clone()));
        let entered = Arc::new(tokio::sync::Notify::new());
        let dropped = Arc::new(AtomicUsize::new(0));
        broker
            .register_provider(Box::new(NeverEndingApplicationProvider {
                entered: entered.clone(),
                dropped: dropped.clone(),
            }))
            .unwrap();
        let agent = uuid::Uuid::new_v4();
        permissions.assign_profile(agent, &"full-access".into());
        let broker_task = broker.clone();

        let request = tokio::spawn(async move {
            broker_task
                .execute(ResourceRequest {
                    agent_id: agent,
                    resource_type: ResourceType::Application,
                    operation: "launch".into(),
                    parameters: serde_json::json!({"command": "fixture"}),
                    sandbox_context: None,
                    gate_admission: None,
                })
                .await
        });
        entered.notified().await;
        request.abort();
        let _ = request.await;

        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while dropped.load(Ordering::SeqCst) != 1 {
                tokio::task::yield_now().await;
            }
            while broker
                .admission
                .get(&ResourceType::Application)
                .unwrap()
                .available_permits()
                != 8
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("provider cancellation must drain before the bounded deadline");
    }

    #[tokio::test]
    async fn cancelling_filesystem_broker_future_stops_before_mutation_and_releases_permit() {
        let permissions = Arc::new(PermissionManager::new());
        let sandboxes = Arc::new(SandboxManagerImpl::new());
        let broker = Arc::new(ResourceBrokerImpl::new(
            permissions.clone(),
            sandboxes.clone(),
        ));
        let provider_calls = Arc::new(AtomicUsize::new(0));
        broker
            .register_provider(Box::new(BlindProvider {
                resource_type: ResourceType::Filesystem,
                advertised: vec!["write".into()],
                calls: provider_calls.clone(),
            }))
            .unwrap();
        let agent = uuid::Uuid::new_v4();
        permissions.assign_profile(agent, &"full-access".into());
        let root = std::env::temp_dir().join(format!(
            "starlings-cancel-filesystem-{}",
            uuid::Uuid::new_v4()
        ));
        let sandbox = sandboxes
            .create_sandbox(
                agent,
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
        let (entered, release, cancellation_observed) = sandboxes.pause_next_filesystem_for_test();
        let request_broker = broker.clone();
        let request = tokio::spawn(async move {
            request_broker
                .execute(with_test_gate_proof(
                    ResourceRequest {
                        agent_id: agent,
                        resource_type: ResourceType::Filesystem,
                        operation: "write".into(),
                        parameters: serde_json::json!({
                            "path": "cancelled.txt",
                            "content": "must not be committed"
                        }),
                        sandbox_context: Some(sandbox),
                        gate_admission: None,
                    },
                    true,
                ))
                .await
        });

        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !entered.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("filesystem worker must enter the controlled pause");
        assert_eq!(
            broker
                .admission
                .get(&ResourceType::Filesystem)
                .unwrap()
                .available_permits(),
            63,
            "the blocking worker must own its filesystem permit"
        );

        request.abort();
        let _ = request.await;
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !cancellation_observed.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("filesystem worker must observe broker cancellation");
        assert_eq!(
            broker
                .admission
                .get(&ResourceType::Filesystem)
                .unwrap()
                .available_permits(),
            63,
            "observing cancellation must not release capacity before worker exit"
        );

        release.store(true, Ordering::Release);
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while broker
                .admission
                .get(&ResourceType::Filesystem)
                .unwrap()
                .available_permits()
                != 64
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cancelled filesystem worker must drain and release its permit");

        assert!(
            !root.join("cancelled.txt").exists(),
            "cancellation before the mutation checkpoint must prevent publication"
        );
        assert_eq!(
            provider_calls.load(Ordering::SeqCst),
            0,
            "filesystem cancellation must not fall back to an ambient provider"
        );
        sandboxes.destroy_sandbox(sandbox).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn registration_rejects_panicking_metadata_and_runtime_replacement() {
        let permissions = Arc::new(PermissionManager::new());
        let broker = ResourceBrokerImpl::new_unconfined(permissions);
        assert!(broker
            .register_provider(Box::new(PanickingMetadataProvider))
            .unwrap_err()
            .to_string()
            .contains("panicked while reporting its type"));

        let original_calls = Arc::new(AtomicUsize::new(0));
        broker
            .register_provider(Box::new(CountingProvider(original_calls)))
            .unwrap();
        let replacement_calls = Arc::new(AtomicUsize::new(0));
        let error = broker
            .register_provider(Box::new(DeleteProvider(replacement_calls.clone())))
            .unwrap_err();
        assert!(error.to_string().contains("replacement is disabled"));
        assert_eq!(replacement_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn execute_denied_by_permission() {
        let perms = Arc::new(PermissionManager::new());
        let broker = ResourceBrokerImpl::new_unconfined(perms.clone());
        broker.register_provider(Box::new(MockProvider)).unwrap();

        let agent_id = uuid::Uuid::new_v4();
        perms.assign_profile(agent_id, &"read-only".to_string());

        let req = ResourceRequest {
            agent_id,
            resource_type: ResourceType::Filesystem,
            operation: "write".to_string(),
            parameters: serde_json::json!({"path": "/tmp/test"}),
            sandbox_context: None,
            gate_admission: None,
        };

        let result = broker.execute(req).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn list_capabilities_after_register() {
        let perms = Arc::new(PermissionManager::new());
        let broker = ResourceBrokerImpl::new_unconfined(perms);
        broker.register_provider(Box::new(MockProvider)).unwrap();
        let caps = broker.list_capabilities();
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].resource_type, ResourceType::Filesystem);
    }

    #[tokio::test]
    async fn empty_provider_is_not_advertised_and_stub_dispatch_is_typed_unsupported() {
        let permissions = Arc::new(PermissionManager::new());
        let broker = ResourceBrokerImpl::new_unconfined(permissions.clone());
        let calls = Arc::new(AtomicUsize::new(0));
        broker
            .register_provider(Box::new(EmptyPeripheralProvider(calls.clone())))
            .unwrap();
        assert!(
            broker.list_capabilities().is_empty(),
            "a provider with no real operations must not appear available"
        );

        let agent = uuid::Uuid::new_v4();
        permissions.assign_profile(agent, &"full-access".into());
        let error = broker
            .execute(ResourceRequest {
                agent_id: agent,
                resource_type: ResourceType::Peripheral,
                operation: "capture_image".into(),
                parameters: serde_json::json!({"device": "camera-1"}),
                sandbox_context: None,
                gate_admission: None,
            })
            .await
            .expect_err("placeholder operation must fail before provider dispatch");
        assert_eq!(
            error,
            ResourceError::UnsupportedOperation {
                resource: "Peripheral".into(),
                operation: "capture_image".into(),
            }
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn execute_no_provider_fails() {
        let perms = Arc::new(PermissionManager::new());
        let broker = ResourceBrokerImpl::new_unconfined(perms.clone());

        let agent_id = uuid::Uuid::new_v4();
        perms.assign_profile(agent_id, &"full-access".to_string());

        let req = ResourceRequest {
            agent_id,
            resource_type: ResourceType::Browser,
            operation: "navigate".to_string(),
            parameters: serde_json::json!({"url": "https://example.invalid"}),
            sandbox_context: None,
            gate_admission: None,
        };

        let result = broker.execute(req).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn broker_resolves_unforgeable_sandbox_and_denies_before_provider() {
        let perms = Arc::new(PermissionManager::new());
        let sandboxes = Arc::new(SandboxManagerImpl::new());
        let broker = ResourceBrokerImpl::new(perms.clone(), sandboxes.clone());
        let calls = Arc::new(AtomicUsize::new(0));
        broker
            .register_provider(Box::new(CountingProvider(calls.clone())))
            .unwrap();
        let agent = uuid::Uuid::new_v4();
        perms.assign_profile(agent, &"full-access".to_string());
        let root = std::env::temp_dir().join(format!("starlings-broker-{}", uuid::Uuid::new_v4()));
        let sandbox = sandboxes
            .create_sandbox(
                agent,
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

        let result = broker
            .execute(with_test_gate_proof(
                ResourceRequest {
                    agent_id: agent,
                    resource_type: ResourceType::Filesystem,
                    operation: "read".into(),
                    parameters: serde_json::json!({"path": "/etc/passwd"}),
                    sandbox_context: Some(uuid::Uuid::new_v4()),
                    gate_admission: None,
                },
                false,
            ))
            .await;
        assert!(result.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        sandboxes.destroy_sandbox(sandbox).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn broker_executes_relative_file_through_workspace_capability() {
        let perms = Arc::new(PermissionManager::new());
        let sandboxes = Arc::new(SandboxManagerImpl::new());
        let broker = ResourceBrokerImpl::new(perms.clone(), sandboxes.clone());
        let provider_calls = Arc::new(AtomicUsize::new(0));
        broker
            .register_provider(Box::new(CountingProvider(provider_calls.clone())))
            .unwrap();
        let agent = uuid::Uuid::new_v4();
        perms.assign_profile(agent, &"full-access".to_string());
        let root = std::env::temp_dir().join(format!(
            "starlings-broker-relative-{}",
            uuid::Uuid::new_v4()
        ));
        let sandbox = sandboxes
            .create_sandbox(
                agent,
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
        std::fs::create_dir_all(root.join("nested")).unwrap();
        std::fs::write(root.join("nested/file.txt"), "capability content").unwrap();

        let response = broker
            .execute(with_test_gate_proof(
                ResourceRequest {
                    agent_id: agent,
                    resource_type: ResourceType::Filesystem,
                    operation: "read".into(),
                    parameters: serde_json::json!({"path": "nested/file.txt"}),
                    sandbox_context: Some(sandbox),
                    gate_admission: None,
                },
                false,
            ))
            .await
            .unwrap();

        assert!(response.success);
        assert_eq!(response.data["content"], "capability content");
        assert_eq!(
            provider_calls.load(Ordering::SeqCst),
            0,
            "untrusted filesystem I/O must not reopen a host path in a provider"
        );
        sandboxes.destroy_sandbox(sandbox).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn trusted_agent_filesystem_is_still_confined_to_workspace_capability() {
        let perms = Arc::new(PermissionManager::new());
        let sandboxes = Arc::new(SandboxManagerImpl::new());
        let broker = ResourceBrokerImpl::new(perms.clone(), sandboxes.clone());
        let provider_calls = Arc::new(AtomicUsize::new(0));
        broker
            .register_provider(Box::new(CountingProvider(provider_calls.clone())))
            .unwrap();
        let agent = uuid::Uuid::new_v4();
        perms.assign_profile(agent, &"full-access".to_string());
        let root =
            std::env::temp_dir().join(format!("starlings-broker-trusted-{}", uuid::Uuid::new_v4()));
        let outside = std::env::temp_dir().join(format!(
            "starlings-broker-trusted-outside-{}",
            uuid::Uuid::new_v4()
        ));
        let sandbox = sandboxes
            .create_sandbox(
                agent,
                &SandboxConfig {
                    workspace_dir: root.clone(),
                    allowed_network_hosts: None,
                    max_disk_usage_bytes: None,
                    max_memory_bytes: None,
                    isolation_level: IsolationLevel::Trusted,
                    container_image: None,
                },
            )
            .unwrap();
        std::fs::write(root.join("inside.txt"), "trusted capability content").unwrap();
        std::fs::write(&outside, "ambient secret").unwrap();

        let inside = broker
            .execute(with_test_gate_proof(
                ResourceRequest {
                    agent_id: agent,
                    resource_type: ResourceType::Filesystem,
                    operation: "read".into(),
                    parameters: serde_json::json!({"path": root.join("inside.txt")}),
                    sandbox_context: Some(sandbox),
                    gate_admission: None,
                },
                false,
            ))
            .await
            .unwrap();
        assert!(inside.success);
        assert_eq!(inside.data["content"], "trusted capability content");

        let escaped = broker
            .execute(with_test_gate_proof(
                ResourceRequest {
                    agent_id: agent,
                    resource_type: ResourceType::Filesystem,
                    operation: "read".into(),
                    parameters: serde_json::json!({"path": outside}),
                    sandbox_context: Some(sandbox),
                    gate_admission: None,
                },
                false,
            ))
            .await;
        assert!(escaped.is_err());
        assert_eq!(
            provider_calls.load(Ordering::SeqCst),
            0,
            "trusted agents must not reach an ambient filesystem provider"
        );

        sandboxes.destroy_sandbox(sandbox).unwrap();
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_file(outside).unwrap();
    }

    #[tokio::test]
    async fn broker_denies_agent_without_registered_sandbox() {
        let perms = Arc::new(PermissionManager::new());
        let sandboxes = Arc::new(SandboxManagerImpl::new());
        let broker = ResourceBrokerImpl::new(perms.clone(), sandboxes);
        broker.register_provider(Box::new(MockProvider)).unwrap();
        let agent = uuid::Uuid::new_v4();
        perms.assign_profile(agent, &"full-access".to_string());
        let result = broker
            .execute(with_test_gate_proof(
                ResourceRequest {
                    agent_id: agent,
                    resource_type: ResourceType::Filesystem,
                    operation: "read".into(),
                    parameters: serde_json::json!({"path": "/tmp/file"}),
                    sandbox_context: None,
                    gate_admission: None,
                },
                false,
            ))
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn broker_rejects_private_dns_answers_before_provider_invocation() {
        let permissions = Arc::new(PermissionManager::new());
        let sandboxes = Arc::new(SandboxManagerImpl::new());
        let broker = ResourceBrokerImpl::new(permissions.clone(), sandboxes.clone());
        let calls = Arc::new(AtomicUsize::new(0));
        broker
            .register_provider(Box::new(BlindProvider {
                resource_type: ResourceType::Network,
                advertised: vec!["get".into()],
                calls: calls.clone(),
            }))
            .unwrap();

        let agent = uuid::Uuid::new_v4();
        permissions.assign_profile(agent, &"full-access".into());
        let root =
            std::env::temp_dir().join(format!("starlings-private-dns-{}", uuid::Uuid::new_v4()));
        let sandbox = sandboxes
            .create_sandbox(
                agent,
                &SandboxConfig {
                    workspace_dir: root.clone(),
                    allowed_network_hosts: Some(vec!["localhost".into()]),
                    max_disk_usage_bytes: None,
                    max_memory_bytes: None,
                    isolation_level: IsolationLevel::Filesystem,
                    container_image: None,
                },
            )
            .unwrap();

        let response = broker
            .execute(with_test_gate_proof(
                ResourceRequest {
                    agent_id: agent,
                    resource_type: ResourceType::Network,
                    operation: "get".into(),
                    parameters: serde_json::json!({"url": "http://localhost/"}),
                    sandbox_context: None,
                    gate_admission: None,
                },
                false,
            ))
            .await
            .unwrap();
        assert!(!response.success);
        assert!(response
            .error
            .as_deref()
            .is_some_and(|error| error.contains("denied address")));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "a provider must never see a target whose DNS answer is private"
        );
        sandboxes.destroy_sandbox(sandbox).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn host_authority_surfaces_are_fail_closed_unless_explicitly_trusted() {
        let permissions = Arc::new(PermissionManager::new());
        let sandboxes = Arc::new(SandboxManagerImpl::new());
        let broker = ResourceBrokerImpl::new(permissions.clone(), sandboxes.clone());
        let calls = Arc::new(AtomicUsize::new(0));
        for (resource_type, operation) in [
            (ResourceType::Application, "launch"),
            (ResourceType::Browser, "navigate"),
        ] {
            broker
                .register_provider(Box::new(BlindProvider {
                    resource_type,
                    advertised: vec![operation.into()],
                    calls: calls.clone(),
                }))
                .unwrap();
        }

        let untrusted = uuid::Uuid::new_v4();
        permissions.assign_profile(untrusted, &"full-access".into());
        let untrusted_root = std::env::temp_dir().join(format!(
            "starlings-untrusted-surfaces-{}",
            uuid::Uuid::new_v4()
        ));
        let untrusted_sandbox = sandboxes
            .create_sandbox(
                untrusted,
                &SandboxConfig {
                    workspace_dir: untrusted_root.clone(),
                    allowed_network_hosts: Some(vec!["example.com".into()]),
                    max_disk_usage_bytes: None,
                    max_memory_bytes: None,
                    isolation_level: IsolationLevel::Filesystem,
                    container_image: None,
                },
            )
            .unwrap();
        for (resource_type, operation, parameters) in [
            (
                ResourceType::Application,
                "launch",
                serde_json::json!({"command": "echo"}),
            ),
            (
                ResourceType::Browser,
                "navigate",
                serde_json::json!({"url": "https://example.com"}),
            ),
        ] {
            let denied = broker
                .execute(with_test_gate_proof(
                    ResourceRequest {
                        agent_id: untrusted,
                        resource_type,
                        operation: operation.into(),
                        parameters,
                        sandbox_context: None,
                        gate_admission: None,
                    },
                    false,
                ))
                .await;
            assert!(denied.is_err(), "{operation} must fail closed");
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "untrusted application and browser requests must not reach providers"
        );
        let audit = permissions.get_audit_log(None);
        assert_eq!(audit.len(), 2);
        assert!(audit.iter().all(|entry| {
            entry.agent_id == untrusted
                && entry.decision == AccessDecision::Denied
                && entry.outcome == ActionOutcome::Failure
                && matches!(entry.resource.as_str(), "Application" | "Browser")
                && !entry.resource.contains("example.com")
                && !entry.resource.contains("echo")
        }));

        let trusted = uuid::Uuid::new_v4();
        permissions.assign_profile(trusted, &"full-access".into());
        let trusted_root = std::env::temp_dir().join(format!(
            "starlings-trusted-surfaces-{}",
            uuid::Uuid::new_v4()
        ));
        let trusted_sandbox = sandboxes
            .create_sandbox(
                trusted,
                &SandboxConfig {
                    workspace_dir: trusted_root.clone(),
                    allowed_network_hosts: Some(Vec::new()),
                    max_disk_usage_bytes: None,
                    max_memory_bytes: None,
                    isolation_level: IsolationLevel::Trusted,
                    container_image: None,
                },
            )
            .unwrap();
        for (resource_type, operation, parameters) in [
            (
                ResourceType::Application,
                "launch",
                serde_json::json!({"command": "operator-approved"}),
            ),
            (
                ResourceType::Browser,
                "navigate",
                serde_json::json!({"url": "https://operator.example"}),
            ),
        ] {
            let response = broker
                .execute(with_test_gate_proof(
                    ResourceRequest {
                        agent_id: trusted,
                        resource_type,
                        operation: operation.into(),
                        parameters,
                        sandbox_context: Some(trusted_sandbox),
                        gate_admission: None,
                    },
                    false,
                ))
                .await
                .unwrap();
            assert!(response.success, "{operation} trusted operator call");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        sandboxes.destroy_sandbox(untrusted_sandbox).unwrap();
        sandboxes.destroy_sandbox(trusted_sandbox).unwrap();
        std::fs::remove_dir_all(untrusted_root).ok();
        std::fs::remove_dir_all(trusted_root).ok();
    }

    #[tokio::test]
    async fn production_broker_rejects_proofless_launch_and_forged_ipc() {
        let permissions = Arc::new(PermissionManager::new());
        let broker =
            ResourceBrokerImpl::new(permissions.clone(), Arc::new(SandboxManagerImpl::new()));
        let application_calls = Arc::new(AtomicUsize::new(0));
        let ipc_calls = Arc::new(AtomicUsize::new(0));
        broker
            .register_provider(Box::new(BlindProvider {
                resource_type: ResourceType::Application,
                advertised: vec!["launch".into()],
                calls: application_calls.clone(),
            }))
            .unwrap();
        broker
            .register_provider(Box::new(BlindProvider {
                resource_type: ResourceType::Ipc,
                advertised: vec!["send".into()],
                calls: ipc_calls.clone(),
            }))
            .unwrap();
        let attacker = uuid::Uuid::new_v4();
        let victim = uuid::Uuid::new_v4();
        permissions.assign_profile(attacker, &"full-access".into());

        let launch = broker
            .execute(ResourceRequest {
                agent_id: attacker,
                resource_type: ResourceType::Application,
                operation: "launch".into(),
                parameters: serde_json::json!({"command": "echo"}),
                sandbox_context: None,
                gate_admission: None,
            })
            .await
            .unwrap_err();
        assert!(launch.to_string().contains("gate admission proof"));

        let forged_ipc = broker
            .execute(ResourceRequest {
                agent_id: attacker,
                resource_type: ResourceType::Ipc,
                operation: "send".into(),
                parameters: serde_json::json!({
                    "from": victim.to_string(),
                    "to": attacker.to_string(),
                    "payload": {"forged": true}
                }),
                sandbox_context: None,
                gate_admission: None,
            })
            .await
            .unwrap_err();
        assert!(forged_ipc.to_string().contains("gate admission proof"));
        assert_eq!(application_calls.load(Ordering::SeqCst), 0);
        assert_eq!(ipc_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn shared_application_alias_cannot_be_published() {
        use crate::tool_registry_share::{ShareError, SharedToolDef, SharedToolRegistry};
        use crate::tools::{SecurityAction, ToolSecurity};

        let mut shared = SharedToolRegistry::new();
        let error = shared
            .publish(
                SharedToolDef::new(
                    "remote_close",
                    "MCP-like application alias",
                    ResourceType::Application,
                    "close",
                    ToolSecurity::argument(SecurityAction::Execute, "application").sandboxed(),
                )
                .with_parameters(serde_json::json!({
                    "type": "object",
                    "properties": {
                        "application": {"type": "string"},
                        "command": {"type": "string"}
                    },
                    "required": ["application", "command"]
                })),
            )
            .expect_err("unsupported application aliases must fail before publication");
        assert!(
            matches!(error, ShareError::Invalid(message) if message.contains("operation 'close' is not supported"))
        );
    }

    #[tokio::test]
    async fn consumed_gate_approval_executes_exact_elevated_delete() {
        use crate::agent_struct::CapabilitySet;
        use crate::tools::{
            ApprovalPolicy, SandboxRequirement, SecurityAction, ToolBinding, ToolRegistry,
            ToolSecurity,
        };

        let permissions = Arc::new(PermissionManager::new());
        let sandboxes = Arc::new(SandboxManagerImpl::new());
        let broker = ResourceBrokerImpl::new(permissions.clone(), sandboxes.clone());
        let calls = Arc::new(AtomicUsize::new(0));
        broker
            .register_provider(Box::new(DeleteProvider(calls.clone())))
            .unwrap();

        let agent = uuid::Uuid::new_v4();
        permissions.assign_profile(agent, &"standard".into());
        let root = std::env::temp_dir().join(format!(
            "starlings-approved-delete-{}",
            uuid::Uuid::new_v4()
        ));
        let sandbox = sandboxes
            .create_sandbox(
                agent,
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
        std::fs::write(root.join("victim.txt"), "delete me").unwrap();

        let registry = ToolRegistry::new();
        registry
            .register(ToolBinding {
                name: "approved_delete".into(),
                description: "Delete one sandboxed path after approval".into(),
                parameters_schema: serde_json::json!({
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"]
                }),
                resource_type: ResourceType::Filesystem,
                operation: "delete".into(),
                security: ToolSecurity::argument(SecurityAction::Delete, "path")
                    .with_approval(ApprovalPolicy::User)
                    .sandboxed(),
            })
            .unwrap();
        assert_eq!(
            registry
                .security("approved_delete")
                .unwrap()
                .sandbox_requirement,
            SandboxRequirement::Required
        );

        let gate = crate::syscall_gate::SyscallGate::with_mac(
            Arc::new(crate::cgroups::CgroupManager::new()),
            false,
            Vec::new(),
        );
        let mut capabilities = CapabilitySet::none();
        capabilities.grant(CapabilitySet::CAP_FILE_DELETE);
        gate.register_agent(agent, capabilities, None);
        let arguments = serde_json::json!({"path": "victim.txt"});
        let prepared = registry
            .prepare_execution(agent, "approved_delete", &arguments)
            .unwrap();
        let approval_resource = prepared.authorization.resource.clone();
        let approval_contract = prepared.approval_contract_digest.clone();

        assert!(
            broker
                .execute(ResourceRequest {
                    agent_id: agent,
                    resource_type: ResourceType::Filesystem,
                    operation: "delete".into(),
                    parameters: arguments.clone(),
                    sandbox_context: None,
                    gate_admission: None,
                })
                .await
                .is_err(),
            "the broker must not treat elevated permission as already approved"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        assert!(gate.grant_tool_approval_contract(
            agent,
            "approved_delete",
            approval_resource.clone(),
            &approval_contract,
            ApprovalPolicy::User,
        ));
        let (mut tampered, tampered_guard) = registry
            .authorize_and_acquire_call(&gate, agent, "approved_delete", &arguments)
            .await
            .unwrap();
        tampered.request.parameters["path"] = serde_json::json!("another-victim.txt");
        assert!(
            broker.execute(tampered.request).await.is_err(),
            "a consumed proof must not authorize a mutated provider request"
        );
        drop(tampered_guard);
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        assert!(gate.grant_tool_approval_contract(
            agent,
            "approved_delete",
            approval_resource,
            &approval_contract,
            ApprovalPolicy::User,
        ));
        let (prepared, _guard) = registry
            .authorize_and_acquire_call(&gate, agent, "approved_delete", &arguments)
            .await
            .unwrap();
        let response = broker.execute(prepared.request).await.unwrap();
        assert!(response.success);
        assert_eq!(response.data["deleted"], true);
        assert!(!root.join("victim.txt").exists());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "untrusted delete must be capability-mediated, not provider-mediated"
        );
        sandboxes.destroy_sandbox(sandbox).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn application_resource_admission_never_exceeds_class_limit() {
        let permissions = Arc::new(PermissionManager::new());
        let broker = Arc::new(ResourceBrokerImpl::new_unconfined(permissions.clone()));
        let current = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        broker
            .register_provider(Box::new(SlowApplicationProvider {
                current,
                maximum: maximum.clone(),
            }))
            .unwrap();

        let mut tasks = Vec::new();
        for _ in 0..24 {
            let agent = uuid::Uuid::new_v4();
            permissions.assign_profile(agent, &"full-access".into());
            let broker = broker.clone();
            tasks.push(tokio::spawn(async move {
                broker
                    .execute(ResourceRequest {
                        agent_id: agent,
                        resource_type: ResourceType::Application,
                        operation: "launch".into(),
                        parameters: serde_json::json!({"command": "test"}),
                        sandbox_context: None,
                        gate_admission: None,
                    })
                    .await
                    .unwrap();
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert!(maximum.load(Ordering::SeqCst) <= 8);
    }
}
